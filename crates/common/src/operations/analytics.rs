// SPDX-License-Identifier: AGPL-3.0-only
//! Derived, bounded administrator views. Raw acceptance and archive remain authoritative.
use super::*;
use std::collections::{BTreeMap, HashSet};

pub(super) fn business_failure(row: &Value) -> bool {
    row["queueId"].as_str().is_some_and(|id| !id.is_empty())
        && row["event"]
            .as_str()
            .is_some_and(|name| name.starts_with("delivery."))
        && matches!(row["status"].as_str(), Some("failed" | "rejected"))
}

pub(super) fn failure_category(row: &Value) -> Option<&'static str> {
    if !matches!(row["status"].as_str(), Some("failed" | "rejected")) {
        return None;
    }
    if business_failure(row) {
        return Some("deliveryFailure");
    }
    let event = row["event"].as_str().unwrap_or_default();
    if event.starts_with("store.") {
        Some("storageFailure")
    } else if event.starts_with("security.")
        || event.starts_with("auth.")
        || event.starts_with("smtp.auth-")
        || matches!(
            event,
            "smtp.relay-not-allowed" | "smtp.missing-auth-directory" | "smtp.auth-not-allowed"
        )
    {
        Some("securityFailure")
    } else if row["direction"] == "inbound" && event.starts_with("smtp.") {
        Some("inboundRejection")
    } else {
        Some("otherFailure")
    }
}

#[derive(Debug, Clone, Copy)]
struct Window {
    after: u64,
    before: u64,
    offset: i64,
    step: u64,
}
impl Window {
    fn new(query: &OperationsQuery, time: u64) -> trc::Result<Self> {
        if !(-720..=840).contains(&query.timezone_offset) {
            return Err(invalid(
                "Timezone offset must be -720 to 840 minutes east of UTC",
            ));
        }
        let (after, before) = query.bounds()?;
        let before = before.unwrap_or(time.saturating_add(1));
        let after = after.unwrap_or_else(|| before.saturating_sub(30 * DAY));
        let step = match query.bucket.as_deref().unwrap_or("day") {
            "hour" => 3600,
            "day" => DAY,
            _ => return Err(invalid("Bucket must be hour or day")),
        };
        if before <= after
            || before > 253_402_300_799
            || before - after > 370 * DAY
            || (before - after) / step > 10_000
        {
            return Err(invalid("Dashboard range must contain 1 second to 370 days"));
        }
        Ok(Self {
            after,
            before,
            offset: i64::from(query.timezone_offset) * 60,
            step,
        })
    }
    fn bucket(&self, time: u64) -> i64 {
        ((time as i64 + self.offset).div_euclid(self.step as i64)) * self.step as i64 - self.offset
    }
    fn label(&self, timestamp: i64) -> String {
        let date = mail_parser::DateTime::from_timestamp(timestamp + self.offset);
        if self.step == DAY {
            format!("{:04}-{:02}-{:02}", date.year, date.month, date.day)
        } else {
            format!(
                "{:04}-{:02}-{:02} {:02}:00",
                date.year, date.month, date.day, date.hour
            )
        }
    }
}

fn aggregate_dashboard(
    incoming: &[Value],
    outgoing: &[Value],
    system: &[Value],
    query: &OperationsQuery,
    window: Window,
    time: u64,
) -> Value {
    let mut received = 0u64;
    let mut sent = 0u64;
    let mut failures = HashSet::new();
    let mut failure_events = 0u64;
    let mut other_failures = 0u64;
    let mut inbound_rejections = 0u64;
    let mut security_failures = 0u64;
    let mut storage_failures = 0u64;
    let mut uncategorized_failures = 0u64;
    let mut legacy_failed = 0u64;
    let mut recent = Vec::new();
    let mut buckets = BTreeMap::<i64, [u64; 3]>::new();
    let mut timestamp = window.bucket(window.after);
    while timestamp < window.before as i64 {
        buckets.insert(timestamp, [0; 3]);
        timestamp += window.step as i64;
    }
    for (rows, inbound) in [(incoming, true), (outgoing, false), (system, false)] {
        for row in rows.iter().filter(|r| {
            live(r, time) && matches_query(r, query, (Some(window.after), Some(window.before)))
        }) {
            let event = row["event"].as_str().unwrap_or_default();
            let timestamp = window.bucket(row["createdAt"].as_u64().unwrap_or_default());
            let counts = buckets.entry(timestamp).or_default();
            if inbound && event == "queue.message-queued" {
                received += 1;
                counts[0] += 1;
            }
            if !inbound && event == "queue.authenticated-message-queued" {
                sent += 1;
                counts[1] += 1;
            }
            if matches!(row["status"].as_str(), Some("failed" | "rejected")) {
                legacy_failed += 1;
                if business_failure(row) {
                    let id = row["queueId"].as_str().unwrap().to_string();
                    failures.insert(id.clone());
                    failure_events += 1;
                    counts[2] += 1;
                    recent.push(row.clone());
                } else {
                    other_failures += 1;
                    match failure_category(row) {
                        Some("inboundRejection") => inbound_rejections += 1,
                        Some("securityFailure") => security_failures += 1,
                        Some("storageFailure") => storage_failures += 1,
                        _ => uncategorized_failures += 1,
                    }
                }
            }
        }
    }
    recent.sort_by_key(|r| std::cmp::Reverse(r["createdAt"].as_u64().unwrap_or_default()));
    recent.truncate(10);
    json!({"received":received,"sent":sent,"failed":legacy_failed,"failedMessages":failures.len(),"failureEvents":failure_events,"securityRejectedEvents":other_failures,"inboundRejectedEvents":inbound_rejections,"securityFailureEvents":security_failures,"storageFailureEvents":storage_failures,"otherRejectedEvents":uncategorized_failures,"series":buckets.into_iter().map(|(timestamp,c)|json!({"date":window.label(timestamp),"timestamp":timestamp,"received":c[0],"sent":c[1],"failed":c[2]})).collect::<Vec<_>>(),"recentFailures":recent,"window":{"after":window.after,"before":window.before,"timezoneOffset":query.timezone_offset,"bucket":query.bucket.as_deref().unwrap_or("day")},"snapshotAt":time,"failedUnit":"events","failedMessagesUnit":"messages with observed delivery failures, including subsequently successful retries","sentUnit":"authenticated submissions"})
}

impl Server {
    pub(super) async fn operations_dashboard(
        &self,
        query: &OperationsQuery,
        coverage: Option<u64>,
        _: &OperationsConfig,
    ) -> trc::Result<Value> {
        let time = now();
        let window = Window::new(query, time)?;
        let (incoming, it) = self.operations_snapshot("inbound").await?;
        let (outgoing, ot) = self.operations_snapshot("outbound").await?;
        let (archives, at) = self.operations_snapshot("archive").await?;
        let (system, st) = self.operations_snapshot("events").await?;
        // Exact bounds and expiry are re-evaluated for EVERY request on shared immutable rows.
        let mut result = aggregate_dashboard(&incoming, &outgoing, &system, query, window, time);
        result["archived"] = json!(archives.iter().filter(|r| live(r, time)).count());
        result["truncated"] = json!(it || ot || at || st);
        // Re-read instantaneous state even when historical aggregation is cached.
        let (pending, pt) = self.operations_pending().await?;
        let (alerts, at) = self.operations_rows("alerts", MAX_SCAN).await?;
        result["pending"] = json!(pending);
        result["alerts"] = json!(
            alerts
                .iter()
                .filter(|r| live(r, time) && r["status"] == "active")
                .count()
        );
        result["unresolvedAlerts"] = json!(
            alerts
                .iter()
                .filter(|r| live(r, time)
                    && matches!(r["status"].as_str(), Some("active" | "acknowledged")))
                .count()
        );
        result["truncated"] = json!(result["truncated"].as_bool().unwrap_or(false) || pt || at);
        result["coverageStart"] = json!(coverage);
        result["serverMemory"] = json!(
            trc::Collector::collect_gauges(false)
                .find(|g| g.id() == trc::MetricType::ServerMemory)
                .map(|g| g.get())
                .filter(|v| *v > 0)
        );
        let disk = worker::disk_capacity();
        result["diskAvailableBytes"] = json!(disk.map(|d| d.0));
        result["diskTotalBytes"] = json!(disk.map(|d| d.1));
        result["diskUsedBytes"] = json!(disk.map(|d| d.1.saturating_sub(d.2)));
        result["diskUsedPercent"] = json!(
            disk.filter(|d| d.1 > 0)
                .map(|d| 100.0 * d.1.saturating_sub(d.2) as f64 / d.1 as f64)
        );
        result["collectionWarnings"] = json!(self.operations_warnings().await?);
        result["collector"] = json!(self.operations_get::<Value>("worker").await?);
        result["telemetryGap"] = json!(self.operations_get::<Value>("telemetry-gap").await?);
        result["refreshedAt"] = json!(time);
        Ok(result)
    }

    pub async fn operations_messages(&self, query: OperationsQuery) -> trc::Result<Value> {
        let (incoming, it) = self.operations_snapshot("inbound").await?;
        let (outgoing, ot) = self.operations_snapshot("outbound").await?;
        let (archives, at) = self.operations_snapshot("archive").await?;
        let mut summaries = summarize_messages(&incoming, &outgoing, &archives, now());
        let bounds = query.bounds()?;
        // A delivery attempt can have another span than the original submission.
        // Resolve exact spans to queue ids before filtering summaries; never drop
        // the other events needed to reconstruct each recipient's result.
        let span_queues = query.span_id.as_deref().map(|span| {
            incoming
                .iter()
                .chain(outgoing.iter())
                .filter(|row| {
                    live(row, now())
                        && (row["spanId"].as_str() == Some(span)
                            || row["submissionSpanId"].as_str() == Some(span))
                })
                .filter_map(|row| row["queueId"].as_str())
                .collect::<HashSet<_>>()
        });
        let mut summary_query = query.clone();
        summary_query.span_id = None;
        summaries.retain(|row| {
            matches_query(row, &summary_query, bounds)
                && span_queues
                    .as_ref()
                    .is_none_or(|ids| row["queueId"].as_str().is_some_and(|id| ids.contains(id)))
        });
        summaries
            .sort_by_key(|row| std::cmp::Reverse(row["createdAt"].as_u64().unwrap_or_default()));
        let total = summaries.len();
        let limit = query.limit.clamp(1, 100);
        let offset = query
            .page
            .checked_mul(limit)
            .filter(|offset| *offset <= 1_000_000)
            .ok_or_else(|| invalid("Page is too large"))?;
        let items = summaries
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect::<Vec<_>>();
        Ok(
            json!({"items":items,"total":total,"page":query.page,"limit":limit,"truncated":it||ot||at,"coverageStart":self.operations_get::<u64>("coverage-start").await?,"collectionWarnings":self.operations_warnings().await?,"collector":self.operations_get::<Value>("worker").await?}),
        )
    }

    pub async fn operations_message(&self, queue_id: &str) -> trc::Result<Option<Value>> {
        if queue_id.is_empty()
            || queue_id.len() > 20
            || !queue_id.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(invalid("Invalid queue id"));
        }
        let (incoming, it) = self.operations_snapshot("inbound").await?;
        let (outgoing, ot) = self.operations_snapshot("outbound").await?;
        let (archives, at) = self.operations_snapshot("archive").await?;
        let incoming = incoming
            .iter()
            .filter(|row| row["queueId"] == queue_id && live(row, now()))
            .cloned()
            .collect::<Vec<_>>();
        let outgoing = outgoing
            .iter()
            .filter(|row| row["queueId"] == queue_id && live(row, now()))
            .cloned()
            .collect::<Vec<_>>();
        let Some(message) = summarize_messages(&incoming, &outgoing, &archives, now())
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        let mut events = incoming.into_iter().chain(outgoing).collect::<Vec<_>>();
        events.sort_by_key(event_order);
        let trace_truncated = events.len() > 1000;
        if trace_truncated {
            events.drain(..events.len() - 1000);
        }
        Ok(Some(
            json!({"recipients":message["recipients"],"archiveId":message["archiveId"],"message":message,"events":events,"truncated":it||ot||at||trace_truncated,"coverageStart":self.operations_get::<u64>("coverage-start").await?,"collectionWarnings":self.operations_warnings().await?,"collector":self.operations_get::<Value>("worker").await?}),
        ))
    }
}

fn event_order(row: &Value) -> (u64, u64) {
    (
        row["createdAt"].as_u64().unwrap_or_default(),
        row["id"]
            .as_str()
            .and_then(|id| id.parse().ok())
            .unwrap_or_default(),
    )
}

/// Only outcomes emitted for an individual recipient may change its delivery state.
/// Queue scheduling can follow a successful DSN (for another recipient, a later DSN
/// or cleanup). Old persisted scheduling rows may still carry `deferred`, so their
/// generic status must never override an explicit delivery acknowledgement.
fn recipient_outcome(row: &Value) -> Option<&str> {
    if row["recipientScope"] != "event" {
        return None;
    }
    match row["event"].as_str()? {
        "delivery.delivered" | "delivery.dsn-success" => Some("transportAccepted"),
        "delivery.dsn-temp-fail" => Some("deferred"),
        "delivery.dsn-perm-fail" | "delivery.failed" => Some("failed"),
        "delivery.rcpt-to-failed" | "delivery.rcpt-to-rejected" => row["status"]
            .as_str()
            .filter(|status| matches!(*status, "failed" | "rejected" | "deferred")),
        _ => None,
    }
}

fn summarize_messages(
    incoming: &[Value],
    outgoing: &[Value],
    archives: &[Value],
    time: u64,
) -> Vec<Value> {
    let mut groups = BTreeMap::<String, Vec<&Value>>::new();
    for row in incoming.iter().chain(outgoing).filter(|r| live(r, time)) {
        if let Some(id) = row["queueId"].as_str().filter(|id| !id.is_empty()) {
            groups.entry(id.into()).or_default().push(row);
        }
    }
    let archive_rows = archives
        .iter()
        .filter(|row| live(row, time))
        .filter_map(|row| Some((row["queueId"].as_str()?, row)))
        .collect::<BTreeMap<_, _>>();
    groups.into_iter().map(|(queue_id,mut events)| {
        events.sort_by_key(|row|event_order(row));
        let accepted = events.iter().find(|r|r["durability"]=="transactional").copied();
        let source = accepted.unwrap_or(events[0]);
        let archive = archive_rows.get(queue_id.as_str()).copied();
        let metadata_source=if source["metadataCaptured"]==true {source} else {archive.filter(|row|row["metadataCaptured"]==true).unwrap_or(source)};
        let mut addresses = source["to"].as_array().cloned().unwrap_or_default();
        if accepted.is_none() {
            for event in &events {
                if let Some(to) = event["to"].as_array() {
                    for address in to {if !addresses.contains(address) {addresses.push(address.clone());}}
                }
            }
        }
        let recipients = addresses.iter().filter_map(Value::as_str).map(|address| {
            // Old traces may have envelope addresses filled into absent event recipients.
            // Require explicit recipient-scoped evidence; never infer delivery of all CCs.
            let latest = events.iter().rev().find_map(|r| {
                r["to"].as_array().is_some_and(|to|to.iter().any(|v|v.as_str()==Some(address)))
                    .then(|| recipient_outcome(r).map(|status| (*r,status))).flatten()
            });
            let header_has=|key:&str|metadata_source[key].as_array().is_some_and(|values|values.iter().any(|value|value.as_str().is_some_and(|v|v.eq_ignore_ascii_case(address))));
            let role=if metadata_source["metadataCaptured"]!=true {"unknown"} else if header_has("headerTo") {"to"} else if header_has("headerCc") {"cc"} else {"envelope"};
            let route_host=events.iter().rev().filter(|r|r["recipientScope"]=="event" && r["event"].as_str().is_some_and(|name|name.starts_with("delivery."))
                && r["to"].as_array().is_some_and(|values|values.iter().any(|v|v.as_str()==Some(address))))
                .find_map(|r|r["transportHost"].as_str().filter(|host|!host.is_empty() && host.len()<=253 && !host.chars().any(char::is_control)));
            let route=match route_host {Some("localhost")=>"local",Some(_)=>"remote",None=>"unknown"};
            json!({"address":address,"role":role,"route":route,"routeHost":route_host,"routeSource":"retained explicit transport hostname; not evaluated from current routing policy","status":latest.map(|(_,status)|status).unwrap_or(if accepted.is_some(){"accepted"}else{"unknown"}),"lastEventAt":latest.map(|(r,_)|r["createdAt"].clone()).unwrap_or_else(||source["createdAt"].clone())})
        }).collect::<Vec<_>>();
        let statuses = recipients.iter().filter_map(|r|r["status"].as_str()).collect::<HashSet<_>>();
        let status = if statuses.len()>1 {"partial"} else {statuses.into_iter().next().unwrap_or(if accepted.is_some(){"accepted"}else{"unknown"})};
        json!({"id":queue_id,"queueId":queue_id,"spanId":source["spanId"],"messageId":metadata_source["messageId"],"metadataCaptured":metadata_source["metadataCaptured"]==true,"createdAt":source["createdAt"],"lastEventAt":events.last().unwrap()["createdAt"],"from":source["from"],"to":addresses,"subject":source["subject"],"direction":source["direction"],"status":status,"recipients":recipients,"eventCount":events.len(),"archiveId":archive.and_then(|row|row["id"].as_str())})
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failure_taxonomy_keeps_protocol_security_storage_and_delivery_separate() {
        let row = |event: &str, direction: &str, queue: Value| json!({"status":"failed","event":event,"direction":direction,"queueId":queue});
        for (event, direction, queue, expected) in [
            (
                "delivery.failed",
                "outbound",
                json!("42"),
                "deliveryFailure",
            ),
            (
                "smtp.mailbox-does-not-exist",
                "inbound",
                Value::Null,
                "inboundRejection",
            ),
            (
                "smtp.auth-failed",
                "inbound",
                Value::Null,
                "securityFailure",
            ),
            ("auth.failed", "system", Value::Null, "securityFailure"),
            (
                "security.ip-blocked",
                "inbound",
                Value::Null,
                "securityFailure",
            ),
            (
                "store.data-corruption",
                "system",
                Value::Null,
                "storageFailure",
            ),
            ("server.other-error", "system", Value::Null, "otherFailure"),
        ] {
            let item = row(event, direction, queue);
            assert_eq!(failure_category(&item), Some(expected));
            assert!(matches_query(
                &item,
                &OperationsQuery {
                    category: Some(expected.into()),
                    ..Default::default()
                },
                (None, None)
            ));
        }
        let mut success = row("delivery.delivered", "outbound", json!("42"));
        success["status"] = json!("transportAccepted");
        assert!(failure_category(&success).is_none());
    }

    #[test]
    fn recipient_roles_and_transport_hosts_use_retained_evidence_only() {
        let to = [
            "admin@bricify.com",
            "external@example.org",
            "envelope@example.org",
        ];
        let mut accepted = accepted_recipients(&to);
        accepted["metadataCaptured"] = json!(true);
        accepted["headerTo"] = json!([to[0]]);
        accepted["headerCc"] = json!([to[1]]);
        accepted["messageId"] = json!("CaseSensitive@example.org");
        accepted["spanId"] = json!("77");
        let mut local = recipient_event("2", "delivery.dsn-success", "transportAccepted", &to[..1]);
        local["transportHost"] = json!("localhost");
        let mut remote = recipient_event("3", "delivery.delivered", "transportAccepted", &to[1..2]);
        remote["transportHost"] = json!("mail.smtp2go.com");
        let result = summarize_messages(&[], &[accepted, local, remote], &[], 120);
        let message = &result[0];
        assert_eq!(message["recipients"][0]["role"], "to");
        assert_eq!(message["recipients"][0]["route"], "local");
        assert_eq!(message["recipients"][1]["role"], "cc");
        assert_eq!(message["recipients"][1]["route"], "remote");
        assert_eq!(message["recipients"][2]["role"], "envelope");
        assert_eq!(message["recipients"][2]["route"], "unknown");
        assert_eq!(message["recipients"][2]["status"], "accepted");
        for (query, expected) in [
            ("<CaseSensitive@example.org>", true),
            ("casesensitive@example.org", false),
            ("CaseSensitive", false),
        ] {
            assert_eq!(
                matches_query(
                    message,
                    &OperationsQuery {
                        message_id: Some(query.into()),
                        ..Default::default()
                    },
                    (None, None)
                ),
                expected
            );
        }
        let legacy = summarize_messages(&[], &[accepted_recipients(&to)], &[], 120);
        assert_eq!(legacy[0]["recipients"][0]["role"], "unknown");
        assert_eq!(legacy[0]["recipients"][0]["route"], "unknown");
    }
    #[test]
    fn local_midnight_buckets_and_zero_intervals() {
        let query = OperationsQuery {
            after: Some("2026-12-13T15:00:00Z".into()),
            before: Some("2026-12-13T18:00:00Z".into()),
            timezone_offset: 480,
            bucket: Some("hour".into()),
            ..Default::default()
        };
        let window = Window::new(&query, 1797200000).unwrap();
        let result = aggregate_dashboard(&[], &[], &[], &query, window, 1797200000);
        assert_eq!(result["series"].as_array().unwrap().len(), 3);
        assert_eq!(result["series"][0]["date"], "2026-12-13 23:00");
        assert_eq!(result["series"][1]["date"], "2026-12-14 00:00");
        assert_eq!(result["series"][1]["sent"], 0);
    }
    #[test]
    fn business_failure_messages_are_deduplicated_and_exclude_protocol() {
        let query = OperationsQuery {
            after: Some("100".into()),
            before: Some("200".into()),
            ..Default::default()
        };
        let rows = vec![
            json!({"expiresAt":9999999999u64,"createdAt":120,"queueId":"7","event":"delivery.connect-failed","status":"failed"}),
            json!({"expiresAt":9999999999u64,"createdAt":130,"queueId":"7","event":"delivery.mail-from-rejected","status":"rejected"}),
            json!({"expiresAt":9999999999u64,"createdAt":140,"event":"smtp.auth-failed","status":"failed"}),
        ];
        let result = aggregate_dashboard(
            &[],
            &rows,
            &[],
            &query,
            Window::new(&query, 200).unwrap(),
            200,
        );
        assert_eq!(result["failedMessages"], 1);
        assert_eq!(result["failureEvents"], 2);
        assert_eq!(result["securityRejectedEvents"], 1);
        assert_eq!(result["recentFailures"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn per_recipient_retry_and_partial_delivery_do_not_fabricate_success() {
        let accepted = json!({"queueId":"9","expiresAt":9999999999u64,"createdAt":100,"durability":"transactional","direction":"outbound","to":["a@example.org","b@example.org"],"status":"accepted"});
        let events = vec![
            accepted.clone(),
            json!({"queueId":"9","expiresAt":9999999999u64,"createdAt":110,"to":["a@example.org"],"recipientScope":"event","event":"delivery.dsn-temp-fail","status":"deferred"}),
            json!({"queueId":"9","expiresAt":9999999999u64,"createdAt":120,"to":["a@example.org"],"recipientScope":"event","event":"delivery.delivered","status":"transportAccepted"}),
            json!({"queueId":"9","expiresAt":9999999999u64,"createdAt":125,"to":["b@example.org"],"recipientScope":"event","event":"delivery.dsn-perm-fail","status":"failed"}),
        ];
        let result = summarize_messages(&[], &events, &[], 130);
        assert_eq!(result[0]["status"], "partial");
        assert_eq!(result[0]["recipients"][0]["status"], "transportAccepted");
        assert_eq!(result[0]["recipients"][1]["status"], "failed");
        let legacy = vec![
            accepted,
            json!({"queueId":"9","expiresAt":9999999999u64,"createdAt":120,"to":["a@example.org","b@example.org"],"status":"transportAccepted"}),
        ];
        assert_eq!(
            summarize_messages(&[], &legacy, &[], 130)[0]["status"],
            "accepted"
        );
    }
    #[test]
    fn same_second_recipient_order_and_expired_envelope_are_conservative() {
        let row = |id, status, address| json!({"id":id,"queueId":"7","createdAt":100,"expiresAt":200,"to":[address],"recipientScope":"event","event":match status {"transportAccepted"=>"delivery.delivered","deferred"=>"delivery.dsn-temp-fail",_=>"delivery.dsn-perm-fail"},"status":status});
        // Storage returns descending ids; chronological tie-breaking must reverse it.
        let events = vec![
            row("2", "transportAccepted", "a@example.org"),
            row("1", "deferred", "a@example.org"),
            row("3", "failed", "b@example.org"),
        ];
        let result = summarize_messages(&[], &events, &[], 150);
        assert_eq!(result[0]["to"].as_array().unwrap().len(), 2);
        assert_eq!(result[0]["recipients"][0]["status"], "transportAccepted");
        assert_eq!(result[0]["status"], "partial");
        let reversed = vec![
            row("2", "failed", "a@example.org"),
            row("1", "transportAccepted", "a@example.org"),
        ];
        assert_eq!(
            summarize_messages(&[], &reversed, &[], 150)[0]["status"],
            "failed"
        );
        assert!(summarize_messages(&[], &events, &[], 200).is_empty());
    }

    fn accepted_recipients(addresses: &[&str]) -> Value {
        json!({"id":"1","queueId":"345986972956753922","createdAt":100,"expiresAt":200,
            "event":"queue.authenticated-message-queued","status":"accepted","durability":"transactional",
            "direction":"outbound","to":addresses})
    }

    fn recipient_event(id: &str, event: &str, status: &str, addresses: &[&str]) -> Value {
        json!({"id":id,"queueId":"345986972956753922","createdAt":110,"expiresAt":200,
            "event":event,"status":status,"recipientScope":"event","to":addresses})
    }

    #[test]
    fn mixed_local_external_success_survives_same_second_queue_rescheduling() {
        let addresses = ["admin@bricify.com", "external@example.org"];
        let events = vec![
            accepted_recipients(&addresses),
            recipient_event(
                "2",
                "delivery.dsn-success",
                "transportAccepted",
                &addresses[..1],
            ),
            // Persisted old rows can carry deferred and a span/envelope recipient
            // scope; ignore scheduling even in that strongest misleading case.
            recipient_event("3", "queue.rescheduled", "deferred", &addresses),
            recipient_event(
                "4",
                "delivery.delivered",
                "transportAccepted",
                &addresses[1..],
            ),
            recipient_event(
                "5",
                "delivery.dsn-success",
                "transportAccepted",
                &addresses[1..],
            ),
            recipient_event("6", "queue.rescheduled", "deferred", &addresses),
        ];
        let partial = summarize_messages(&[], &events[..3], &[], 120);
        assert_eq!(partial[0]["status"], "partial");
        assert_eq!(partial[0]["recipients"][0]["status"], "transportAccepted");
        assert_eq!(partial[0]["recipients"][1]["status"], "accepted");

        let descending = events.into_iter().rev().collect::<Vec<_>>();
        let result = summarize_messages(&[], &descending, &[], 120);
        assert_eq!(result[0]["status"], "transportAccepted");
        assert_eq!(result[0]["recipients"][0]["status"], "transportAccepted");
        assert_eq!(result[0]["recipients"][1]["status"], "transportAccepted");
        assert_eq!(result[0]["eventCount"], 6);
    }

    #[test]
    fn recipient_retry_success_is_not_overwritten_by_later_schedule() {
        let to = ["external@example.org"];
        let mut events = vec![
            accepted_recipients(&to),
            recipient_event("2", "delivery.rcpt-to-failed", "failed", &to),
        ];
        assert_eq!(
            summarize_messages(&[], &events, &[], 120)[0]["status"],
            "failed"
        );
        events.extend([
            recipient_event("3", "delivery.dsn-temp-fail", "deferred", &to),
            recipient_event("4", "queue.rescheduled", "deferred", &to),
        ]);
        assert_eq!(
            summarize_messages(&[], &events, &[], 120)[0]["status"],
            "deferred"
        );
        events.extend([
            recipient_event("5", "delivery.delivered", "transportAccepted", &to),
            recipient_event("6", "delivery.dsn-success", "transportAccepted", &to),
            recipient_event("7", "queue.rescheduled", "deferred", &to),
        ]);
        events.last_mut().unwrap()["createdAt"] = json!(115);
        assert_eq!(
            summarize_messages(&[], &events, &[], 120)[0]["status"],
            "transportAccepted"
        );
        assert_eq!(
            summarize_messages(&[], &events, &[], 120)[0]["recipients"][0]["lastEventAt"],
            110
        );
    }

    #[test]
    fn scheduling_or_unscoped_legacy_success_never_fabricates_recipient_success() {
        let to = ["admin@bricify.com", "external@example.org"];
        let schedule = recipient_event("3", "queue.rescheduled", "deferred", &to);
        let events = vec![accepted_recipients(&to), schedule.clone()];
        assert_eq!(
            summarize_messages(&[], &events, &[], 120)[0]["status"],
            "accepted"
        );
        assert_eq!(
            summarize_messages(&[], &[schedule], &[], 120)[0]["status"],
            "unknown"
        );
        let mut unscoped = recipient_event("2", "delivery.dsn-success", "transportAccepted", &to);
        unscoped.as_object_mut().unwrap().remove("recipientScope");
        let legacy = vec![accepted_recipients(&to), unscoped];
        let result = summarize_messages(&[], &legacy, &[], 120);
        assert_eq!(result[0]["status"], "accepted");
        assert!(
            result[0]["recipients"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["status"] == "accepted")
        );
    }
}
