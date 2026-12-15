// SPDX-License-Identifier: AGPL-3.0-only
//! Structured-event ingestion is supplementary telemetry, not a compliance journal.
//! SMTP acceptance and archive metadata are committed synchronously with the queue.
use super::*;
use crate::BuildServer;
use std::{sync::Arc, time::Duration};
use trc::{
    Event, EventDetails, EventType, Key,
    ipc::subscriber::{Interests, SubscriberBuilder},
    serializers::json::JsonEventSerializer,
};

pub const OPERATIONS_SUBSCRIBER: &str = "bricify-operations";
pub fn operations_interests() -> Interests {
    let mut interests = Interests::default();
    for event in EventType::variants().iter() {
        if selected(*event) {
            interests.set(event.to_id() as usize)
        }
    }
    interests
}
fn selected(event: EventType) -> bool {
    match event {
        EventType::Queue(_)
        | EventType::MessageIngest(_)
        | EventType::Auth(_)
        | EventType::Security(_) => true,
        EventType::Store(event) => !matches!(
            event,
            trc::StoreEvent::DataWrite
                | trc::StoreEvent::DataIterate
                | trc::StoreEvent::BlobRead
                | trc::StoreEvent::BlobWrite
                | trc::StoreEvent::BlobDelete
                | trc::StoreEvent::SqlQuery
                | trc::StoreEvent::LdapQuery
                | trc::StoreEvent::HttpStoreFetch
                | trc::StoreEvent::AutoExpunge
                | trc::StoreEvent::BlobStorePurged
                | trc::StoreEvent::BlobStoreRecoded
                | trc::StoreEvent::DataStorePurged
                | trc::StoreEvent::DataStoreBackedUp
                | trc::StoreEvent::FoundationdbClusterOpened
                | trc::StoreEvent::AssertValueFailed
        ),
        EventType::Delivery(v) => !matches!(
            v,
            trc::DeliveryEvent::RawInput | trc::DeliveryEvent::RawOutput
        ),
        EventType::Smtp(v) => !matches!(v, trc::SmtpEvent::RawInput | trc::SmtpEvent::RawOutput),
        EventType::Telemetry(trc::TelemetryEvent::EventsDropped) => true,
        _ => false,
    }
}

/// Called after schema verification, before public listeners start.
pub async fn start_operations_worker(server: Server) -> trc::Result<tokio::task::JoinHandle<()>> {
    if server
        .operations_get::<u64>("coverage-start")
        .await?
        .is_none()
    {
        server.operations_put("coverage-start", &now()).await?;
    }
    // Fail startup rather than claiming that archival/operations persistence is ready.
    server.operations_put("worker", &json!({"startedAt":now(),"updatedAt":now(),"status":"running","telemetryDurability":"best-effort","acceptanceDurability":"transactional"})).await?;
    let interests = operations_interests();
    trc::Collector::union_interests(interests.clone());
    let (_, mut rx, _) = SubscriberBuilder::new(OPERATIONS_SUBSCRIBER.into())
        .with_interests(interests)
        .with_lossy(false)
        .register();
    let inner = Arc::downgrade(&server.inner);
    Ok(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry_interval = tokio::time::interval(Duration::from_secs(5));
        retry_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry_events = None;
        loop {
            let Some(inner) = inner.upgrade() else { break };
            let server = inner.build_server();
            tokio::select! {
                events=rx.recv(), if retry_events.is_none()=>{
                    let Some(events)=events else {break};
                    // Keep the current batch across temporary failures. Producer capacity
                    // is finite; dropped-event notices and collector health remain visible.
                    if let Err(err) = server.operations_ingest(&events).await {
                        eprintln!("Bricify operations persistence failed; retaining batch for retry: {err}");
                        let _ = server.operations_put("ingestion-retry",&json!({"active":true,"since":now()})).await;
                        retry_events = Some(events);
                    }
                }
                _=retry_interval.tick(), if retry_events.is_some()=>{
                    if let Some(events) = retry_events.as_ref() {
                        match server.operations_ingest(events).await {
                            Ok(()) => retry_events = None,
                            Err(err) => eprintln!("Bricify operations persistence retry failed: {err}"),
                        }
                    }
                }
                _=interval.tick()=>{
                    if let Err(err)=server.operations_maintenance().await {eprintln!("Bricify operations maintenance failed: {err}");}
                }
            }
        }
    }))
}
impl Server {
    async fn operations_ingest(&self, events: &[Arc<Event<EventDetails>>]) -> trc::Result<()> {
        let config = self.operations_config().await?;
        let mut batch = BatchBuilder::new();
        for event in events {
            let value = serde_json::to_value(JsonEventSerializer::new(event).with_spans())
                .map_err(|_| invalid("Cannot serialize operation event"))?;
            let data = &value["data"];
            let event_name = event.inner.typ.as_str();
            let id = self.operations_id();
            let time = event.inner.timestamp;
            let kind = match event.inner.typ {
                EventType::Delivery(_) => "outbound",
                EventType::Smtp(_) | EventType::MessageIngest(_) | EventType::Queue(_) => "inbound",
                _ => "events",
            };
            let text = |name: &str| max_string(&data[name]);
            let queue = event
                .value_as_uint(Key::QueueId)
                .or_else(|| {
                    event
                        .inner
                        .span
                        .as_ref()
                        .and_then(|span| span.value_as_uint(Key::QueueId))
                })
                .map(|v| v.to_string())
                .unwrap_or_default();
            let span = event
                .value_as_uint(Key::SpanId)
                .or_else(|| {
                    event
                        .inner
                        .span
                        .as_ref()
                        .and_then(|span| span.value_as_uint(Key::SpanId))
                })
                .map(|v| v.to_string())
                .unwrap_or_default();
            let context = if !queue.is_empty() {
                self.operations_get::<Value>(&format!("queue-context/{queue}"))
                    .await?
            } else {
                None
            };
            // Acceptance is authoritative in the queue commit; never add an async duplicate.
            if matches!(
                event.inner.typ,
                EventType::Queue(
                    trc::QueueEvent::MessageQueued
                        | trc::QueueEvent::AuthenticatedMessageQueued
                        | trc::QueueEvent::DsnQueued
                        | trc::QueueEvent::ReportQueued
                        | trc::QueueEvent::AutogeneratedQueued
                )
            ) {
                continue;
            }
            let kind = if matches!(event.inner.typ, EventType::Queue(_)) {
                context
                    .as_ref()
                    .and_then(|c| c["historyKind"].as_str())
                    .unwrap_or(kind)
            } else {
                kind
            };
            let status = if data["code"]
                .as_u64()
                .is_some_and(|code| (400..500).contains(&code))
            {
                "deferred"
            } else {
                event_status(event_name)
            };
            // Only explicitly safe metadata fields are persisted. Raw protocol bodies,
            // authentication tokens, credentials and nested error payloads are excluded.
            let details = event_summary(event.inner.typ, data);
            let to = match &data["to"] {
                Value::Array(values) => values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| clipped(s, 512))
                    .collect::<Vec<_>>(),
                Value::String(s) => vec![clipped(s, 512)],
                _ => vec![],
            };
            let recipient_scope = if to.is_empty() { "envelope" } else { "event" };
            let mut row = json!({"id":id,"createdAt":time,"expiresAt":time+u64::from(config.history_days)*DAY,"queueId":queue,"spanId":span,"direction":if kind=="outbound"{"outbound"}else if kind=="inbound"{"inbound"}else{"system"},"from":text("from"),"to":to,"recipientScope":recipient_scope,"subject":"","status":status,"event":event_name,"details":clipped(&details,1024),"remoteIp":text("remoteIp"),"durability":"telemetry"});
            row["transportHost"] = json!(clipped(&text("hostname"), 253));
            if let Some(context) = &context {
                enrich_from_queue_context(&mut row, context);
            }
            batch.set(class(&format!("{kind}/{time:020}-{id}")), encode(&row)?);
            if event.inner.typ == EventType::Telemetry(trc::TelemetryEvent::EventsDropped) {
                batch.set(class("telemetry-gap"),encode(&json!({"at":time,"warning":"Telemetry events were dropped; delivery event history may be incomplete"}))?);
            }
        }
        batch.set(class("worker"),encode(&json!({"updatedAt":now(),"status":"running","telemetryDurability":"best-effort","acceptanceDurability":"transactional"}))?);
        if !events.is_empty() {
            batch.set(class("snapshot-generation"), encode(&self.operations_id())?);
        }
        batch.set(
            class("ingestion-retry"),
            encode(&json!({"active":false,"updatedAt":now()}))?,
        );
        self.store().write_batch(&mut batch).await?;
        self.inner.data.operations_rows_cache.lock().clear();
        Ok(())
    }
    /// Runs one bounded collector maintenance pass (also used by deployment checks).
    pub async fn operations_maintenance(&self) -> trc::Result<()> {
        // A rule evaluation may race a configuration update. Assert the exact
        // snapshot before creating/updating alerts so a removed rule cannot revive.
        let config_raw = self
            .store()
            .get_value::<RawValue>(key_for("config"))
            .await?;
        let config: OperationsConfig = match &config_raw {
            Some(raw) => serde_json::from_slice(&raw.0)
                .map_err(|_| invalid("Invalid operations configuration"))?,
            None => OperationsConfig::default(),
        };
        config.validate()?;
        let config_assert = config_raw
            .map(|raw| store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(&raw.0)))
            .unwrap_or(store::write::assert::AssertValue::None);
        let time = now();
        let (pending, pending_truncated) = self.operations_pending().await?;
        let (inbound, it) = self.operations_rows("inbound", MAX_SCAN).await?;
        let (outbound, ot) = self.operations_rows("outbound", MAX_SCAN).await?;
        let (events, et) = self.operations_rows("events", MAX_SCAN).await?;
        for rule in &config.alert_rules {
            let cutoff = time.saturating_sub(u64::from(rule.window_minutes) * 60);
            let value = match rule.kind.as_str() {
                "lowDiskSpace" => match disk_available_bytes() {
                    Some(bytes) => bytes,
                    None => continue,
                },
                "queueBacklog" => pending,
                "deliveryFailures" => inbound
                    .iter()
                    .chain(outbound.iter())
                    .chain(events.iter())
                    .filter(|r| {
                        live(r, time)
                            && super::analytics::failure_category(r) == Some("deliveryFailure")
                            && is_recent_failure(r, cutoff)
                    })
                    .count() as u64,
                "storageErrors" => inbound
                    .iter()
                    .chain(outbound.iter())
                    .chain(events.iter())
                    .filter(|r| {
                        live(r, time)
                            && super::analytics::failure_category(r) == Some("storageFailure")
                            && is_recent_failure(r, cutoff)
                    })
                    .count() as u64,
                "securityFailures" => inbound
                    .iter()
                    .chain(outbound.iter())
                    .chain(events.iter())
                    .filter(|r| live(r, time) && is_security_failure(r, cutoff))
                    .count() as u64,
                _ => continue,
            };
            let triggered = rule.enabled
                && if rule.kind == "lowDiskSpace" {
                    value < rule.threshold
                } else {
                    value >= rule.threshold
                };
            let evidence_truncated = match rule.kind.as_str() {
                "queueBacklog" => pending_truncated,
                "lowDiskSpace" => false,
                "storageErrors" => et,
                "securityFailures" => it || et,
                _ => it || ot || et,
            };
            let evaluation = alert_evaluation(rule, value, time, triggered, evidence_truncated);
            let state_key = format!("alert-state/{}", rule.id);
            let old_state = self.operations_get::<Value>(&state_key).await?;
            let state_assert = match &old_state {
                Some(value) => store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(
                    &encode(value)?,
                )),
                None => store::write::assert::AssertValue::None,
            };
            let mut state =
                old_state.unwrap_or_else(|| json!({"activeId":null,"lastTriggeredAt":0}));
            let active_id = state["activeId"].as_str().map(str::to_string);
            let mut batch = BatchBuilder::new();
            batch.assert_value(class("config"), config_assert);
            batch.assert_value(class(&state_key), state_assert);
            if let Some(id) = active_id {
                if let Some(mut row) = self
                    .operations_get::<Value>(&format!("alerts/{id}"))
                    .await?
                {
                    batch.assert_value(
                        class(&format!("alerts/{id}")),
                        store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(
                            &encode(&row)?,
                        )),
                    );
                    let rule_changed = row["latestEvaluation"]["rule"].is_object()
                        && row["latestEvaluation"]["rule"] != evaluation["rule"];
                    row["value"] = json!(value);
                    row["latestEvaluation"] = evaluation.clone();
                    if triggered {
                        row["expiresAt"] = json!(time + u64::from(config.history_days) * DAY);
                    }
                    row["lastEvaluatedAt"] = json!(time);
                    if !triggered {
                        row["status"] = json!("resolved");
                        row["resolvedAt"] = json!(time);
                        row["resolutionReason"] = json!(if !rule.enabled {
                            "ruleDisabled"
                        } else if rule_changed {
                            "ruleChanged"
                        } else {
                            "conditionCleared"
                        });
                        state["activeId"] = Value::Null;
                    }
                    batch.set(class(&format!("alerts/{id}")), encode(&row)?);
                } else {
                    state["activeId"] = Value::Null;
                }
            } else if triggered
                && state["lastTriggeredAt"]
                    .as_u64()
                    .unwrap_or_default()
                    .saturating_add(u64::from(rule.cooldown_minutes) * 60)
                    <= time
            {
                let id = format!("{time:020}-{}", self.operations_id());
                let row = json!({"id":id,"createdAt":time,"expiresAt":time+u64::from(config.history_days)*DAY,"ruleId":rule.id,"name":rule.name,"kind":rule.kind,"value":value,"threshold":rule.threshold,"status":"active","trigger":evaluation,"latestEvaluation":evaluation,"details":if matches!(rule.kind.as_str(),"queueBacklog"|"lowDiskSpace") {"Live threshold reached".to_string()} else {format!("Threshold reached; evaluation window {} minutes",rule.window_minutes)},"truncated":evidence_truncated,"lastEvaluatedAt":time});
                batch.set(class(&format!("alerts/{id}")), encode(&row)?);
                state = json!({"activeId":id,"lastTriggeredAt":time});
            }
            batch.set(class(&state_key), encode(&state)?);
            self.store().write_batch(&mut batch).await?;
        }
        // A removed rule cannot recover through evaluation; resolve its retained
        // incident explicitly while preserving its original trigger evidence.
        let (retained_alerts, _) = self.operations_rows("alerts", MAX_SCAN).await?;
        for mut row in retained_alerts.into_iter().filter(|row| {
            live(row, time)
                && matches!(row["status"].as_str(), Some("active" | "acknowledged"))
                && !config
                    .alert_rules
                    .iter()
                    .any(|rule| row["ruleId"] == rule.id)
        }) {
            let Some(id) = row["id"].as_str().map(str::to_string) else {
                continue;
            };
            let old = encode(&row)?;
            row["status"] = json!("resolved");
            row["resolvedAt"] = json!(time);
            row["resolutionReason"] = json!("ruleRemoved");
            row["lastEvaluatedAt"] = json!(time);
            let mut batch = BatchBuilder::new();
            batch.assert_value(class("config"), config_assert);
            batch.assert_value(
                class(&format!("alerts/{id}")),
                store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(&old)),
            );
            batch.set(class(&format!("alerts/{id}")), encode(&row)?);
            self.store().write_batch(&mut batch).await?;
        }
        // Bound each maintenance transaction, resume next minute if needed. Archive
        // metadata expiry does not explicitly unlink a shared retention reference;
        // the existing blob purge owns expiry of Temporary links.
        let mut batch = BatchBuilder::new();
        for kind in [
            "archive",
            "audit",
            "inbound",
            "outbound",
            "alerts",
            "events",
            "queue-context",
        ] {
            // Records sort by timestamp. Stop at the first still-live record only
            // when the bounded scan is full; retain a cursor for mixed retention.
            let cursor_key = format!("cleanup-cursor/{kind}");
            let prefix = format!("{kind}/");
            let cursor = self
                .operations_get::<String>(&cursor_key)
                .await?
                .unwrap_or_else(|| prefix.clone());
            let begin = key_for(&cursor);
            let mut end = key_for(&prefix);
            end.key.push(255);
            let mut visited = 0usize;
            let mut last = None;
            self.store()
                .iterate(IterateParams::new(begin, end).limit(2000), |key, value| {
                    visited += 1;
                    last = std::str::from_utf8(key.strip_prefix(PREFIX).unwrap_or_default())
                        .ok()
                        .map(str::to_string);
                    let row = serde_json::from_slice::<Value>(value).map_err(|_| {
                        invalid("Corrupt operations record during retention cleanup")
                    })?;
                    if row["expiresAt"]
                        .as_u64()
                        .is_some_and(|expiry| expiry <= time)
                    {
                        batch.clear(ValueClass::Any(AnyClass {
                            subspace: Subspace::System,
                            key: key.to_vec(),
                        }));
                        // The body search index was created in this metadata's exact
                        // transaction; remove it together without loading body bytes.
                        if kind == "archive" {
                            if let Some(id) = row["id"].as_str().filter(|id| valid_id(id)) {
                                batch.clear(class(&format!("archive-text/{id}")));
                            }
                        }
                    }
                    Ok(true)
                })
                .await?;
            // Key extension skips the last visited row on the next pass.
            let next = if visited >= 2000 {
                last.map(|mut s| {
                    s.push('\0');
                    s
                })
                .unwrap_or(prefix.clone())
            } else {
                prefix
            };
            batch.set(class(&cursor_key), encode(&next)?);
        }
        batch.set(class("worker"),encode(&json!({"updatedAt":time,"status":"running","telemetryDurability":"best-effort","acceptanceDurability":"transactional"}))?);
        batch.set(class("snapshot-generation"), encode(&self.operations_id())?);
        self.store().write_batch(&mut batch).await.map(|_| ())
    }
}
// Submission context identifies the origin, never the remote delivery server.
fn enrich_from_queue_context(row: &mut Value, context: &Value) {
    for field in [
        "from",
        "to",
        "subject",
        "messageId",
        "headerTo",
        "headerCc",
        "metadataCaptured",
    ] {
        if row[field].as_str().is_some_and(str::is_empty)
            || row[field].as_array().is_some_and(Vec::is_empty)
            || row[field].is_null()
        {
            row[field] = context[field].clone();
        }
    }
    row["sourceIp"] = context["remoteIp"].clone();
    row["submissionSpanId"] = context["spanId"].clone();
    if row["direction"] == "inbound" && row["remoteIp"].as_str().is_some_and(str::is_empty) {
        row["remoteIp"] = context["remoteIp"].clone();
    }
}

/// Persist SMTP business responses without copying raw protocol/auth payloads.
fn event_summary(event: EventType, data: &Value) -> String {
    let name = event.as_str();
    let authentication =
        name.starts_with("auth.") || name.contains("auth-") || name.ends_with(".auth");
    let business_response =
        !authentication && matches!(event, EventType::Delivery(_) | EventType::Smtp(_));
    let mut parts = Vec::new();
    for key in [
        "code",
        "result",
        "reason",
        "response",
        "domain",
        "hostname",
        "remotePort",
        "details",
    ] {
        if (authentication && matches!(key, "reason" | "response" | "details"))
            || (key == "details" && !business_response)
        {
            continue;
        }
        if let Some(value) = data.get(key).filter(|v| v.is_string() || v.is_number()) {
            parts.push(format!(
                "{key}: {}",
                clipped(
                    &value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_string),
                    256
                )
            ));
        }
    }
    if business_response {
        let cause = &data["causedBy"]["data"];
        let auth_cause = cause["details"]
            .as_str()
            .is_some_and(|s| s.to_ascii_lowercase().contains("auth"));
        for key in ["code", "details", "reason"] {
            if auth_cause && key == "reason" {
                continue;
            }
            if let Some(value) = cause.get(key).filter(|v| v.is_string() || v.is_number()) {
                parts.push(format!(
                    "cause.{key}: {}",
                    clipped(
                        &value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_string),
                        256
                    )
                ));
            }
        }
    }
    clipped(&parts.join("; "), 1024)
}

fn max_string(v: &Value) -> String {
    v.as_str().map(|s| clipped(s, 512)).unwrap_or_default()
}
fn event_status(name: &str) -> &'static str {
    if name.ends_with("delivered") || name == "delivery.dsn-success" {
        "transportAccepted"
    } else if name.contains("rejected")
        || name.contains("blocked")
        || name.contains("denied")
        || name.contains("ban")
        || name.contains("not-allowed")
        || name.contains("unauthorized")
        || name.contains("unauthenticated")
        || name.contains("invalid-sender")
        || name.contains("invalid-recipient")
        || name.contains("message-too-large")
        || name.contains("too-many")
    {
        "rejected"
    } else if name.contains("failed")
        || name.contains("error")
        || name.contains("not-found")
        || name.contains("not-exist")
        || name.contains("not-configured")
        || name.contains("not-supported")
        || name.contains("corruption")
        || name.ends_with("perm-fail")
    {
        "failed"
    } else if name.contains("temp-fail")
        || name.contains("rate-limit")
        || name.contains("concurrency-limit")
    {
        "deferred"
    } else {
        "info"
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn submission_address_is_never_used_as_delivery_endpoint() {
        let context = json!({"remoteIp":"198.51.100.1","spanId":"7","from":"sender@example.test","to":["to@example.test"],"subject":"test"});
        let mut outbound =
            json!({"direction":"outbound","remoteIp":"","from":"","to":[],"subject":""});
        enrich_from_queue_context(&mut outbound, &context);
        assert_eq!(outbound["sourceIp"], "198.51.100.1");
        assert_eq!(outbound["remoteIp"], "");
        outbound["remoteIp"] = json!("203.0.113.25");
        enrich_from_queue_context(&mut outbound, &context);
        assert_eq!(outbound["remoteIp"], "203.0.113.25");
        let mut inbound =
            json!({"direction":"inbound","remoteIp":"","from":"","to":[],"subject":""});
        enrich_from_queue_context(&mut inbound, &context);
        assert_eq!(inbound["remoteIp"], "198.51.100.1");
    }
    #[test]
    fn smtp_response_text_is_preserved_but_auth_payloads_are_not() {
        let event = Arc::new(Event {
            inner: EventDetails {
                typ: EventType::Delivery(trc::DeliveryEvent::RcptToRejected),
                timestamp: 1,
                level: trc::Level::Info,
                span: None,
            },
            keys: vec![
                (Key::Code, trc::Value::UInt(550)),
                (Key::Details, trc::Value::String("Mailbox disabled".into())),
                (Key::Value, trc::Value::String("private-payload".into())),
                (
                    Key::CausedBy,
                    trc::Value::Event(
                        trc::SmtpEvent::Error
                            .into_err()
                            .reason("Recipient rejected"),
                    ),
                ),
            ],
        });
        let json = serde_json::to_value(JsonEventSerializer::new(&event)).unwrap();
        let summary = event_summary(event.inner.typ, &json["data"]);
        assert!(
            summary.contains("550")
                && summary.contains("Mailbox disabled")
                && summary.contains("Recipient rejected")
        );
        assert!(!summary.contains("private-payload"));
        let auth = event_summary(
            EventType::Delivery(trc::DeliveryEvent::AuthFailed),
            &json!({"code":535,"reason":"private-auth-payload","details":"private-auth-payload","response":"private-auth-payload"}),
        );
        assert!(auth.contains("535"));
        assert!(!auth.contains("private-auth-payload"));
    }
    #[test]
    fn raw_protocol_events_are_never_collected() {
        assert!(!selected(EventType::Delivery(trc::DeliveryEvent::RawInput)));
        assert!(!selected(EventType::Smtp(trc::SmtpEvent::RawOutput)));
        assert!(selected(EventType::Queue(trc::QueueEvent::MessageQueued)));
        assert!(!selected(EventType::Store(trc::StoreEvent::DataWrite)));
        assert!(!selected(EventType::Store(trc::StoreEvent::DataIterate)));
        assert!(selected(EventType::Store(trc::StoreEvent::RocksdbError)));
    }
    #[test]
    fn security_alerts_exclude_business_and_storage_failures() {
        let failure = |event: &str| json!({"createdAt":100,"status":"failed","event":event});
        assert!(is_security_failure(&failure("auth.failed"), 90));
        assert!(!is_security_failure(
            &failure("smtp.mailbox-does-not-exist"),
            90
        ));
        assert!(!is_security_failure(&failure("store.rocksdb-error"), 90));
        assert!(!is_security_failure(&failure("auth.failed"), 101));
    }
    #[test]
    fn event_outcomes() {
        assert_eq!(event_status("delivery.delivered"), "transportAccepted");
        // Queue completion also occurs after failures/expiry; it is not an SMTP acknowledgement.
        assert_eq!(event_status("delivery.completed"), "info");
        assert_eq!(event_status("smtp.mailbox-does-not-exist"), "failed");
        assert_eq!(event_status("delivery.rcpt-to-rejected"), "rejected");
        // Rescheduling is internal bookkeeping and can occur after successful
        // recipient delivery; it is not evidence of a deferred recipient.
        assert_eq!(event_status("queue.rescheduled"), "info");
        assert_eq!(event_status("delivery.dsn-success"), "transportAccepted");
        assert_eq!(event_status("smtp.relay-not-allowed"), "rejected");
        assert_eq!(event_status("delivery.dsn-perm-fail"), "failed");
        assert_eq!(event_status("delivery.dsn-temp-fail"), "deferred");
    }
}

/// Available bytes on the configured mail volume, never an invented healthy value.
/// A missing path or unsupported platform is reported as unknown.
pub(super) fn disk_available_bytes() -> Option<u64> {
    disk_capacity().map(|disk| disk.0)
}
/// Available to the process, total capacity, and all free blocks (including reserved).
pub(super) fn disk_capacity() -> Option<(u64, u64, u64)> {
    #[cfg(unix)]
    {
        let path = std::env::var("STALWART_OPERATIONS_DISK_PATH")
            .unwrap_or_else(|_| "/var/lib/stalwart".into());
        let path = std::ffi::CString::new(path).ok()?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: path is NUL-terminated and stat points to valid writable storage.
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return None;
        }
        // SAFETY: successful statvfs initialized the entire output structure.
        let stat = unsafe { stat.assume_init() };
        Some((
            (stat.f_bavail as u64).checked_mul(stat.f_frsize as u64)?,
            (stat.f_blocks as u64).checked_mul(stat.f_frsize as u64)?,
            (stat.f_bfree as u64).checked_mul(stat.f_frsize as u64)?,
        ))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn alert_evaluation(
    rule: &AlertRule,
    value: u64,
    time: u64,
    triggered: bool,
    truncated: bool,
) -> Value {
    let live_measurement = matches!(rule.kind.as_str(), "queueBacklog" | "lowDiskSpace");
    json!({"at":time,"value":value,"threshold":rule.threshold,"windowMinutes":rule.window_minutes,"after":if live_measurement {time}else{time.saturating_sub(u64::from(rule.window_minutes)*60)},"before":time.saturating_add(1),"rule":rule,"measurement":if live_measurement {"live"}else{"events"},"triggered":triggered,"truncated":truncated})
}

fn is_recent_failure(row: &Value, cutoff: u64) -> bool {
    row["createdAt"].as_u64().is_some_and(|t| t >= cutoff)
        && matches!(row["status"].as_str(), Some("failed" | "rejected"))
}
fn is_security_failure(row: &Value, cutoff: u64) -> bool {
    is_recent_failure(row, cutoff)
        && super::analytics::failure_category(row) == Some("securityFailure")
}
