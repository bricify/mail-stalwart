// SPDX-License-Identifier: AGPL-3.0-only
//! Bricify's independently implemented, persistent mail operations ledger.
//! This namespace is deliberately separate from registry schema objects.

mod analytics;
mod correlation;
mod health;
mod worker;

use crate::Server;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use store::{
    IterateParams, Key, Subspace, ValueKey,
    write::{
        AnyClass, AnyKey, BatchBuilder, BlobLink, BlobOp, ValueClass, blob::BlobLinkValue, now,
        serialize::RawValue,
    },
};
use types::blob_hash::BlobHash;

pub use correlation::OperationsMessageMetadata;
pub use worker::{OPERATIONS_SUBSCRIBER, operations_interests, start_operations_worker};
const PREFIX: &[u8] = b"\xffbricify.operations.v1/";
const MAX_SCAN: usize = 100_000;
const MAX_QUERY_BYTES: usize = 16 * 1024 * 1024;
const DAY: u64 = 86_400;
/// At most four collections, each bounded by MAX_QUERY_BYTES before admission.
/// Arc snapshots are shared by concurrent dashboard, summary and trace requests.
pub type OperationsSnapshotCache = Vec<(
    String,
    u64,
    Option<String>,
    std::sync::Arc<Vec<Value>>,
    bool,
)>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OperationsConfig {
    pub history_days: u32,
    pub audit_days: u32,
    pub archive_days: u32,
    pub archive_enabled: bool,
    pub alert_rules: Vec<AlertRule>,
}
impl Default for OperationsConfig {
    fn default() -> Self {
        Self {
            history_days: 90,
            audit_days: 365,
            archive_days: 365,
            archive_enabled: true,
            alert_rules: vec![
                AlertRule::new(
                    "delivery-failures",
                    "Delivery failures",
                    "deliveryFailures",
                    5,
                ),
                AlertRule::new("queue-backlog", "Queue backlog", "queueBacklog", 100),
                AlertRule::new("storage-errors", "Storage errors", "storageErrors", 1),
                AlertRule::new(
                    "security-failures",
                    "Security failures",
                    "securityFailures",
                    20,
                ),
                AlertRule::new(
                    "low-disk",
                    "Low disk space (bytes)",
                    "lowDiskSpace",
                    1024 * 1024 * 1024,
                ),
            ],
        }
    }
}
impl OperationsConfig {
    pub fn validate(&self) -> trc::Result<()> {
        if [self.history_days, self.audit_days, self.archive_days]
            .iter()
            .any(|d| !(1..=36500).contains(d))
            || self.alert_rules.len() > 64
        {
            return Err(invalid(
                "Retention must be 1–36500 days; at most 64 alert rules",
            ));
        }
        let mut ids = std::collections::HashSet::new();
        for rule in &self.alert_rules {
            if rule.id.is_empty()
                || rule.id.len() > 64
                || !rule
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || !ids.insert(&rule.id)
                || rule.name.is_empty()
                || rule.name.len() > 128
                || !matches!(
                    rule.kind.as_str(),
                    "deliveryFailures"
                        | "queueBacklog"
                        | "storageErrors"
                        | "securityFailures"
                        | "lowDiskSpace"
                )
                || rule.threshold == 0
                || rule.window_minutes == 0
                || rule.window_minutes > 10080
                || rule.cooldown_minutes == 0
                || rule.cooldown_minutes > 10080
            {
                return Err(invalid("Invalid or duplicate alert rule"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub threshold: u64,
    pub window_minutes: u32,
    pub cooldown_minutes: u32,
    pub enabled: bool,
}
impl AlertRule {
    fn new(id: &str, name: &str, kind: &str, threshold: u64) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            kind: kind.into(),
            threshold,
            window_minutes: 15,
            cooldown_minutes: 30,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OperationsQuery {
    pub text: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub after: Option<String>,
    pub before: Option<String>,
    pub status: Option<String>,
    pub direction: Option<String>,
    pub queue_id: Option<String>,
    pub span_id: Option<String>,
    pub message_id: Option<String>,
    pub category: Option<String>,
    /// Minutes east of UTC. Explicit fixed offsets avoid server-local timezone drift.
    pub timezone_offset: i32,
    pub bucket: Option<String>,
    pub page: usize,
    pub limit: usize,
}
impl Default for OperationsQuery {
    fn default() -> Self {
        Self {
            text: None,
            from: None,
            to: None,
            after: None,
            before: None,
            status: None,
            direction: None,
            queue_id: None,
            span_id: None,
            message_id: None,
            category: None,
            timezone_offset: 0,
            bucket: None,
            page: 0,
            limit: 50,
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveRecord {
    pub id: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub queue_id: String,
    pub span_id: String,
    pub direction: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub blob_hash: String,
    pub size: u64,
    pub status: String,
}
impl ArchiveRecord {
    pub fn hash(&self) -> trc::Result<BlobHash> {
        if self.blob_hash.len() != 64 {
            return Err(invalid("Invalid archived blob hash"));
        }
        let mut hash = [0u8; 32];
        for (out, pair) in hash
            .iter_mut()
            .zip(self.blob_hash.as_bytes().chunks_exact(2))
        {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                _ => None,
            };
            *out = digit(pair[0])
                .zip(digit(pair[1]))
                .map(|(a, b)| a * 16 + b)
                .ok_or_else(|| invalid("Invalid archived blob hash"))?;
        }
        Ok(BlobHash(hash))
    }
}

/// Audit privileged management reads even when the administrator owns the mailbox.
/// Restricted mail-only OAuth tokens do not carry the impersonation permission.
impl crate::auth::AccessToken {
    pub fn operations_requires_mail_audit(&self, target_account_id: u32) -> bool {
        self.has_permission(registry::schema::enums::Permission::Impersonate)
            || target_account_id != self.account_id()
    }
}

pub trait OperationsApi: Sync + Send {
    fn operations_config(&self) -> impl Future<Output = trc::Result<OperationsConfig>> + Send;
    fn operations_save_config(
        &self,
        config: OperationsConfig,
    ) -> impl Future<Output = trc::Result<()>> + Send;
    fn operations_query(
        &self,
        kind: &str,
        query: OperationsQuery,
    ) -> impl Future<Output = trc::Result<Value>> + Send;
    fn operations_audit(
        &self,
        actor: u32,
        remote_ip: &str,
        action: &str,
        target: &str,
        outcome: &str,
    ) -> impl Future<Output = trc::Result<()>> + Send;
    fn operations_archive(
        &self,
        id: &str,
    ) -> impl Future<Output = trc::Result<Option<ArchiveRecord>>> + Send;
    fn operations_ack_alert(&self, id: &str) -> impl Future<Output = trc::Result<()>> + Send;
}
impl OperationsApi for Server {
    async fn operations_config(&self) -> trc::Result<OperationsConfig> {
        let config: OperationsConfig = self.operations_get("config").await?.unwrap_or_default();
        config.validate()?;
        Ok(config)
    }
    async fn operations_save_config(&self, config: OperationsConfig) -> trc::Result<()> {
        config.validate()?;
        let old = self.operations_config().await?;
        let mut batch = BatchBuilder::new();
        for rule in old.alert_rules.iter().filter(|old| {
            !config
                .alert_rules
                .iter()
                .any(|new| new.id == old.id && new.enabled)
        }) {
            let state_key = format!("alert-state/{}", rule.id);
            let previous = self.operations_get::<Value>(&state_key).await?;
            let assertion = match &previous {
                Some(value) => store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(
                    &encode(value)?,
                )),
                None => store::write::assert::AssertValue::None,
            };
            batch.assert_value(class(&state_key), assertion);
            if let Some(mut state) = previous {
                if let Some(id) = state["activeId"].as_str() {
                    if let Some(mut row) = self
                        .operations_get::<Value>(&format!("alerts/{id}"))
                        .await?
                    {
                        row["status"] = json!("resolved");
                        row["resolvedAt"] = json!(now());
                        row["resolution"] = json!("Rule disabled or removed");
                        row["resolutionReason"] =
                            json!(if config.alert_rules.iter().any(|new| new.id == rule.id) {
                                "ruleDisabled"
                            } else {
                                "ruleRemoved"
                            });
                        batch.set(class(&format!("alerts/{id}")), encode(&row)?);
                    }
                }
                state["activeId"] = Value::Null;
                batch.set(class(&state_key), encode(&state)?);
            }
        }
        batch.set(class("config"), encode(&config)?);
        batch.set(class("snapshot-generation"), encode(&self.operations_id())?);
        self.store().write_batch(&mut batch).await.map(|_| ())
    }
    async fn operations_query(&self, kind: &str, query: OperationsQuery) -> trc::Result<Value> {
        if !matches!(
            kind,
            "dashboard"
                | "messages"
                | "events"
                | "inbound"
                | "outbound"
                | "archive"
                | "audit"
                | "alerts"
        ) {
            return Err(invalid("Unknown operations collection"));
        }
        let config = self.operations_config().await?;
        let coverage = self.operations_get::<u64>("coverage-start").await?;
        if kind == "dashboard" {
            return self.operations_dashboard(&query, coverage, &config).await;
        }
        if kind == "messages" {
            return self.operations_messages(query).await;
        }
        let bounds = query.bounds()?;
        if query.category.as_deref().is_some_and(|c| {
            !matches!(
                c,
                "deliveryFailure"
                    | "nonDeliveryFailure"
                    | "inboundRejection"
                    | "securityFailure"
                    | "storageFailure"
                    | "otherFailure"
            )
        }) {
            return Err(invalid("Unknown event category"));
        }
        let (mut rows, mut truncated) = self.operations_rows_range(kind, MAX_SCAN, bounds).await?;
        if kind == "events" {
            for source in ["inbound", "outbound"] {
                let (more, partial) = self.operations_rows_range(source, MAX_SCAN, bounds).await?;
                rows.extend(more);
                truncated |= partial;
            }
            rows.sort_by_key(|r| std::cmp::Reverse(r["createdAt"].as_u64().unwrap_or_default()));
        }
        let time = now();
        let mut items = Vec::new();
        let mut total = 0usize;
        let limit = query.limit.clamp(1, 100);
        let offset = query
            .page
            .checked_mul(limit)
            .filter(|offset| *offset <= 1_000_000)
            .ok_or_else(|| invalid("Page is too large"))?;
        // Validate filters even for an empty collection.
        let bounds = query.bounds()?;
        if [
            &query.text,
            &query.from,
            &query.to,
            &query.status,
            &query.direction,
            &query.queue_id,
        ]
        .iter()
        .any(|s| s.as_ref().is_some_and(|s| s.len() > 4096))
        {
            return Err(invalid("Query filter too long"));
        }
        let mut searched_bytes = 0usize;
        for mut row in rows {
            let mut metadata_query = query.clone();
            if kind == "archive" {
                metadata_query.text = None;
            }
            if !live(&row, time) || !matches_query(&row, &metadata_query, bounds) {
                continue;
            }
            if kind == "archive"
                && query.text.as_ref().is_some_and(|s| !s.is_empty())
                && !matches_query(&row, &query, bounds)
            {
                let id = row["id"].as_str().unwrap_or_default();
                if let Some(raw) = self
                    .store()
                    .get_value::<RawValue>(key_for(&format!("archive-text/{id}")))
                    .await?
                {
                    searched_bytes = searched_bytes.saturating_add(raw.0.len());
                    if searched_bytes > MAX_QUERY_BYTES {
                        truncated = true;
                        break;
                    }
                    let body: Value = serde_json::from_slice(&raw.0)
                        .map_err(|_| invalid("Invalid archive search data"))?;
                    row["searchText"] = body["text"].clone();
                }
                if !matches_query(&row, &query, bounds) {
                    continue;
                }
            }
            if total >= offset && items.len() < limit {
                let mut row = row;
                if let Some(object) = row.as_object_mut() {
                    object.remove("searchText");
                }
                items.push(row)
            }
            total += 1;
        }
        Ok(
            json!({"items":items,"total":total,"page":query.page,"limit":limit,"coverageStart":coverage,"truncated":truncated,"collectionWarnings":self.operations_warnings().await?,"collector":self.operations_get::<Value>("worker").await?,"telemetryGap":self.operations_get::<Value>("telemetry-gap").await?,"retentionDays":match kind {"audit"=>config.audit_days,"archive"=>config.archive_days,_=>config.history_days}}),
        )
    }
    async fn operations_audit(
        &self,
        actor: u32,
        remote_ip: &str,
        action: &str,
        target: &str,
        outcome: &str,
    ) -> trc::Result<()> {
        let config = self.operations_config().await?;
        let id = self.operations_id();
        let time = now();
        // Human identity is a bounded historical label, not an authorization input.
        // An unavailable/removed principal must not erase its immutable actor id.
        let identity = self.try_account(actor).await.ok().flatten();
        let actor_name = identity
            .as_ref()
            .map(|account| clipped(account.description.as_deref().unwrap_or(&account.name), 256));
        let actor_email = identity.as_ref().map(|account| clipped(&account.name, 512));
        self.operations_put(&format!("audit/{time:020}-{id}"),&json!({"id":id,"createdAt":time,"expiresAt":time+u64::from(config.audit_days)*DAY,"actor":actor,"actorName":actor_name,"actorEmail":actor_email,"remoteIp":clipped(remote_ip,64),"action":clipped(action,128),"target":clipped(target,256),"outcome":clipped(outcome,256)})).await
    }
    async fn operations_archive(&self, id: &str) -> trc::Result<Option<ArchiveRecord>> {
        if !valid_id(id) {
            return Err(invalid("Invalid archive id"));
        }
        let record = self
            .operations_get::<ArchiveRecord>(&format!("archive/{id}"))
            .await?;
        Ok(record.filter(|r| r.expires_at > now()))
    }
    async fn operations_ack_alert(&self, id: &str) -> trc::Result<()> {
        if !valid_id(id) {
            return Err(invalid("Invalid alert id"));
        }
        let Some(mut row) = self
            .operations_get::<Value>(&format!("alerts/{id}"))
            .await?
        else {
            return Err(trc::ResourceEvent::NotFound.into_err());
        };
        if row["status"] != "active" || !live(&row, now()) {
            return Err(invalid(
                "Only an active unexpired alert can be acknowledged",
            ));
        }
        let previous = encode(&row)?;
        row["status"] = json!("acknowledged");
        row["acknowledgedAt"] = json!(now());
        let mut batch = BatchBuilder::new();
        let key = class(&format!("alerts/{id}"));
        batch.assert_value(
            key.clone(),
            store::write::assert::AssertValue::Hash(xxhash_rust::xxh3::xxh3_64(&previous)),
        );
        batch.set(key, encode(&row)?);
        self.store().write_batch(&mut batch).await.map(|_| ())
    }
}

impl Server {
    /// Adds an independent retention reference and metadata to the SAME queue commit.
    /// The queue's normal BlobLink::Id cleanup cannot remove this reference.
    pub async fn operations_archive_queue(
        &self,
        batch: &mut BatchBuilder,
        queue_id: u64,
        span_id: u64,
        direction: &str,
        remote_ip: &str,
        from: &str,
        to: Vec<String>,
        subject: String,
        search_text: String,
        hash: &BlobHash,
        size: u64,
    ) -> trc::Result<()> {
        self.operations_archive_queue_with_metadata(
            batch,
            queue_id,
            span_id,
            direction,
            remote_ip,
            from,
            to,
            subject,
            search_text,
            hash,
            size,
            OperationsMessageMetadata::default(),
        )
        .await
    }

    pub async fn operations_archive_queue_with_metadata(
        &self,
        batch: &mut BatchBuilder,
        queue_id: u64,
        span_id: u64,
        direction: &str,
        remote_ip: &str,
        from: &str,
        to: Vec<String>,
        subject: String,
        search_text: String,
        hash: &BlobHash,
        size: u64,
        metadata: OperationsMessageMetadata,
    ) -> trc::Result<()> {
        let config = self.operations_config().await?;
        let time = now();
        let event = match direction {
            "outbound" => "queue.authenticated-message-queued",
            "system" => "queue.autogenerated-queued",
            _ => "queue.message-queued",
        };
        let kind = if direction == "outbound" || direction == "system" {
            "outbound"
        } else {
            "inbound"
        };
        let mut accepted = json!({"id":format!("{time:020}-{queue_id:020}"),"createdAt":time,"expiresAt":time+u64::from(config.history_days)*DAY,"queueId":queue_id.to_string(),"spanId":span_id.to_string(),"direction":direction,"from":clipped(from,512),"to":to,"subject":clipped(&subject,1024),"status":"accepted","event":event,"details":"Message committed to mail queue","remoteIp":remote_ip,"durability":"transactional"});
        metadata.enrich(&mut accepted);
        // The generation changes in the SAME transaction as acceptance. A request
        // between archive_queue() and queue commit cannot cache the old ledger forever.
        batch.set(class("snapshot-generation"), encode(&self.operations_id())?);
        batch.set(
            class(&format!("{kind}/{time:020}-{queue_id:020}")),
            encode(&accepted)?,
        );
        let mut context = accepted.clone();
        context["historyKind"] = json!(kind);
        batch.set(
            class(&format!("queue-context/{queue_id}")),
            encode(&context)?,
        );
        if !config.archive_enabled {
            return Ok(());
        }
        let id = format!("{time:020}-{queue_id:020}");
        let record = ArchiveRecord {
            id: id.clone(),
            created_at: time,
            expires_at: time + u64::from(config.archive_days) * DAY,
            queue_id: queue_id.to_string(),
            span_id: span_id.to_string(),
            direction: direction.into(),
            from: clipped(from, 512),
            to: to.into_iter().map(|s| clipped(&s, 512)).collect(),
            subject: clipped(&subject, 1024),
            blob_hash: hash.to_hex(),
            size,
            status: "archived".into(),
        };
        // Encode the global retention link explicitly: callers may currently be
        // writing another account's properties, and we must not alter that cursor.
        let retention_link = ValueKey {
            account_id: u32::MAX,
            collection: 0,
            document_id: 0,
            class: ValueClass::Blob(BlobOp::Link {
                hash: hash.clone(),
                to: BlobLink::Temporary {
                    until: record.expires_at,
                },
            }),
        };
        batch.set(
            ValueClass::Any(AnyClass {
                subspace: Subspace::BlobLink,
                key: retention_link.serialize(0),
            }),
            BlobLinkValue::new(size),
        );
        let mut record_value =
            serde_json::to_value(&record).map_err(|_| invalid("Cannot encode archive metadata"))?;
        metadata.enrich(&mut record_value);
        batch.set(class(&format!("archive/{id}")), encode(&record_value)?);
        batch.set(
            class(&format!("archive-text/{id}")),
            encode(&json!({"expiresAt":record.expires_at,"text":search_text}))?,
        );
        Ok(())
    }
    async fn operations_warnings(&self) -> trc::Result<Vec<String>> {
        let mut warnings=vec!["SMTP queue acceptance and archive records are transactional. Detailed delivery traces are best-effort and may be incomplete after crashes or overload.".into()];
        if self
            .operations_get::<Value>("telemetry-gap")
            .await?
            .is_some()
        {
            warnings.push("The telemetry collector reported dropped events; detailed history has a known gap.".into());
        }
        let worker = self.operations_get::<Value>("worker").await?;
        if !worker
            .as_ref()
            .and_then(|w| w["updatedAt"].as_u64())
            .is_some_and(|time| time.saturating_add(180) >= now())
        {
            warnings.push("The operations collector heartbeat is missing or stale.".into());
        }
        if worker::disk_available_bytes().is_none() {
            warnings.push("Mail-volume free space is unknown; configure STALWART_OPERATIONS_DISK_PATH to an existing mail-data mount.".into());
        }
        if self
            .operations_get::<Value>("ingestion-retry")
            .await?
            .is_some_and(|state| state["active"] == true)
        {
            warnings.push("Event ingestion is retrying a retained batch; delivery telemetry may be delayed while maintenance continues.".into());
        }
        Ok(warnings)
    }
    fn operations_id(&self) -> String {
        format!("{:020}", self.inner.data.registry_id_gen.generate())
    }
    async fn operations_get<T: DeserializeOwned>(&self, key: &str) -> trc::Result<Option<T>> {
        self.store()
            .get_value::<RawValue>(key_for(key))
            .await?
            .map(|bytes| {
                serde_json::from_slice(&bytes.0)
                    .map_err(|_| invalid("Invalid operations store data"))
            })
            .transpose()
    }
    async fn operations_put<T: Serialize>(&self, key: &str, value: &T) -> trc::Result<()> {
        let mut batch = BatchBuilder::new();
        batch.set(class(key), encode(value)?);
        self.store().write_batch(&mut batch).await.map(|_| ())
    }
    async fn operations_rows(&self, kind: &str, limit: usize) -> trc::Result<(Vec<Value>, bool)> {
        self.operations_rows_range(kind, limit, (None, None)).await
    }
    async fn operations_snapshot(
        &self,
        kind: &str,
    ) -> trc::Result<(std::sync::Arc<Vec<Value>>, bool)> {
        let generation = self.operations_get::<String>("snapshot-generation").await?;
        let time = now();
        let cached = {
            self.inner
                .data
                .operations_rows_cache
                .lock()
                .iter()
                .find(|(name, at, version, _, _)| {
                    name == kind && *version == generation && at.saturating_add(60) > time
                })
                .map(|(_, _, _, rows, truncated)| (rows.clone(), *truncated))
        };
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let (rows, truncated) = self.operations_rows(kind, MAX_SCAN).await?;
        let rows = std::sync::Arc::new(rows);
        // Do not admit a snapshot if a concurrent committed write changed it.
        if self.operations_get::<String>("snapshot-generation").await? == generation {
            let mut cache = self.inner.data.operations_rows_cache.lock();
            cache.retain(|(name, at, version, _, _)| {
                name != kind && *version == generation && at.saturating_add(60) > time
            });
            if cache.len() >= 4 {
                cache.remove(0);
            }
            cache.push((kind.into(), time, generation, rows.clone(), truncated));
        }
        Ok((rows, truncated))
    }
    async fn operations_rows_range(
        &self,
        kind: &str,
        limit: usize,
        bounds: (Option<u64>, Option<u64>),
    ) -> trc::Result<(Vec<Value>, bool)> {
        let prefix = format!("{kind}/");
        let begin = key_for(
            &bounds
                .0
                .map(|t| format!("{prefix}{t:020}"))
                .unwrap_or_else(|| prefix.clone()),
        );
        let end = if let Some(time) = bounds.1 {
            key_for(&format!("{prefix}{time:020}"))
        } else {
            let mut end = key_for(&prefix);
            end.key.push(255);
            end
        };
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut byte_limit = false;
        self.store()
            .iterate(
                IterateParams::new(begin, end).descending().limit(limit + 1),
                |_, value| {
                    bytes = bytes.saturating_add(value.len());
                    if bytes > MAX_QUERY_BYTES {
                        byte_limit = true;
                        return Ok(false);
                    }
                    let mut row = serde_json::from_slice::<Value>(value)
                        .map_err(|_| invalid("Invalid operations store data"))?;
                    // Read projection only: old collectors labeled queue bookkeeping
                    // as deferred. Keep persisted evidence unchanged while displaying
                    // its correct scheduling semantics in lists and message traces.
                    if row["event"] == "queue.rescheduled" {
                        row["status"] = json!("info");
                    }
                    rows.push(row);
                    Ok(rows.len() <= limit)
                },
            )
            .await?;
        let truncated = rows.len() > limit || byte_limit;
        rows.truncate(limit);
        Ok((rows, truncated))
    }
    async fn operations_pending(&self) -> trc::Result<(u64, bool)> {
        let mut total = 0u64;
        self.store()
            .iterate(
                IterateParams::new(
                    AnyKey {
                        subspace: Subspace::QueueMessage,
                        key: vec![0],
                    },
                    AnyKey {
                        subspace: Subspace::QueueMessage,
                        key: vec![255; 32],
                    },
                )
                .no_values()
                .limit(MAX_SCAN + 1),
                |_, _| {
                    total += 1;
                    Ok(total <= MAX_SCAN as u64)
                },
            )
            .await?;
        Ok((total.min(MAX_SCAN as u64), total > MAX_SCAN as u64))
    }
}
fn encode<T: Serialize>(value: &T) -> trc::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid("Cannot encode operations data"))
}
fn key_for(key: &str) -> AnyKey<Vec<u8>> {
    let mut out = PREFIX.to_vec();
    out.extend_from_slice(key.as_bytes());
    AnyKey {
        subspace: Subspace::System,
        key: out,
    }
}
fn class(key: &str) -> ValueClass {
    let key = key_for(key);
    ValueClass::Any(AnyClass {
        subspace: key.subspace,
        key: key.key,
    })
}
fn invalid(message: &str) -> trc::Error {
    trc::ResourceEvent::BadParameters
        .into_err()
        .details(message.to_owned())
}
fn clipped(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}
fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}
fn live(row: &Value, time: u64) -> bool {
    row["expiresAt"]
        .as_u64()
        .is_some_and(|expiry| expiry > time)
}
impl OperationsQuery {
    fn bounds(&self) -> trc::Result<(Option<u64>, Option<u64>)> {
        let parse = |s: &Option<String>| {
            s.as_ref()
                .map(|s| {
                    parse_time(s)
                        .ok_or_else(|| invalid("Invalid time filter; use Unix seconds or RFC3339"))
                })
                .transpose()
        };
        let bounds = (parse(&self.after)?, parse(&self.before)?);
        if bounds.0.zip(bounds.1).is_some_and(|(a, b)| a > b) {
            return Err(invalid("Start time is after end time"));
        }
        Ok(bounds)
    }
}
fn parse_time(value: &str) -> Option<u64> {
    if let Ok(time) = value.parse::<u64>() {
        return Some(time);
    }
    let value = if value.len() == 10 {
        format!("{value}T00:00:00Z")
    } else {
        value.into()
    };
    let time = mail_parser::DateTime::parse_rfc3339(&value)?.to_timestamp();
    u64::try_from(time).ok()
}
fn matches_query(row: &Value, query: &OperationsQuery, bounds: (Option<u64>, Option<u64>)) -> bool {
    let time = row["createdAt"].as_u64().unwrap_or_default();
    if bounds.0.is_some_and(|a| time < a) || bounds.1.is_some_and(|b| time >= b) {
        return false;
    }
    if query
        .queue_id
        .as_ref()
        .is_some_and(|id| row["queueId"].as_str() != Some(id))
    {
        return false;
    }
    if query.span_id.as_ref().is_some_and(|id| {
        row["spanId"].as_str() != Some(id) && row["submissionSpanId"].as_str() != Some(id)
    }) {
        return false;
    }
    if let Some(id) = query.message_id.as_deref() {
        let expected = correlation::normalized_message_id(id);
        let actual = row["messageId"]
            .as_str()
            .and_then(correlation::normalized_message_id);
        if expected.is_none() || expected != actual {
            return false;
        }
    }
    if let Some(category) = query.category.as_deref() {
        let actual = analytics::failure_category(row);
        if if category == "nonDeliveryFailure" {
            actual.is_none() || actual == Some("deliveryFailure")
        } else {
            actual != Some(category)
        } {
            return false;
        }
    }
    let contains = |value: &Value, filter: &Option<String>| {
        filter
            .as_ref()
            .is_none_or(|f| value.to_string().to_lowercase().contains(&f.to_lowercase()))
    };
    if !contains(&row["from"], &query.from) || !contains(&row["to"], &query.to) {
        return false;
    }
    if query
        .status
        .as_ref()
        .is_some_and(|s| row["status"].as_str() != Some(s))
        || query
            .direction
            .as_ref()
            .is_some_and(|d| row["direction"].as_str() != Some(d))
    {
        return false;
    }
    if let Some(text) = &query.text {
        let text = text.to_lowercase();
        // Never search raw body/credentials; only whitelisted metadata columns.
        if ![
            "id",
            "from",
            "to",
            "subject",
            "details",
            "event",
            "queueId",
            "spanId",
            "messageId",
            "action",
            "actor",
            "target",
            "outcome",
            "name",
            "searchText",
        ]
        .iter()
        .any(|k| row[k].to_string().to_lowercase().contains(&text))
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privileged_own_mail_and_cross_account_access_require_audit() {
        use crate::auth::{AccessToken, TokenScope, oauth::scope::OAuthScopes};
        use registry::schema::enums::Permission;
        let personal = AccessToken::from_permissions(7, []);
        assert!(!personal.operations_requires_mail_audit(7));
        assert!(personal.operations_requires_mail_audit(8));
        let admin = AccessToken::from_permissions(7, [Permission::Impersonate]);
        assert!(admin.operations_requires_mail_audit(7));
        assert!(
            admin
                .clone()
                .with_token_scope(Some(TokenScope::External {
                    scopes: OAuthScopes::FULL
                }))
                .operations_requires_mail_audit(7)
        );
        assert!(
            !admin
                .with_token_scope(Some(TokenScope::External {
                    scopes: OAuthScopes::MAIL
                }))
                .operations_requires_mail_audit(7)
        );
    }
    #[test]
    fn config_rejects_invalid_retention_and_duplicate_rules() {
        let mut c = OperationsConfig::default();
        assert!(c.validate().is_ok());
        c.archive_days = 0;
        assert!(c.validate().is_err());
        c.archive_days = 365;
        c.alert_rules.push(c.alert_rules[0].clone());
        assert!(c.validate().is_err());
    }
    #[test]
    fn filtering_respects_envelope_status_and_exclusive_end() {
        let row = json!({"createdAt":100,"from":"sender@example.test","to":["user@example.test"],"status":"accepted","subject":"Invoice","expiresAt":200});
        let q = OperationsQuery {
            text: Some("invoice".into()),
            to: Some("USER@".into()),
            ..Default::default()
        };
        assert!(matches_query(&row, &q, (Some(100), Some(101))));
        assert!(!matches_query(&row, &q, (None, Some(100))));
        assert!(!live(&row, 200));
    }
    #[test]
    fn namespace_and_ids_are_safe() {
        assert!(key_for("audit/a").key.starts_with(PREFIX));
        assert!(!valid_id("../config"));
        assert!(!valid_id("1/2"));
        assert!(valid_id("000123-000456"));
    }
    #[test]
    fn time_filters_validate() {
        assert_eq!(parse_time("1970-01-02"), Some(DAY));
        assert_eq!(parse_time("1970-01-02T01:00:00+01:00"), Some(DAY));
        assert_eq!(parse_time("invalid"), None);
    }
    #[test]
    fn hash_round_trip_and_corrupt_rejection() {
        let hash = BlobHash::generate(b"test");
        let mut r = ArchiveRecord {
            id: String::new(),
            created_at: 0,
            expires_at: 0,
            queue_id: String::new(),
            span_id: String::new(),
            direction: String::new(),
            from: String::new(),
            to: vec![],
            subject: String::new(),
            blob_hash: hash.to_hex(),
            size: 0,
            status: String::new(),
        };
        assert_eq!(r.hash().unwrap(), hash);
        r.blob_hash.replace_range(0..1, "z");
        assert!(r.hash().is_err());
    }
}
