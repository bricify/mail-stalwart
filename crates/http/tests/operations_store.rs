// SPDX-License-Identifier: AGPL-3.0-only

//! Exercises the real operations API against the community store engine.
//! No network listeners, SMTP sender or production stores are started.

use common::{
    Caches, Core, Data, Inner, Server,
    brand::{BrandScope, email::EmailLogo},
    config::storage::Storage,
    manager::boot::build_ipc,
    operations::{AlertRule, ArchiveRecord, OperationsApi, OperationsConfig, OperationsQuery},
    operations_brand::{BrandConfig, OperationsBrandApi},
};
use std::{path::PathBuf, sync::Arc};
use store::{
    RegistryStore, Store, Subspace, ValueKey,
    backend::ephemeral::EphemeralStore,
    registry::bootstrap::Bootstrap,
    write::{
        AnyClass, AnyKey, BatchBuilder, BlobLink, BlobOp, QueueClass, ValueClass,
        blob::BlobLinkValue, now, serialize::RawValue,
    },
};
use types::{blob::BlobClass, blob_hash::BlobHash};

struct TempConfig(PathBuf);

#[test]
fn operations_exact_message_and_attempt_span_keep_full_recipient_context() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();let server=test_server(store.clone()).await;let time=now();
        let raw=b"To: admin@bricify.com\r\nCc: external@example.org\r\nMessage-ID: <ExactCase@example.org>\r\n\r\nsynthetic";
        let parsed=mail_parser::MessageParser::default().parse(raw).unwrap();
        let metadata=common::operations::OperationsMessageMetadata::from_message(&parsed);
        let mut batch=BatchBuilder::new();
        server.operations_archive_queue_with_metadata(&mut batch,4242,7,"outbound","127.0.0.1","sender@example.org",vec!["admin@bricify.com".into(),"external@example.org".into()],"test".into(),"synthetic".into(),&BlobHash::generate(raw),raw.len() as u64,metadata).await.unwrap();
        store.write_batch(&mut batch).await.unwrap();
        for (id,span,address,host) in [("02","98","admin@bricify.com","localhost"),("03","99","external@example.org","mail.smtp2go.com")] {
            put_operations_row(&store,"outbound",id,serde_json::json!({"id":id,"queueId":"4242","spanId":span,"createdAt":time,"expiresAt":time+3600,"event":"delivery.dsn-success","status":"transportAccepted","recipientScope":"event","transportHost":host,"to":[address]})).await;
        }
        for query in [OperationsQuery{message_id:Some("<ExactCase@example.org>".into()),..Default::default()},OperationsQuery{span_id:Some("99".into()),..Default::default()}] {
            let result=server.operations_query("messages",query).await.unwrap();
            assert_eq!(result["total"],1);assert_eq!(result["items"][0]["queueId"],"4242");
            assert_eq!(result["items"][0]["recipients"].as_array().unwrap().len(),2);
            assert_eq!(result["items"][0]["status"],"transportAccepted");
            assert_eq!(result["items"][0]["recipients"][1]["role"],"cc");
        }
        assert_eq!(server.operations_query("messages",OperationsQuery{span_id:Some("9".into()),..Default::default()}).await.unwrap()["total"],0);
        assert_eq!(server.operations_query("messages",OperationsQuery{message_id:Some("ExactCase".into()),..Default::default()}).await.unwrap()["total"],0);
        assert_eq!(server.operations_query("archive",OperationsQuery{message_id:Some("ExactCase@example.org".into()),..Default::default()}).await.unwrap()["total"],1);
    });
}

async fn put_operations_row(store: &Store, kind: &str, key_id: &str, row: serde_json::Value) {
    let time = row["createdAt"].as_u64().unwrap();
    // The namespace begins with the raw 0xff byte, not UTF-8 U+00ff.
    let mut bytes = b"\xffbricify.operations.v1/".to_vec();
    bytes.extend_from_slice(format!("{kind}/{time:020}-{key_id}").as_bytes());
    let mut batch = BatchBuilder::new();
    batch.set(
        ValueClass::Any(AnyClass {
            subspace: Subspace::System,
            key: bytes,
        }),
        serde_json::to_vec(&row).unwrap(),
    );
    store.write_batch(&mut batch).await.unwrap();
}

#[test]
fn operations_source_cache_never_extends_expired_message_visibility() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();let server=test_server(store.clone()).await;let time=now();let expiry=time+2;
        put_operations_row(&store,"outbound","01",serde_json::json!({"id":"01","queueId":"55","createdAt":time,"expiresAt":expiry,"event":"queue.authenticated-message-queued","durability":"transactional","status":"accepted","to":["one@example.org"]})).await;
        assert_eq!(server.operations_query("dashboard",OperationsQuery::default()).await.unwrap()["sent"],1);
        tokio::time::sleep(std::time::Duration::from_millis(expiry.saturating_sub(now())*1000+50)).await;
        // The source Arc remains cacheable; derived data must still expire now.
        assert_eq!(server.operations_query("dashboard",OperationsQuery::default()).await.unwrap()["sent"],0);
        assert_eq!(server.operations_query("messages",OperationsQuery::default()).await.unwrap()["total"],0);
        assert!(server.operations_message("55").await.unwrap().is_none());
    });
}

#[test]
fn operations_old_rescheduling_is_projected_as_info_without_rewriting_evidence() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();let server=test_server(store.clone()).await;let time=now();
        for (id,event,status,scope,durability) in [
            ("01","queue.authenticated-message-queued","accepted","envelope","transactional"),
            ("02","delivery.delivered","transportAccepted","event","telemetry"),
            ("03","queue.rescheduled","deferred","event","telemetry"),
        ] {
            put_operations_row(&store,"outbound",id,serde_json::json!({"id":id,"queueId":"101","createdAt":time,"expiresAt":time+3600,"event":event,"status":status,"recipientScope":scope,"durability":durability,"direction":"outbound","to":["one@example.org"]})).await;
        }
        let query=OperationsQuery{queue_id:Some("101".into()),..Default::default()};
        for collection in ["outbound","events"] {
            let list=server.operations_query(collection,query.clone()).await.unwrap();
            let schedule=list["items"].as_array().unwrap().iter().find(|row|row["event"]=="queue.rescheduled").unwrap();
            assert_eq!(schedule["status"],"info");
        }
        let trace=server.operations_message("101").await.unwrap().unwrap();
        assert_eq!(trace["message"]["status"],"transportAccepted");
        assert_eq!(trace["events"][2]["event"],"queue.rescheduled");
        assert_eq!(trace["events"][2]["status"],"info");
        assert_eq!(server.operations_query("events",OperationsQuery{status:Some("deferred".into()),..query}).await.unwrap()["total"],0);
        let mut key=b"\xffbricify.operations.v1/".to_vec();
        key.extend_from_slice(format!("outbound/{time:020}-03").as_bytes());
        let retained=store.get_value::<RawValue>(AnyKey{subspace:Subspace::System,key}).await.unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&retained.0).unwrap()["status"],"deferred");
    });
}

#[test]
fn operations_message_trace_is_exact_and_expiry_and_snapshot_generation_are_respected() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();let server=test_server(store.clone()).await;
        let time=now();
        for (id,queue,status,expires) in [("01","42","accepted",time+3600),("02","42","failed",time-1),("03","420","failed",time+3600)] {
            put_operations_row(&store,"outbound",id,serde_json::json!({"id":id,"createdAt":time,"expiresAt":expires,"queueId":queue,"event":"queue.authenticated-message-queued","status":status,"durability":"transactional","to":["one@example.org"]})).await;
        }
        let trace=server.operations_message("42").await.unwrap().unwrap();
        assert_eq!(trace["events"].as_array().unwrap().len(),1);
        assert_eq!(trace["events"][0]["queueId"],"42");
        let first=server.operations_query("dashboard",OperationsQuery::default()).await.unwrap();
        assert_eq!(first["sent"],2);
        // A queue transaction changes the generation atomically, even if readers
        // build a source snapshot before the batch commits.
        let mut batch=BatchBuilder::new();let hash=BlobHash::generate(b"test");
        server.operations_archive_queue(&mut batch,999,0,"outbound","127.0.0.1","a@example.org",vec!["b@example.org".into()],"new".into(),"test".into(),&hash,4).await.unwrap();
        assert_eq!(server.operations_query("dashboard",OperationsQuery::default()).await.unwrap()["sent"],2);
        store.write_batch(&mut batch).await.unwrap();
        assert_eq!(server.operations_query("dashboard",OperationsQuery::default()).await.unwrap()["sent"],3);
        assert_eq!(server.operations_query("outbound",OperationsQuery{queue_id:Some("42".into()),..Default::default()}).await.unwrap()["total"],1);
    });
}

#[test]
#[ignore = "100k real-store query benchmark; run with --include-ignored"]
fn operations_100k_events_share_snapshot_across_exact_time_windows() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();let server=test_server(store.clone()).await;let time=now();
        let row=serde_json::to_vec(&serde_json::json!({"createdAt":time,"expiresAt":time+86400,"queueId":"1","event":"delivery.failed","status":"failed"})).unwrap();
        for chunk in 0..20 {let mut batch=BatchBuilder::new();for index in chunk*5000..(chunk+1)*5000 {
            let mut key=b"\xffbricify.operations.v1/".to_vec();key.extend_from_slice(format!("outbound/{time:020}-{index:020}").as_bytes());
            batch.set(ValueClass::Any(AnyClass{subspace:Subspace::System,key}),row.clone());
        }store.write_batch(&mut batch).await.unwrap();}
        let query=|end: u64|OperationsQuery{after:Some(time.saturating_sub(3600).to_string()),before:Some(end.to_string()),bucket:Some("hour".into()),..Default::default()};
        let start=std::time::Instant::now();let cold=server.operations_query("dashboard",query(time+1)).await.unwrap();let cold_elapsed=start.elapsed();
        let snapshot=server.inner.data.operations_rows_cache.lock().iter().find(|entry|entry.0=="outbound").unwrap().3.clone();
        let start=std::time::Instant::now();let warm=server.operations_query("dashboard",query(time+2)).await.unwrap();let warm_elapsed=start.elapsed();
        let same=server.inner.data.operations_rows_cache.lock().iter().find(|entry|entry.0=="outbound").unwrap().3.clone();
        assert!(Arc::ptr_eq(&snapshot,&same));assert_eq!(cold["failureEvents"],100000);assert_eq!(warm["failureEvents"],100000);assert_eq!(warm["failedMessages"],1);assert_eq!(warm["window"]["before"],time+2);
        eprintln!("operations 100k: metadata={} bytes; cold={:?}; exact-window warm={:?}; shared-source=true",row.len()*100000,cold_elapsed,warm_elapsed);
    });
}

impl Drop for TempConfig {
    fn drop(&mut self) {
        // This unique path belongs only to this test. Registry initialization
        // normally leaves it absent; clean it if a future initialization writes it.
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn test_server(data_store: Store) -> Server {
    // A missing local config selects an isolated ephemeral registry; no config
    // file, bootstrap account, socket or mail message is written outside it.
    let config_path = std::env::temp_dir().join(format!(
        "bricify-operations-test-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _config_guard = TempConfig(config_path.clone());
    let registry = RegistryStore::init(config_path, false).await.unwrap();
    let mut bp = Bootstrap::new(registry).await;
    let mut storage = Storage::parse(&mut bp).await;
    storage.data = data_store.clone();
    storage.blob = data_store.into();
    let core = Core::parse(&mut bp, storage).await;
    let data = Data::parse(&mut bp).await;
    let (cache, _swap_rx) = Caches::parse(&mut bp, &core.storage).await;
    let (ipc, _receivers) = build_ipc(false);
    let core: Arc<Core> = Arc::from(core);
    let inner = Arc::new(Inner {
        shared_core: Core::clone(&core).into_shared(),
        data,
        cache,
        ipc,
    });
    Server { inner, core }
}

#[test]
fn operations_saved_brand_reaches_host_public_pages_email_and_refreshes_cache() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let server = test_server(EphemeralStore::open()).await;
            let old = server.brand(BrandScope::Global).await.unwrap();
            assert_eq!(old.email("en").await.sender_name(), Some("Bricify Mail"));
            assert!(Arc::ptr_eq(&old, &server.brand(BrandScope::Global).await.unwrap()));

            let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
            let config = BrandConfig {
                display_name: "Bricify Operations Test".to_string(),
                footer_text: "Company footer".to_string(),
                cookie_notice: "Company privacy notice".to_string(),
                accent_color: "#224466".to_string(),
                accent_color_dark: "#88aacc".to_string(),
                logo: Some(format!("data:image/png;base64,{png}")),
                ..BrandConfig::default()
            };
            server.operations_save_brand(config.clone()).await.unwrap();
            let current = server.brand(BrandScope::Global).await.unwrap();
            assert!(!Arc::ptr_eq(&old, &current));
            assert_eq!(old.email("en").await.sender_name(), Some("Bricify Mail"));
            let public: serde_json::Value = serde_json::from_str(&current.public_json("en")).unwrap();
            assert_eq!(public["displayName"], "Bricify Operations Test");
            assert_eq!(public["footerText"], "Company footer");
            assert_eq!(public["cookieNotice"], "Company privacy notice");
            assert!(public["logo"].as_str().unwrap().starts_with("/branding/image/logo?v="));
            assert!(!public.to_string().contains(png));
            assert_ne!(public["style"]["light"]["primary"], public["style"]["dark"]["primary"]);
            let host = server.brand(BrandScope::Host("mx.example.test")).await.unwrap();
            assert_eq!(host.texts("en").display_name, Some("Bricify Operations Test"));

            let email = current.email("en").await;
            assert_eq!(email.sender_name(), Some("Bricify Operations Test"));
            assert_eq!(email.texts.footer_text, Some("Company footer"));
            match email.logo {
                EmailLogo::Wide(resource) => {
                    assert_eq!(resource.content_type, "image/png");
                    assert!(resource.contents.starts_with(b"\x89PNG\r\n\x1a\n"));
                }
                _ => panic!("Saved brand logo must reach the system email renderer"),
            }
            let (image, mime) = server.operations_brand_image("logo").await.unwrap().unwrap();
            assert_eq!(mime, "image/png");
            assert!(image.starts_with(b"\x89PNG\r\n\x1a\n"));
            assert!(server.operations_brand_image("unknown").await.unwrap().is_none());

            for unsafe_logo in [
                "http://127.0.0.1/private",
                "data:image/svg+xml;base64,PHN2Zy8+",
                "data:image/jpeg;base64,aW52YWxpZA==",
            ] {
                let invalid = BrandConfig { logo: Some(unsafe_logo.to_string()), ..config.clone() };
                assert!(server.operations_save_brand(invalid).await.is_err());
                assert_eq!(server.operations_brand().await.unwrap().display_name, "Bricify Operations Test");
                assert!(Arc::ptr_eq(&current, &server.brand(BrandScope::Global).await.unwrap()));
            }

            server.operations_save_brand(BrandConfig {
                display_name: "Updated brand".to_string(),
                logo: None,
                ..config
            }).await.unwrap();
            let updated = server.brand(BrandScope::Global).await.unwrap();
            assert!(!Arc::ptr_eq(&current, &updated));
            assert_eq!(updated.email("en").await.sender_name(), Some("Updated brand"));
            assert!(matches!(updated.email("en").await.logo, EmailLogo::Text));
            assert_eq!(server.operations_public_brand().await.unwrap()["displayName"], "Updated brand");
        });
}

#[test]
fn operations_store_config_audit_and_independent_archive_lifecycle() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let store = EphemeralStore::open();
            let server = test_server(store.clone()).await;
            let mut config = OperationsConfig::default();
            config.history_days = 31;
            config.archive_days = 365;
            server.operations_save_config(config.clone()).await.unwrap();
            config.history_days = 0;
            assert!(server.operations_save_config(config).await.is_err());
            assert_eq!(server.operations_config().await.unwrap().history_days, 31);

            server
                .operations_audit(42, "198.51.100.8", "mail.read", "account:7:messages:1", "access")
                .await
                .unwrap();
            let audit = server.operations_query("audit", OperationsQuery::default()).await.unwrap();
            assert_eq!(audit["total"], 1);
            assert_eq!(audit["items"][0]["actor"], 42);
            assert_eq!(audit["items"][0]["remoteIp"], "198.51.100.8");

            let raw = b"From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Independent archive\r\n\r\nPreserve this message.\r\n";
            let hash = BlobHash::generate(raw);
            server.blob_store().put_blob(hash.as_slice(), raw, &server.core.blob.email).await.unwrap();
            let queue_id = 1234;
            let mut batch = BatchBuilder::new();
            batch.set(
                BlobOp::Link { hash: hash.clone(), to: BlobLink::Id { id: queue_id } },
                BlobLinkValue::new(raw.len()),
            );
            batch.set(BlobOp::Commit { hash: hash.clone() }, Vec::<u8>::new());
            server.operations_archive_queue(
                &mut batch, queue_id, 9876, "outbound", "198.51.100.1", "sender@example.test",
                vec!["recipient@example.test".to_string()], "Independent archive".to_string(), "Preserve this message.".to_string(),
                &hash, raw.len() as u64,
            ).await.unwrap();
            // Nothing becomes visible before the queue transaction commits.
            assert_eq!(server.operations_query("archive", OperationsQuery::default()).await.unwrap()["total"], 0);
            store.write_batch(&mut batch).await.unwrap();
            let archive = server.operations_query("archive", OperationsQuery::default()).await.unwrap();
            assert_eq!(archive["total"], 1);
            let record: ArchiveRecord = serde_json::from_value(archive["items"][0].clone()).unwrap();
            assert_eq!(record.hash().unwrap(), hash);
            assert!(record.expires_at > now());
            assert_eq!(server.operations_query("archive", OperationsQuery {
                text: Some("Preserve this message".to_string()), ..OperationsQuery::default()
            }).await.unwrap()["total"], 1);
            assert_eq!(server.operations_query("archive", OperationsQuery {
                from: Some("another@example.test".to_string()), ..OperationsQuery::default()
            }).await.unwrap()["total"], 0);

            // Completing/deleting the delivery queue removes its link, but must
            // never remove the separate archive retention reference.
            let mut cleanup = BatchBuilder::new();
            cleanup.clear(ValueClass::Blob(BlobOp::Link {
                hash: hash.clone(), to: BlobLink::Id { id: queue_id },
            }));
            store.write_batch(&mut cleanup).await.unwrap();
            assert!(store.blob_link_size(&hash, BlobClass::Queued { queue_id }).await.unwrap().is_none());
            let retention = store.get_value::<BlobLinkValue>(ValueKey { account_id:u32::MAX, collection:u8::MAX, document_id:u32::MAX, class:ValueClass::Blob(BlobOp::Link {
                hash: hash.clone(), to: BlobLink::Temporary { until: record.expires_at },
            })}).await.unwrap().unwrap();
            assert_eq!(retention.size, raw.len() as u64);
            store.purge_blobs(server.blob_store().clone(), hash.0[0]).await.unwrap();
            assert_eq!(server.blob_store().get_blob(hash.as_slice(), 0..usize::MAX, &server.core.blob.keys).await.unwrap().unwrap(), raw);

            // A new Server instance over the same store recovers its ledger;
            // this verifies state is stored, not a process-local cache. Disk
            // persistence is covered separately by the deployment smoke test.
            let restarted = test_server(store).await;
            assert_eq!(restarted.operations_config().await.unwrap().history_days, 31);
            assert_eq!(restarted.operations_query("audit", OperationsQuery::default()).await.unwrap()["total"], 1);
            let recovered = restarted.operations_archive(&record.id).await.unwrap().unwrap();
            assert_eq!(recovered.blob_hash, record.blob_hash);
            assert_eq!(recovered.subject, "Independent archive");

            // Disabling future content archival preserves existing archives and
            // still journals accepted SMTP messages transactionally.
            let mut config = restarted.operations_config().await.unwrap();
            config.archive_enabled = false;
            restarted.operations_save_config(config).await.unwrap();
            let mut history_only = BatchBuilder::new();
            restarted.operations_archive_queue(
                &mut history_only, 5678, 9877, "outbound", "198.51.100.1", "sender@example.test",
                vec!["recipient@example.test".to_string()], "History only".to_string(), String::new(),
                &hash, raw.len() as u64,
            ).await.unwrap();
            restarted.store().write_batch(&mut history_only).await.unwrap();
            assert_eq!(restarted.operations_query("archive", OperationsQuery::default()).await.unwrap()["total"], 1);
            assert_eq!(restarted.operations_query("outbound", OperationsQuery::default()).await.unwrap()["total"], 2);

            // A failed audit store reports an error instead of silently
            // pretending sensitive access has been journaled.
            let mut unavailable = restarted.clone();
            let mut core = (*unavailable.core).clone();
            core.storage.data = Store::None;
            unavailable.core = Arc::new(core);
            assert!(unavailable.operations_audit(42, "198.51.100.8", "mail.read", "account:7", "access").await.is_err());
        });
}

/// Explicit disk reopen test. Run with `--features store/sqlite -- --ignored`.
/// The normal test suite deliberately does not enable a database backend just
/// for this test, keeping the production dependency/feature graph unchanged.
#[test]
#[ignore = "requires --features store/sqlite; run explicitly for release validation"]
fn operations_survive_sqlite_close_and_reopen() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        use registry::schema::structs::{DataStore, SqliteStore};
        let dir = std::env::temp_dir().join(format!("bricify-operations-disk-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let settings = || DataStore::Sqlite(SqliteStore { path: dir.join("ledger.db").to_string_lossy().into_owned(),
            pool_workers: Some(1), pool_max_connections: Some(1) });
        let store = Store::build(settings()).await.expect("Enable the store/sqlite feature to run disk durability validation");
        store.create_tables().await.unwrap();
        let server = test_server(store.clone()).await;
        server.operations_save_brand(BrandConfig { display_name: "Persisted Bricify".into(), ..Default::default() }).await.unwrap();
        server.operations_audit(7, "198.51.100.55", "config.update", "operations", "success").await.unwrap();
        let raw = b"From: a@example.test\r\nTo: b@example.test\r\nSubject: Disk durability\r\n\r\nSurvives reopening.\r\n";
        let hash = BlobHash::generate(raw);
        server.blob_store().put_blob(hash.as_slice(), raw, &server.core.blob.email).await.unwrap();
        let mut batch = BatchBuilder::new();
        batch.set(BlobOp::Commit {hash: hash.clone()}, Vec::<u8>::new());
        server.operations_archive_queue(&mut batch, 9999, 8888, "outbound", "198.51.100.55", "a@example.test",
            vec!["b@example.test".into()], "Disk durability".into(), "Survives reopening.".into(),
            &hash, raw.len() as u64).await.unwrap();
        store.write_batch(&mut batch).await.unwrap();
        let id = server.operations_query("archive", OperationsQuery::default()).await.unwrap()["items"][0]["id"].as_str().unwrap().to_owned();
        drop(batch); drop(server); drop(store);
        let reopened = Store::build(settings()).await.unwrap();
        let server = test_server(reopened.clone()).await;
        assert_eq!(server.operations_brand().await.unwrap().display_name, "Persisted Bricify");
        assert_eq!(server.operations_query("audit", OperationsQuery::default()).await.unwrap()["total"], 1);
        assert_eq!(server.operations_archive(&id).await.unwrap().unwrap().subject, "Disk durability");
        assert_eq!(server.blob_store().get_blob(hash.as_slice(), 0..usize::MAX, &server.core.blob.keys).await.unwrap().unwrap(), raw);
        drop(server); drop(reopened);
        // Remove only the unique test-owned directory after all handles close.
        assert!(dir.file_name().unwrap().to_string_lossy().starts_with("bricify-operations-disk-"));
        std::fs::remove_dir_all(dir).unwrap();
    });
}

#[test]
fn operations_alerts_trigger_ack_recover_and_resolve_disabled_rules() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let store = EphemeralStore::open();
            let server = test_server(store.clone()).await;
            let mut config = OperationsConfig::default();
            config.alert_rules = vec![AlertRule {
                id: "queue-test".into(),
                name: "Test queue backlog".into(),
                kind: "queueBacklog".into(),
                threshold: 1,
                window_minutes: 1,
                cooldown_minutes: 1,
                enabled: true,
            }];
            server.operations_save_config(config.clone()).await.unwrap();
            let queue = ValueClass::Queue(QueueClass::Message(42));
            let mut batch = BatchBuilder::new();
            batch.set(queue.clone(), Vec::<u8>::new());
            store.write_batch(&mut batch).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let first = server
                .operations_query("alerts", OperationsQuery::default())
                .await
                .unwrap();
            assert_eq!(first["total"], 1);
            assert_eq!(first["items"][0]["status"], "active");
            let evidence = first["items"][0]["trigger"].clone();
            assert_eq!(evidence["value"], 1);
            assert_eq!(evidence["threshold"], 1);
            assert_eq!(evidence["rule"]["id"], "queue-test");
            assert_eq!(evidence["measurement"], "live");
            assert_eq!(
                evidence["before"].as_u64().unwrap(),
                evidence["after"].as_u64().unwrap() + 1
            );
            let id = first["items"][0]["id"].as_str().unwrap();
            server.operations_maintenance().await.unwrap();
            assert_eq!(
                server
                    .operations_query("alerts", OperationsQuery::default())
                    .await
                    .unwrap()["total"],
                1
            );
            server.operations_ack_alert(id).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let dashboard = server
                .operations_query("dashboard", OperationsQuery::default())
                .await
                .unwrap();
            assert_eq!(dashboard["alerts"], 0);
            assert_eq!(dashboard["unresolvedAlerts"], 1);
            assert_eq!(
                server
                    .operations_query("alerts", OperationsQuery::default())
                    .await
                    .unwrap()["items"][0]["status"],
                "acknowledged"
            );

            let mut cleanup = BatchBuilder::new();
            cleanup.clear(queue.clone());
            store.write_batch(&mut cleanup).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let resolved_evidence = server
                .operations_query("alerts", OperationsQuery::default())
                .await
                .unwrap();
            assert_eq!(resolved_evidence["items"][0]["trigger"], evidence);
            assert_eq!(
                resolved_evidence["items"][0]["latestEvaluation"]["value"],
                0
            );
            assert_eq!(
                resolved_evidence["items"][0]["resolutionReason"],
                "conditionCleared"
            );
            assert_eq!(
                server
                    .operations_query("alerts", OperationsQuery::default())
                    .await
                    .unwrap()["items"][0]["status"],
                "resolved"
            );

            // Use a different rule to avoid waiting through the original rule's
            // cooldown. Config changes exercise production CAS/state cleanup.
            config.alert_rules[0].id = "queue-test-second".into();
            server.operations_save_config(config.clone()).await.unwrap();
            let mut queued = BatchBuilder::new();
            queued.set(queue, Vec::<u8>::new());
            store.write_batch(&mut queued).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let active = server
                .operations_query("alerts", OperationsQuery::default())
                .await
                .unwrap();
            assert_eq!(active["total"], 2);
            assert!(
                active["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["status"] == "active")
            );
            config.alert_rules[0].enabled = false;
            server.operations_save_config(config.clone()).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let disabled = server
                .operations_query("alerts", OperationsQuery::default())
                .await
                .unwrap();
            assert!(
                disabled["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["status"] == "resolved")
            );

            config.alert_rules[0].id = "queue-test-third".into();
            config.alert_rules[0].enabled = true;
            server.operations_save_config(config.clone()).await.unwrap();
            server.operations_maintenance().await.unwrap();
            assert_eq!(
                server
                    .operations_query("alerts", OperationsQuery::default())
                    .await
                    .unwrap()["total"],
                3
            );
            config.alert_rules.clear();
            server.operations_save_config(config).await.unwrap();
            server.operations_maintenance().await.unwrap();
            let removed = server
                .operations_query("alerts", OperationsQuery::default())
                .await
                .unwrap();
            assert_eq!(removed["total"], 3);
            assert!(
                removed["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|row| row["status"] == "resolved")
            );
        });
}

#[test]
fn operations_retention_cleans_expired_metadata_and_search_body_keeps_live_records() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let store = EphemeralStore::open();
            let server = test_server(store.clone()).await;
            let mut config = OperationsConfig::default();
            config.alert_rules.clear();
            server.operations_save_config(config).await.unwrap();
            let key = |name: &str| {
                let mut key = b"\xffbricify.operations.v1/".to_vec();
                key.extend_from_slice(name.as_bytes());
                key
            };
            let past = now().saturating_sub(1);
            let future = now() + 86400;
            let fixture = |expires| serde_json::to_vec(&serde_json::json!({"id":"0001","createdAt":1,"expiresAt":expires,"action":"fixture"})).unwrap();
            let mut batch = BatchBuilder::new();
            for (name, value) in [
                ("audit/0001", fixture(past)),
                ("audit/0002", fixture(future)),
                ("archive/0001", fixture(past)),
                ("archive-text/0001", serde_json::to_vec("Expired sensitive body").unwrap()),
            ] {
                batch.set(ValueClass::Any(AnyClass {subspace: Subspace::System, key: key(name)}), value);
            }
            store.write_batch(&mut batch).await.unwrap();
            assert!(store.get_value::<RawValue>(AnyKey {subspace: Subspace::System, key:key("archive-text/0001")}).await.unwrap().is_some());
            server.operations_maintenance().await.unwrap();
            for name in ["audit/0001", "archive/0001", "archive-text/0001"] {
                assert!(store.get_value::<RawValue>(AnyKey {subspace: Subspace::System, key:key(name)}).await.unwrap().is_none(), "Expired record {name} must be physically removed");
            }
            assert!(store.get_value::<RawValue>(AnyKey {subspace: Subspace::System, key:key("audit/0002")}).await.unwrap().is_some());
            assert_eq!(server.operations_query("audit", OperationsQuery::default()).await.unwrap()["total"], 1);
            // A second maintenance pass is safe and keeps the still-live record.
            server.operations_maintenance().await.unwrap();
            assert_eq!(server.operations_query("audit", OperationsQuery::default()).await.unwrap()["total"], 1);
        });
}

#[test]
fn operations_alert_trigger_window_survives_event_expiry_and_recovery() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let store=EphemeralStore::open();
        let server=test_server(store.clone()).await;
        let mut config=OperationsConfig::default();
        config.alert_rules=vec![AlertRule{id:"storage-evidence".into(),name:"Storage evidence".into(),kind:"storageErrors".into(),threshold:1,window_minutes:15,cooldown_minutes:1,enabled:true}];
        server.operations_save_config(config.clone()).await.unwrap();
        let time=now();
        let mut failure=serde_json::json!({"id":"basis","createdAt":time-10,"expiresAt":time+3600,"status":"failed","event":"store.unexpected-error","direction":"system"});
        put_operations_row(&store,"events","basis",failure.clone()).await;
        server.operations_maintenance().await.unwrap();
        let active=server.operations_query("alerts",OperationsQuery::default()).await.unwrap();
        assert_eq!(active["total"],1);
        let trigger=active["items"][0]["trigger"].clone();
        assert_eq!(trigger["value"],1);
        assert_eq!(trigger["threshold"],1);
        assert_eq!(trigger["rule"]["kind"],"storageErrors");
        assert_eq!(trigger["measurement"],"events");
        assert_eq!(trigger["windowMinutes"],15);
        assert_eq!(trigger["before"].as_u64().unwrap()-trigger["after"].as_u64().unwrap(),901);
        // A historical rename that did not clear the condition must not later
        // be mistaken for the cause of a genuine condition recovery.
        config.alert_rules[0].name="Renamed storage evidence".into();
        server.operations_save_config(config).await.unwrap();
        server.operations_maintenance().await.unwrap();
        let renamed=server.operations_query("alerts",OperationsQuery::default()).await.unwrap();
        assert_eq!(renamed["items"][0]["trigger"],trigger);
        assert_eq!(renamed["items"][0]["status"],"active");
        // Cached/retained source evidence cannot count after its retention expiry.
        failure["expiresAt"]=serde_json::json!(time-1);
        put_operations_row(&store,"events","basis",failure).await;
        server.operations_maintenance().await.unwrap();
        let recovered=server.operations_query("alerts",OperationsQuery::default()).await.unwrap();
        assert_eq!(recovered["items"][0]["status"],"resolved");
        assert_eq!(recovered["items"][0]["resolutionReason"],"conditionCleared");
        assert_eq!(recovered["items"][0]["trigger"],trigger);
        assert_eq!(recovered["items"][0]["latestEvaluation"]["value"],0);
        assert_eq!(recovered["items"][0]["latestEvaluation"]["triggered"],false);
    });
}
