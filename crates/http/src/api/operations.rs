// SPDX-License-Identifier: AGPL-3.0-only

//! Community mail operations API. All sensitive reads are audited before access.

use crate::auth::authenticate::Authenticator;
use common::{
    Server,
    auth::AccessToken,
    operations::{OperationsApi, OperationsConfig, OperationsQuery},
    operations_brand::{BrandConfig, OperationsBrandApi},
};
use http_proto::{
    HttpRequest, HttpResponse, HttpSessionData, JsonResponse, ToHttpResponse, request::fetch_body,
};
use hyper::{Method, StatusCode, header};
use mail_parser::MessageParser;
use registry::schema::enums::Permission;
use serde_json::{Value, json};
use utils::url_params::UrlParams;

const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_PREVIEW_CHARS: usize = 256 * 1024;

pub trait OperationsHttpApi: Sync + Send {
    fn handle_operations_request(
        &self,
        req: &mut HttpRequest,
        session: &HttpSessionData,
    ) -> impl Future<Output = trc::Result<HttpResponse>> + Send;
}

fn require_operations_access(token: &AccessToken) -> trc::Result<()> {
    token.enforce_permission(Permission::Impersonate)?;
    token.enforce_permission(Permission::SysAccountQuery)
}

fn json_response(value: impl serde::Serialize) -> HttpResponse {
    JsonResponse::new(value)
        .no_cache()
        .into_http_response()
        .with_no_store()
        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
}

fn bad_parameters(message: &str) -> trc::Error {
    trc::ResourceEvent::BadParameters
        .into_err()
        .details(message.to_string())
}

fn query_parameters(params: &UrlParams<'_>) -> trc::Result<OperationsQuery> {
    let page = params.parse::<usize>("page").unwrap_or(0);
    if page > 100_000 {
        return Err(bad_parameters("Page exceeds maximum"));
    }
    let limit = params.parse::<usize>("limit").unwrap_or(50).clamp(1, 100);
    let mut value = json!({"page": page, "limit": limit});
    for name in [
        "text",
        "from",
        "to",
        "after",
        "before",
        "status",
        "direction",
        "queueId",
        "category",
        "bucket",
    ] {
        if let Some(text) = params.get(name) {
            if text.len() > 1024 {
                return Err(bad_parameters("Search parameter exceeds maximum length"));
            }
            value[name] = Value::String(text.to_string());
        }
    }
    if let Some(offset) = params.get("timezoneOffset") {
        value["timezoneOffset"] = json!(
            offset
                .parse::<i32>()
                .map_err(|_| bad_parameters("Invalid timezone offset"))?
        );
    }
    serde_json::from_value(value).map_err(|_| bad_parameters("Invalid query parameters"))
}

fn valid_record_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// Only plain text and attachment metadata are returned. The original MIME is
/// downloadable as an attachment, never rendered as executable HTML.
fn mime_preview(raw: &[u8]) -> Value {
    let Some(message) = MessageParser::default().parse(raw) else {
        return json!({"subject":"", "text":"", "attachments":[], "parseError":true});
    };
    let text = message.body_text(0).unwrap_or_default();
    let text_truncated = text.chars().count() > MAX_PREVIEW_CHARS;
    let text = text.chars().take(MAX_PREVIEW_CHARS).collect::<String>();
    let attachments = message
        .attachments()
        .take(256)
        .map(|part| {
            let content_type = part
                .content_type()
                .map(|ct| match ct.subtype() {
                    Some(subtype) => format!("{}/{}", ct.ctype().chars().take(128).collect::<String>(), subtype.chars().take(128).collect::<String>()),
                    None => ct.ctype().chars().take(128).collect(),
                })
                .unwrap_or_else(|| "application/octet-stream".to_string());
            json!({
                "name":part.attachment_name().unwrap_or("attachment").chars().take(512).collect::<String>(),
                "contentType":content_type,
                "size":part.decoded_len(),
            })
        })
        .collect::<Vec<_>>();
    let headers = message.headers().iter().filter(|header| matches!(header.name().as_str().to_ascii_lowercase().as_str(),"from"|"to"|"cc"|"date"|"subject"|"message-id"|"authentication-results"|"received-spf"|"dkim-signature"|"content-type"))
        .take(32).map(|header|json!({"name":header.name().as_str(),"value":String::from_utf8_lossy(header.raw_value()).chars().take(4096).collect::<String>().trim()})).collect::<Vec<_>>();
    let authentication_results = headers
        .iter()
        .filter(|header| {
            header["name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("Authentication-Results"))
        })
        .map(|header| header["value"].clone())
        .collect::<Vec<_>>();
    let cc = message
        .cc()
        .map(|addresses| {
            addresses
                .mailboxes()
                .filter_map(|mailbox| mailbox.address())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "subject":message.subject().unwrap_or_default().chars().take(1024).collect::<String>(),
        "text":text,
        "textTruncated":text_truncated,
        "attachments":attachments,
        "cc":cc,
        "messageId":message.message_id(),
        "date":message.headers().get("Date").map(|header|String::from_utf8_lossy(header.raw_value()).trim().to_string()),
        "headers":headers,
        "authenticationResults":authentication_results,
        "authenticationResultsSource":"Untrusted statements present in the retained message headers; not independently verified by this preview.",
    })
}

impl OperationsHttpApi for Server {
    async fn handle_operations_request(
        &self,
        req: &mut HttpRequest,
        session: &HttpSessionData,
    ) -> trc::Result<HttpResponse> {
        let auth = self.authenticate_headers(req, session).await?;
        require_operations_access(&auth.access_token)?;
        let actor = auth.access_token.account_id();
        let remote_ip = session.remote_ip.to_string();
        let path = req
            .uri()
            .path()
            .split('/')
            .skip(3)
            .map(str::to_string)
            .collect::<Vec<_>>();
        let route = path.first().map(String::as_str).unwrap_or_default();
        let method = req.method().clone();

        match (route, &method, path.len()) {
            ("config", &Method::GET, 1) => Ok(json_response(self.operations_config().await?)),
            ("config", &Method::PUT, 1) => {
                auth.access_token
                    .enforce_permission(Permission::SysSecurityUpdate)?;
                let body = fetch_body(req, MAX_CONFIG_BYTES, session.session_id)
                    .await
                    .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;
                let config = serde_json::from_slice::<OperationsConfig>(&body)
                    .map_err(|_| bad_parameters("Invalid operations configuration"))?;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.config.update",
                    "operations",
                    "attempt",
                )
                .await?;
                let result = self.operations_save_config(config).await;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.config.update",
                    "operations",
                    if result.is_ok() { "success" } else { "failed" },
                )
                .await?;
                result?;
                Ok(json_response(json!({"ok":true})))
            }
            ("branding", &Method::GET, 1) => Ok(json_response(self.operations_brand().await?)),
            ("branding", &Method::PUT, 1) => {
                auth.access_token
                    .enforce_permission(Permission::SysBrandingUpdate)?;
                let body = fetch_body(req, MAX_CONFIG_BYTES, session.session_id)
                    .await
                    .ok_or_else(|| trc::LimitEvent::SizeRequest.into_err())?;
                let config = serde_json::from_slice::<BrandConfig>(&body)
                    .map_err(|_| bad_parameters("Invalid brand configuration"))?;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.branding.update",
                    "branding",
                    "attempt",
                )
                .await?;
                let result = self.operations_save_brand(config).await;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.branding.update",
                    "branding",
                    if result.is_ok() { "success" } else { "failed" },
                )
                .await?;
                result?;
                Ok(json_response(json!({"ok":true})))
            }
            (
                "dashboard" | "messages" | "events" | "inbound" | "outbound" | "archive" | "audit"
                | "alerts",
                &Method::GET,
                1,
            ) => {
                let query = query_parameters(&UrlParams::new(req.uri().query()))?;
                self.operations_audit(actor, &remote_ip, "operations.query", route, "access")
                    .await?;
                Ok(json_response(self.operations_query(route, query).await?))
            }
            ("messages", &Method::GET, 2) => {
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.message.trace",
                    &path[1],
                    "access",
                )
                .await?;
                let value = self
                    .operations_message(&path[1])
                    .await?
                    .ok_or_else(|| trc::ResourceEvent::NotFound.into_err())?;
                Ok(json_response(value))
            }
            ("domain-health", &Method::GET, 1) => {
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.domain.health",
                    "registered domains",
                    "access",
                )
                .await?;
                Ok(json_response(self.operations_domain_health().await?))
            }
            ("alerts", &Method::POST, 3) if path[2] == "ack" && valid_record_id(&path[1]) => {
                auth.access_token
                    .enforce_permission(Permission::SysSecurityUpdate)?;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.alert.ack",
                    &path[1],
                    "attempt",
                )
                .await?;
                let result = self.operations_ack_alert(&path[1]).await;
                self.operations_audit(
                    actor,
                    &remote_ip,
                    "operations.alert.ack",
                    &path[1],
                    if result.is_ok() { "success" } else { "failed" },
                )
                .await?;
                result?;
                Ok(json_response(json!({"ok":true})))
            }
            ("archive", &Method::GET, 2 | 3)
                if valid_record_id(&path[1]) && (path.len() == 2 || path[2] == "download") =>
            {
                let id = &path[1];
                let download = path.len() == 3;
                let action = if download {
                    "operations.archive.export"
                } else {
                    "operations.archive.read"
                };
                self.operations_audit(actor, &remote_ip, action, id, "access")
                    .await?;
                let record = self
                    .operations_archive(id)
                    .await?
                    .ok_or_else(|| trc::ResourceEvent::NotFound.into_err())?;
                if record.size > MAX_ARCHIVE_BYTES as u64 {
                    return Err(trc::LimitEvent::SizeRequest.into_err());
                }
                let blob = self
                    .blob_store()
                    .get_blob(
                        record.hash()?.as_slice(),
                        0..MAX_ARCHIVE_BYTES + 1,
                        &self.core.blob.keys,
                    )
                    .await?
                    .ok_or_else(|| trc::ResourceEvent::NotFound.into_err())?;
                if blob.len() > MAX_ARCHIVE_BYTES {
                    return Err(trc::LimitEvent::SizeRequest.into_err());
                }
                if download {
                    Ok(HttpResponse::new(StatusCode::OK)
                        .with_no_store()
                        .with_content_type("message/rfc822")
                        .with_content_disposition(format!(
                            "attachment; filename=\"archive-{id}.eml\""
                        ))
                        .with_header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
                        .with_header(
                            header::CONTENT_SECURITY_POLICY,
                            "default-src 'none'; sandbox",
                        )
                        .with_binary_body(blob))
                } else {
                    let mut preview = mime_preview(&blob);
                    preview["from"] = json!(record.from);
                    preview["to"] = json!(record.to.join(", "));
                    preview["record"] = serde_json::to_value(record)
                        .map_err(|_| bad_parameters("Cannot encode archive metadata"))?;
                    Ok(json_response(preview))
                }
            }
            _ => Err(trc::ResourceEvent::NotFound.into_err()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_access_requires_both_global_permissions() {
        for permissions in [
            vec![],
            vec![Permission::Impersonate],
            vec![Permission::SysAccountQuery],
        ] {
            assert!(
                require_operations_access(&AccessToken::from_permissions(1, permissions)).is_err()
            );
        }
        assert!(
            require_operations_access(&AccessToken::from_permissions(
                1,
                [Permission::Impersonate, Permission::SysAccountQuery]
            ))
            .is_ok()
        );
    }

    #[test]
    fn search_and_record_ids_are_bounded() {
        let query = query_parameters(&UrlParams::new(Some("limit=999999&page=2"))).unwrap();
        assert_eq!(query.limit, 100);
        assert_eq!(query.page, 2);
        assert!(query_parameters(&UrlParams::new(Some("page=100001"))).is_err());
        assert!(!valid_record_id("../secret"));
        assert!(!valid_record_id("x\r\nX-Foo: evil"));
        assert!(valid_record_id("archive_123-456"));
        let query = query_parameters(&UrlParams::new(Some(
            "queueId=123&category=deliveryFailure&timezoneOffset=480&bucket=hour",
        )))
        .unwrap();
        assert_eq!(query.queue_id.as_deref(), Some("123"));
        assert_eq!(query.timezone_offset, 480);
        assert_eq!(query.category.as_deref(), Some("deliveryFailure"));
        assert!(query_parameters(&UrlParams::new(Some("timezoneOffset=invalid"))).is_err());
    }

    #[test]
    fn preview_exposes_text_and_attachment_metadata_only() {
        let raw = b"Subject: Test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nHello\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=sample.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\n--x--\r\n";
        let preview = mime_preview(raw);
        assert_eq!(preview["subject"], "Test");
        assert!(preview["text"].as_str().unwrap().contains("Hello"));
        assert_eq!(preview["attachments"][0]["name"], "sample.bin");
        assert_eq!(preview["attachments"][0]["size"], 3);
        assert!(preview.get("html").is_none());
        assert!(preview.get("raw").is_none());
    }
    #[test]
    fn preview_headers_do_not_promote_claimed_authentication_or_expose_bcc() {
        let preview=mime_preview(b"From: a@example.org\r\nTo: b@example.org\r\nCc: c@example.org\r\nBcc: hidden@example.org\r\nMessage-ID: <local@example.org>\r\nAuthentication-Results: forged.example; dkim=pass\r\nX-Private-Token: secret\r\n\r\nBody\r\n");
        assert_eq!(preview["messageId"], "local@example.org");
        assert_eq!(preview["cc"][0], "c@example.org");
        assert!(
            preview["authenticationResultsSource"]
                .as_str()
                .unwrap()
                .contains("Untrusted")
        );
        let headers = preview["headers"].to_string();
        assert!(!headers.contains("hidden@example.org"));
        assert!(!headers.contains("secret"));
    }
}
