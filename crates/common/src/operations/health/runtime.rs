// SPDX-License-Identifier: AGPL-3.0-only
//! Public metadata from the live core. No network probe, auth lookup or private-key serialization.
use super::*;
use crate::{
    config::smtp::oauth::RelayAuth,
    config::smtp::queue::{HostOrIp, RelayTlsConnectors, RoutingStrategy},
    expr::{Constant, Expression, ExpressionItem},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

fn literal_target(expression: &Expression) -> Option<&str> {
    match expression.items.as_ref() {
        [ExpressionItem::Constant(Constant::String(name))] => Some(name.as_str()),
        _ => None,
    }
}

fn certificate_status(
    before: i64,
    after: i64,
    time: i64,
    self_signed: bool,
) -> (&'static str, &'static str) {
    if before > time {
        ("fail", "The runtime certificate is not valid yet.")
    } else if after <= time {
        ("fail", "The runtime certificate has expired.")
    } else if self_signed {
        (
            "warning",
            "Self-signed runtime certificate; public trust has not been verified.",
        )
    } else if after - time <= 14 * DAY as i64 {
        ("warning", "The runtime certificate expires within 14 days.")
    } else {
        (
            "pass",
            "Runtime certificate dates are valid. Public endpoint trust and proxy certificates were not tested.",
        )
    }
}

fn dns_name_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if pattern == name {
        return true;
    }
    pattern.strip_prefix("*.").is_some_and(|parent| {
        name.split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == parent)
    })
}

fn summarize_certificate(der: &[u8], hostnames: &[String], time: u64, fallback: bool) -> Value {
    let fingerprint = Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let Ok((_, certificate)) = parse_x509_certificate(der) else {
        return json!({"fingerprint":fingerprint,"hostnames":hostnames,"status":"unknown","details":"The public runtime leaf certificate could not be parsed."});
    };
    let before = certificate.validity().not_before.timestamp();
    let after = certificate.validity().not_after.timestamp();
    let names = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some(clipped(name, 253)),
                    _ => None,
                })
                .take(64)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let self_signed = fallback || certificate.subject() == certificate.issuer();
    let (mut status, mut details) = certificate_status(before, after, time as i64, self_signed);
    let mismatch = hostnames
        .iter()
        .filter(|name| name.as_str() != "*" && !name.starts_with("*."))
        .any(|name| !names.iter().any(|pattern| dns_name_matches(pattern, name)));
    if mismatch && status == "pass" {
        status = "warning";
        details =
            "A configured SNI hostname is not covered by the certificate DNS subject alternatives.";
    }
    json!({"fingerprint":fingerprint,"subject":clipped(&certificate.subject().to_string(),512),"issuer":clipped(&certificate.issuer().to_string(),512),"notBefore":before,"notAfter":after,"daysRemaining":(after-time as i64).div_euclid(DAY as i64),"hostnames":hostnames,"subjectAlternativeNames":names,"status":status,"details":details,"selfSigned":self_signed})
}

fn overall(rows: &[Value]) -> &'static str {
    if rows.iter().any(|row| row["status"] == "fail") {
        "fail"
    } else if rows.iter().any(|row| row["status"] == "warning") {
        "warning"
    } else if rows.is_empty() || rows.iter().any(|row| row["status"] == "unknown") {
        "unknown"
    } else {
        "pass"
    }
}

impl Server {
    pub(super) fn operations_runtime_tls_health(&self, time: u64) -> Value {
        let certificates = self.inner.data.tls_certificates.load();
        let mut grouped = BTreeMap::<Vec<u8>, Vec<String>>::new();
        let mut truncated = certificates.len() > 256;
        let mut entries = certificates.iter().collect::<Vec<_>>();
        entries.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (name, key) in entries.into_iter().take(256) {
            if let Some(leaf) = key.cert.first() {
                grouped
                    .entry(leaf.as_ref().to_vec())
                    .or_default()
                    .push(clipped(name, 253));
            }
        }
        let fallback = grouped.is_empty();
        if fallback
            && let Some(key) = &self.inner.data.tls_self_signed_cert
            && let Some(leaf) = key.cert.first()
        {
            grouped
                .entry(leaf.as_ref().to_vec())
                .or_default()
                .push("*".into());
        }
        truncated |= grouped.len() > 40;
        let rows = grouped
            .into_iter()
            .take(40)
            .map(|(der, names)| summarize_certificate(&der, &names, time, fallback))
            .collect::<Vec<_>>();
        json!({"checkedAt":time,"status":overall(&rows),"certificates":rows,"truncated":truncated,"scope":"Public leaf metadata currently loaded by this Stalwart process, including SNI aliases/default fallback. No TLS handshake, CA chain validation, reverse-proxy certificate or public endpoint reachability was tested."})
    }

    pub(super) fn operations_runtime_route_health(&self, time: u64) -> Value {
        let queue = &self.core.smtp.queue;
        let mut routes=queue.routing_strategy.iter().take(128).map(|(name,strategy)| {
            let mut row=json!({"name":clipped(name,128),"status":"pass","details":"Route is present in the live routing strategy map."});
            match strategy {
                RoutingStrategy::Local => {row["type"]=json!("local");},
                RoutingStrategy::Mx(_) => {row["type"]=json!("mx");},
                RoutingStrategy::Relay(relay) => {
                    let host=match &relay.address {HostOrIp::Host(name)=>name.as_ref(),HostOrIp::Ip(ip)=>ip.ip_str.as_ref()};
                    row["type"]=json!("relay");row["host"]=json!(clipped(host,253));row["port"]=json!(relay.port);row["implicitTls"]=json!(relay.tls_implicit);row["certificateValidation"]=json!(!relay.tls_allow_invalid_certs);row["authenticationConfigured"]=json!(relay.auth.is_some());
                    if matches!(relay.auth,Some(RelayAuth::Invalid(_))) {row["status"]=json!("fail");row["details"]=json!("The live relay authentication configuration is invalid. Error payload and credentials are hidden.");}
                    else if matches!(relay.tls_connectors,RelayTlsConnectors::Invalid(_)) {row["status"]=json!("fail");row["details"]=json!("The live relay TLS connector configuration is invalid.");}
                    else if relay.tls_allow_invalid_certs {row["status"]=json!("warning");row["details"]=json!("Certificate verification is disabled for this live relay route.");}
                    else {row["details"]=json!("Live relay settings loaded; credentials, remote TLS handshake and relay authentication were not tested.");}
                }
            }
            row
        }).collect::<Vec<_>>();
        routes.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        let route_check = |index: usize, target: Option<&str>| match target {
            Some(target) => {
                json!({"order":index,"target":clipped(target,128),"status":if queue.routing_strategy.contains_key(target)||matches!(target,"local"|"mx"){"pass"}else{"fail"},"details":if queue.routing_strategy.contains_key(target){"Literal target resolves to a live configured route."}else if matches!(target,"local"|"mx"){"Literal target resolves to a built-in route."}else{"Target is absent from the live route map. Actual delivery would fall back to MX."}})
            }
            None => {
                json!({"order":index,"target":null,"status":"unknown","details":"Dynamic expression target; no synthetic recipient evaluation or external lookup was performed."})
            }
        };
        let mut branches = queue
            .route
            .if_then
            .iter()
            .take(128)
            .enumerate()
            .map(|(index, branch)| route_check(index + 1, literal_target(&branch.then)))
            .collect::<Vec<_>>();
        let default_target = literal_target(&queue.route.default);
        branches.push(route_check(0, default_target));
        let mut all = routes.clone();
        all.extend(branches.clone());
        json!({"checkedAt":time,"status":overall(&all),"conditions":queue.route.if_then.len(),"defaultTarget":default_target,"branches":branches,"routes":routes,"truncated":queue.route.if_then.len()>128||queue.routing_strategy.len()>128,"scope":"Read from this process's live compiled routing policy and route map. Branch 0 is ELSE; other branches retain evaluation order. This validates literal target availability, not condition matching, remote delivery or authentication. Each real recipient may select a different branch; use its recorded delivery timeline for actual outcomes. No auth object, username, password or token is returned."})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_certificate_dates_and_names_never_claim_network_validation() {
        assert_eq!(certificate_status(1, 100, 101, false).0, "fail");
        assert_eq!(certificate_status(200, 300, 100, false).0, "fail");
        assert_eq!(
            certificate_status(1, 100 + DAY as i64, 100, false).0,
            "warning"
        );
        assert_eq!(
            certificate_status(1, 100 + 30 * DAY as i64, 100, false).0,
            "pass"
        );
        assert_eq!(
            certificate_status(1, 100 + 30 * DAY as i64, 100, true).0,
            "warning"
        );
        assert!(dns_name_matches("*.example.org", "mail.example.org"));
        assert!(!dns_name_matches("*.example.org", "a.mail.example.org"));
        assert!(!dns_name_matches("*.example.org", "example.org"));
    }
}
