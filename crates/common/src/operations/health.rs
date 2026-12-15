// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded observation of registered domains; never a delivered-message verdict.
use super::*;
use registry::schema::{
    prelude::{ObjectType, Property},
    structs::{DkimSignature, Domain},
};
use std::time::{Duration, Instant};
use store::registry::RegistryQuery;
use types::id::Id;
mod runtime;

fn tag<'a>(record: &'a str, key: &str) -> Option<&'a str> {
    record.split(';').find_map(|part| {
        part.trim()
            .split_once('=')
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case(key))
            .map(|(_, value)| value.trim())
    })
}

fn assess(
    kind: &str,
    name: &str,
    expected: Option<&str>,
    observed: Option<&str>,
    missing: bool,
) -> Value {
    let (status, details) = match (kind, observed) {
        ("dkim", Some(record)) => {
            if expected
                .and_then(|s| tag(s, "p"))
                .map(|p| p.split_ascii_whitespace().collect::<String>())
                == tag(record, "p").map(|p| p.split_ascii_whitespace().collect::<String>())
                && tag(record, "p").is_some_and(|p| !p.is_empty())
                && expected.and_then(|s| tag(s, "k")).unwrap_or("rsa")
                    == tag(record, "k").unwrap_or("rsa")
                && tag(record, "v").is_none_or(|v| v == "DKIM1")
                && tag(record, "h").is_none_or(|h| h.split(':').any(|h| h.trim() == "sha256"))
                && tag(record, "s")
                    .is_none_or(|s| s.split(':').any(|s| matches!(s.trim(), "*" | "email")))
            {
                (
                    "pass",
                    "Published public key matches this server's local signing key.",
                )
            } else {
                (
                    "fail",
                    "DNS public key does not match the configured local signing key.",
                )
            }
        }
        ("dmarc", Some(record)) => match (tag(record, "v"), tag(record, "p")) {
            (Some("DMARC1"), Some("none")) => (
                "warning",
                "DMARC monitoring policy is present; it does not request quarantine or rejection.",
            ),
            (Some("DMARC1"), Some("quarantine" | "reject")) => (
                "pass",
                "DMARC enforcement policy is present. This is not a syntax or alignment verification of a delivered message.",
            ),
            _ => (
                "fail",
                "A usable DMARC version and policy were not found in the observed TXT data.",
            ),
        },
        ("spf", Some(record))
            if record
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("v=spf1") =>
        {
            (
                "pass",
                "An SPF policy is present at the root domain. Actual envelope-sender authorization must be verified on a received message.",
            )
        }
        ("spf", _) if missing || observed.is_some() => (
            "warning",
            "No root-domain SPF policy was found. A relay's custom envelope domain can intentionally provide SPF; verify the actual Return-Path separately.",
        ),
        (_, None) if missing => (
            "fail",
            "The resolver returned no TXT record at this name; resolver negative caching may delay a recent change.",
        ),
        (_, None) => (
            "unknown",
            "DNS could not be checked within the bounded request; no health verdict is available.",
        ),
        _ => ("unknown", "This check is not supported."),
    };
    json!({"type":kind,"name":name,"status":status,"expected":expected.into_iter().collect::<Vec<_>>(),"observed":observed.into_iter().collect::<Vec<_>>(),"details":details})
}

impl Server {
    async fn operations_dns_check(
        &self,
        kind: &str,
        name: &str,
        expected: Option<&str>,
        deadline: Instant,
    ) -> Value {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(3));
        if remaining.is_zero() {
            return assess(kind, name, expected, None, false);
        }
        let lookup = async {
            let raw = self.core.smtp.resolvers.dns.txt_raw_lookup(name).await?;
            let validation = match kind {
                "spf" => self
                    .core
                    .smtp
                    .resolvers
                    .dns
                    .txt_lookup::<mail_auth::spf::SpfRecord>(name, Some(&self.inner.cache.dns_txt))
                    .await
                    .map(|_| ()),
                "dmarc" => self
                    .core
                    .smtp
                    .resolvers
                    .dns
                    .txt_lookup::<mail_auth::dmarc::DmarcRecord>(
                        name,
                        Some(&self.inner.cache.dns_txt),
                    )
                    .await
                    .map(|_| ()),
                "dkim" => self
                    .core
                    .smtp
                    .resolvers
                    .dns
                    .txt_lookup::<mail_auth::dkim::DomainKey>(name, Some(&self.inner.cache.dns_txt))
                    .await
                    .map(|_| ()),
                _ => Ok(()),
            };
            Ok::<_, mail_auth::Error>((raw, validation))
        };
        match tokio::time::timeout(remaining, lookup).await {
            Ok(Ok((bytes, validation))) if bytes.len() <= 16 * 1024 => {
                let observed = String::from_utf8_lossy(&bytes);
                if matches!(
                    &validation,
                    Err(mail_auth::Error::Dns(mail_auth::DnsError::Resolver(_)))
                ) {
                    return assess(kind, name, expected, None, false);
                }
                if validation.is_err() {
                    let mut result = assess(kind, name, expected, Some(&observed), false);
                    result["status"] = json!(if kind == "spf" { "warning" } else { "fail" });
                    result["details"] = json!(if kind == "spf" {
                        "No valid root SPF policy was parsed. A custom relay envelope domain may intentionally provide SPF instead."
                    } else {
                        "The published TXT response could not be parsed as a valid record of the expected type."
                    });
                    result
                } else if kind == "spf" {
                    // The TXT response can contain unrelated root-domain verification records.
                    json!({"type":kind,"name":name,"status":"pass","expected":[],"observed":[observed],"details":"A valid root SPF policy was parsed from the DNS response; this does not prove authorization of the actual envelope sender."})
                } else {
                    assess(kind, name, expected, Some(&observed), false)
                }
            }
            Ok(Err(mail_auth::Error::Dns(mail_auth::DnsError::RecordNotFound(_)))) => {
                assess(kind, name, expected, None, true)
            }
            _ => assess(kind, name, expected, None, false),
        }
    }

    pub async fn operations_domain_health(&self) -> trc::Result<Value> {
        let time = now();
        if let Some((at, result)) = self
            .inner
            .data
            .operations_domain_health_cache
            .lock()
            .as_ref()
            .filter(|(at, _)| at.saturating_add(30) > time)
        {
            let _ = at;
            return Ok(result.clone());
        }
        let ids = self
            .registry()
            .query::<Vec<Id>>(RegistryQuery::new(ObjectType::Domain).with_limit(21))
            .await?;
        let mut truncated = ids.len() > 20;
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut domains = Vec::new();
        for id in ids.into_iter().take(20) {
            let Some(domain) = self.registry().object::<Domain>(id).await? else {
                continue;
            };
            if !domain.enable {
                continue;
            }
            let name = &domain.name;
            // Domain names are sourced only from registry configuration, not URL inputs.
            let mut checks = vec![
                self.operations_dns_check("spf", name, None, deadline).await,
                self.operations_dns_check("dmarc", &format!("_dmarc.{name}"), None, deadline)
                    .await,
            ];
            let signatures = self
                .registry()
                .query::<Vec<Id>>(
                    RegistryQuery::new(ObjectType::DkimSignature)
                        .equal(Property::DomainId, id.document_id())
                        .with_limit(11),
                )
                .await?;
            truncated |= signatures.len() > 10;
            let mut published = 0;
            for signature_id in signatures.into_iter().take(10) {
                let Some(key) = self
                    .registry()
                    .object::<DkimSignature>(signature_id)
                    .await?
                else {
                    continue;
                };
                if !key.is_published() {
                    continue;
                }
                published += 1;
                // Existing signer derives the public portion internally. Never serialize key objects.
                let record = crate::network::dkim::generate_dkim_dns_record(&key, name).await;
                match record {
                    Ok(record) => if let dns_update::DnsRecord::TXT(expected)=record.record {checks.push(self.operations_dns_check("dkim",&record.name,Some(&expected),deadline).await)},
                    Err(_) => checks.push(json!({"type":"dkim","name":format!("{}._domainkey.{name}",key.selector()),"status":"unknown","expected":[],"observed":[],"details":"Could not derive the public portion of this configured signing key."})),
                }
            }
            if published == 0 {
                checks.push(json!({"type":"dkim","name":name,"status":"warning","expected":[],"observed":[],"details":"No locally published DKIM signing keys are configured for this domain."}));
            }
            domains.push(json!({"domain":name,"checkedAt":now(),"checks":checks}));
            if Instant::now() >= deadline {
                truncated = true;
                break;
            }
        }
        let result = json!({"checkedAt":time,"domains":domains,"truncated":truncated,"scope":"Registered domains; bounded DNS observation, not a delivered-message authentication verdict. TXT responses are concatenated by the resolver; duplicate-record validation is not provided.","tls":self.operations_runtime_tls_health(time),"routing":self.operations_runtime_route_health(time),"relayQuota":{"status":"notConnected","details":"No relay API credentials are configured. Local submission counts do not represent provider quota usage."},"deliveryReceipts":{"status":"notConnected","details":"Transport acceptance is recorded; external final-delivery callbacks are not configured."}});
        *self.inner.data.operations_domain_health_cache.lock() = Some((time, result.clone()));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_health_does_not_claim_relay_spf_or_monitoring_policy_is_enforcement() {
        assert_eq!(
            assess("spf", "example.org", None, None, true)["status"],
            "warning"
        );
        assert_eq!(
            assess(
                "dmarc",
                "_dmarc.example.org",
                None,
                Some("v=DMARC1; p=none"),
                false
            )["status"],
            "warning"
        );
        assert_eq!(
            assess("dmarc", "_dmarc.example.org", None, None, false)["status"],
            "unknown"
        );
        assert_eq!(
            assess(
                "dkim",
                "key._domainkey.example.org",
                Some("v=DKIM1; p=ABC"),
                Some("v=DKIM1; p=XYZ"),
                false
            )["status"],
            "fail"
        );
        assert_eq!(
            assess(
                "dkim",
                "key._domainkey.example.org",
                Some("v=DKIM1; p=ABC"),
                Some("v=DKIM1; p=ABC"),
                false
            )["status"],
            "pass"
        );
    }
}
