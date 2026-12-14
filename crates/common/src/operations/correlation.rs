// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded public header metadata. No Bcc, body or authentication material.
use super::*;

#[derive(Debug, Default, Clone)]
pub struct OperationsMessageMetadata {
    pub message_id: Option<String>,
    pub header_to: Vec<String>,
    pub header_cc: Vec<String>,
    pub captured: bool,
}

pub(super) fn normalized_message_id(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .unwrap_or(value);
    (!value.is_empty() && value.len() <= 998 && !value.chars().any(char::is_control))
        .then(|| value.to_string())
}

impl OperationsMessageMetadata {
    pub fn from_message(message: &mail_parser::Message<'_>) -> Self {
        let addresses = |values: Option<mail_parser::AddressList<'_>>| {
            values
                .map(|values| {
                    values
                        .mailboxes()
                        .filter_map(|m| m.address())
                        .take(1000)
                        .map(|address| clipped(address, 512))
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            message_id: message.message_id().and_then(normalized_message_id),
            header_to: addresses(message.to()),
            header_cc: addresses(message.cc()),
            captured: true,
        }
    }
    pub(super) fn enrich(&self, row: &mut Value) {
        row["messageId"] = json!(self.message_id);
        row["headerTo"] = json!(self.header_to);
        row["headerCc"] = json!(self.header_cc);
        row["metadataCaptured"] = json!(self.captured);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_metadata_is_bounded_and_never_infers_blind_recipients() {
        let message = mail_parser::MessageParser::default().parse(
            b"From: a@example.org\r\nTo: To <to@example.org>\r\nCc: cc@example.org\r\nBcc: private@example.org\r\nMessage-ID: <CaseSensitive@example.org>\r\n\r\nbody secret"
        ).unwrap();
        let metadata = OperationsMessageMetadata::from_message(&message);
        let mut row = json!({});
        metadata.enrich(&mut row);
        assert_eq!(row["messageId"], "CaseSensitive@example.org");
        assert_eq!(row["headerTo"], json!(["to@example.org"]));
        assert_eq!(row["headerCc"], json!(["cc@example.org"]));
        assert!(!row.to_string().contains("private@example.org"));
        assert!(!row.to_string().contains("body secret"));
        assert_eq!(
            normalized_message_id(" <CaseSensitive@example.org> ").as_deref(),
            Some("CaseSensitive@example.org")
        );
        assert!(normalized_message_id("bad\r\nheader").is_none());
    }
}
