//! Bounded RFC 3501 `BODYSTRUCTURE` / `BODY` parser.
//!
//! Enforces [`ProtocolLimits::max_bodystructure_depth`] and
//! [`ProtocolLimits::max_bodystructure_parts`] so deeply nested or huge multipart trees
//! return [`ImapError::LimitExceeded`] without stack overflow or unbounded allocation.

use std::collections::BTreeMap;

use crate::error::{ImapError, Result};
use crate::limits::ProtocolLimits;
use crate::wire::{ImapValue, RawFrame, parse_frame_tokens};

/// Content-Disposition metadata from an RFC 3501 `BODYSTRUCTURE` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BodyDisposition {
    /// Lowercased disposition type (e.g., `"attachment"`, `"inline"`).
    pub disposition_type: String,
    /// Disposition parameters (e.g., `filename`).
    pub params: BTreeMap<String, String>,
}

/// Common fields shared by single-part RFC 3501 `BODYSTRUCTURE` leaf nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BodyPartFields {
    /// Section specifier (e.g., `"1"`, `"1.2"`, `"2"`).
    pub section: String,
    /// Primary MIME media type, lowercased (e.g., `"text"`, `"application"`, `"image"`).
    pub media_type: String,
    /// MIME media subtype, lowercased (e.g., `"plain"`, `"html"`, `"pdf"`).
    pub media_subtype: String,
    /// Body parameter list (e.g., `charset`, `name`).
    pub params: BTreeMap<String, String>,
    /// Optional `Content-ID`.
    pub content_id: Option<String>,
    /// Optional `Content-Description`.
    pub description: Option<String>,
    /// Content-Transfer-Encoding (e.g., `"7bit"`, `"base64"`, `"quoted-printable"`).
    pub encoding: String,
    /// Octet size reported by the server.
    pub size: u64,
    /// Optional line count (present on `text/*` and `message/rfc822`).
    pub lines: Option<u64>,
    /// Optional `Content-Disposition` extension.
    pub disposition: Option<BodyDisposition>,
}

/// Parsed RFC 3501 `BODYSTRUCTURE` / `BODY` tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyStructure {
    /// Single non-text, non-`message/rfc822` leaf part.
    Basic(BodyPartFields),
    /// Single `text/*` leaf part (carries line count).
    Text(BodyPartFields),
    /// Embedded `message/rfc822` part containing a nested [`BodyStructure`].
    MessageRfc822 {
        /// Outer part fields.
        fields: BodyPartFields,
        /// Inner message body structure.
        body: Box<BodyStructure>,
    },
    /// `multipart/*` container holding child parts.
    Multipart {
        /// Section prefix for this multipart node (`""` for root).
        section: String,
        /// Lowercased multipart subtype (e.g., `"alternative"`, `"mixed"`, `"related"`).
        subtype: String,
        /// Child body structures.
        parts: Vec<BodyStructure>,
        /// Optional multipart parameters (e.g., `boundary`).
        params: BTreeMap<String, String>,
        /// Optional multipart disposition.
        disposition: Option<BodyDisposition>,
    },
}

impl BodyStructure {
    /// Parses an RFC 3501 `BODYSTRUCTURE` / `BODY` S-expression token with strict depth and
    /// part-count limits.
    pub fn parse_value(value: &ImapValue, limits: &ProtocolLimits) -> Result<Self> {
        let mut total_parts = 0usize;
        parse_node(value, "", 1, &mut total_parts, limits)
    }

    /// Parses a raw RFC 3501 `BODYSTRUCTURE` S-expression slice (starting with `(`) into a
    /// [`BodyStructure`].
    pub fn parse_raw(raw: &[u8], limits: &ProtocolLimits) -> Result<Self> {
        if raw.len() > limits.max_response_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_response_bytes",
                max: limits.max_response_bytes,
            });
        }
        let frame = RawFrame {
            segments: vec![raw.to_vec()],
            literals: Vec::new(),
        };
        let tokens = parse_frame_tokens(&frame, 0, limits.max_paren_depth)?;
        let first = tokens
            .first()
            .ok_or_else(|| ImapError::BadResponse("empty BODYSTRUCTURE expression".into()))?;
        Self::parse_value(first, limits)
    }

    /// Collects references to all leaf [`BodyPartFields`] in pre-order traversal.
    #[must_use]
    pub fn leaf_parts(&self) -> Vec<&BodyPartFields> {
        let mut out = Vec::new();
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Basic(f) | Self::Text(f) => out.push(f),
                Self::MessageRfc822 { fields, body } => {
                    out.push(fields);
                    stack.push(body);
                }
                Self::Multipart { parts, .. } => {
                    for part in parts.iter().rev() {
                        stack.push(part);
                    }
                }
            }
        }
        out
    }
}

fn parse_node(
    value: &ImapValue,
    section_prefix: &str,
    depth: usize,
    total_parts: &mut usize,
    limits: &ProtocolLimits,
) -> Result<BodyStructure> {
    if depth > limits.max_bodystructure_depth {
        return Err(ImapError::LimitExceeded {
            limit: "max_bodystructure_depth",
            max: limits.max_bodystructure_depth,
        });
    }
    *total_parts += 1;
    if *total_parts > limits.max_bodystructure_parts {
        return Err(ImapError::LimitExceeded {
            limit: "max_bodystructure_parts",
            max: limits.max_bodystructure_parts,
        });
    }

    let list = value
        .as_list()
        .ok_or_else(|| ImapError::BadResponse("BODYSTRUCTURE node must be a parenthesized list".into()))?;
    if list.is_empty() {
        return Err(ImapError::BadResponse("empty list in BODYSTRUCTURE".into()));
    }

    // Multipart: starts with one or more nested lists, followed by subtype string.
    if matches!(list[0], ImapValue::List(_)) {
        let mut idx = 0usize;
        let mut children = Vec::new();
        while idx < list.len() && matches!(list[idx], ImapValue::List(_)) {
            let child_num = idx + 1;
            let child_section = if section_prefix.is_empty() {
                child_num.to_string()
            } else {
                format!("{section_prefix}.{child_num}")
            };
            children.push(parse_node(
                &list[idx],
                &child_section,
                depth + 1,
                total_parts,
                limits,
            )?);
            idx += 1;
        }
        let subtype = list
            .get(idx)
            .and_then(ImapValue::to_string_lossy)
            .ok_or_else(|| ImapError::BadResponse("multipart BODYSTRUCTURE missing subtype".into()))?
            .to_ascii_lowercase();
        let params = list.get(idx + 1).map(parse_kv_params).unwrap_or_default();
        let disposition = list.get(idx + 2).and_then(parse_disposition);
        return Ok(BodyStructure::Multipart {
            section: section_prefix.to_owned(),
            subtype,
            parts: children,
            params,
            disposition,
        });
    }

    // Single part: type subtype params id desc encoding size ...
    if list.len() < 7 {
        return Err(ImapError::BadResponse(format!(
            "single-part BODYSTRUCTURE requires at least 7 fields, got {}",
            list.len()
        )));
    }
    let media_type = list[0]
        .to_string_lossy()
        .ok_or_else(|| ImapError::BadResponse("BODYSTRUCTURE missing media type".into()))?
        .to_ascii_lowercase();
    let media_subtype = list[1]
        .to_string_lossy()
        .ok_or_else(|| ImapError::BadResponse("BODYSTRUCTURE missing media subtype".into()))?
        .to_ascii_lowercase();
    let params = parse_kv_params(&list[2]);
    let content_id = opt_string(&list[3]);
    let description = opt_string(&list[4]);
    let encoding = list[5]
        .to_string_lossy()
        .unwrap_or_else(|| "7bit".into())
        .to_ascii_lowercase();
    let size = list[6].as_u64().unwrap_or(0);
    let section = if section_prefix.is_empty() {
        "1".to_owned()
    } else {
        section_prefix.to_owned()
    };

    if media_type == "text" {
        let lines = list.get(7).and_then(ImapValue::as_u64);
        // Extension fields after lines: md5 (8), disposition (9), language (10), location (11)
        let disposition = list.get(9).and_then(parse_disposition);
        return Ok(BodyStructure::Text(BodyPartFields {
            section,
            media_type,
            media_subtype,
            params,
            content_id,
            description,
            encoding,
            size,
            lines,
            disposition,
        }));
    }

    if media_type == "message" && media_subtype == "rfc822" && list.len() >= 10 {
        // 7: envelope, 8: nested body structure, 9: lines, 10: md5, 11: disposition
        let inner = parse_node(&list[8], &section, depth + 1, total_parts, limits)?;
        let lines = list.get(9).and_then(ImapValue::as_u64);
        let disposition = list.get(11).and_then(parse_disposition);
        return Ok(BodyStructure::MessageRfc822 {
            fields: BodyPartFields {
                section,
                media_type,
                media_subtype,
                params,
                content_id,
                description,
                encoding,
                size,
                lines,
                disposition,
            },
            body: Box::new(inner),
        });
    }

    // Basic part extension fields: md5 (7), disposition (8), language (9), location (10)
    let disposition = list.get(8).and_then(parse_disposition);
    Ok(BodyStructure::Basic(BodyPartFields {
        section,
        media_type,
        media_subtype,
        params,
        content_id,
        description,
        encoding,
        size,
        lines: None,
        disposition,
    }))
}

fn opt_string(val: &ImapValue) -> Option<String> {
    match val {
        ImapValue::Nil => None,
        _ => val.to_string_lossy(),
    }
}

fn parse_kv_params(val: &ImapValue) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(items) = val.as_list() else {
        return map;
    };
    let mut i = 0;
    while i + 1 < items.len() {
        if let (Some(k), Some(v)) = (items[i].to_string_lossy(), items[i + 1].to_string_lossy()) {
            map.insert(k.to_ascii_lowercase(), v);
        }
        i += 2;
    }
    map
}

fn parse_disposition(val: &ImapValue) -> Option<BodyDisposition> {
    let items = val.as_list()?;
    let disposition_type = items.first()?.to_string_lossy()?.to_ascii_lowercase();
    let params = items.get(1).map(parse_kv_params).unwrap_or_default();
    Some(BodyDisposition {
        disposition_type,
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_multipart_bodystructure() {
        let raw = br#"(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 42 2 NIL NIL NIL)("APPLICATION" "PDF" ("NAME" "invoice.pdf") NIL NIL "BASE64" 1024 NIL ("ATTACHMENT" ("FILENAME" "invoice.pdf")) NIL) "MIXED" ("BOUNDARY" "b-1") NIL NIL)"#;
        let bs = BodyStructure::parse_raw(raw, &ProtocolLimits::default()).expect("parse");
        let leaves = bs.leaf_parts();
        assert_eq!(leaves.len(), 2);
        assert_eq!(leaves[0].section, "1");
        assert_eq!(leaves[0].media_type, "text");
        assert_eq!(leaves[0].media_subtype, "plain");
        assert_eq!(leaves[0].lines, Some(2));
        assert_eq!(leaves[1].section, "2");
        assert_eq!(leaves[1].media_type, "application");
        assert_eq!(leaves[1].media_subtype, "pdf");
        assert_eq!(
            leaves[1]
                .disposition
                .as_ref()
                .and_then(|d| d.params.get("filename"))
                .map(String::as_str),
            Some("invoice.pdf")
        );
    }

    #[test]
    fn rejects_excessive_bodystructure_depth() {
        let mut nested = br#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 5 1)"#.to_vec();
        for _ in 0..40 {
            let mut wrap = Vec::with_capacity(nested.len() + 12);
            wrap.push(b'(');
            wrap.extend_from_slice(&nested);
            wrap.extend_from_slice(br#" "MIXED")"#);
            nested = wrap;
        }
        let limits = ProtocolLimits::default()
            .with_max_paren_depth(128)
            .with_max_bodystructure_depth(16);
        assert!(matches!(
            BodyStructure::parse_raw(&nested, &limits),
            Err(ImapError::LimitExceeded {
                limit: "max_bodystructure_depth",
                ..
            })
        ));
    }

    #[test]
    fn rejects_excessive_bodystructure_part_count() {
        let leaf = r#"("TEXT" "PLAIN" NIL NIL NIL "7BIT" 1 1)"#;
        let many = format!("({} \"MIXED\")", leaf.repeat(30));
        let limits = ProtocolLimits::default().with_max_bodystructure_parts(10);
        assert!(matches!(
            BodyStructure::parse_raw(many.as_bytes(), &limits),
            Err(ImapError::LimitExceeded {
                limit: "max_bodystructure_parts",
                ..
            })
        ));
    }
}
