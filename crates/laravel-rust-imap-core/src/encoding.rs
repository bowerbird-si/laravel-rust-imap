//! RFC 3501 modified UTF-7 (`UTF7-IMAP`) codec, standard IANA charset alias resolution,
//! and Castagnoli CRC32C hashing.
//!
//! Implemented from RFC 3501 Section 5.1.3, IANA Character Sets, and `encoding_rs`.

use encoding_rs::Encoding;

use crate::error::{ImapError, Result};

const MODIFIED_B64_ENCODE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

fn b64_decode_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b',' => Some(63),
        _ => None,
    }
}

/// Encodes a UTF-8 mailbox name into RFC 3501 Section 5.1.3 modified UTF-7 (`UTF7-IMAP`).
///
/// PHP equivalent: `EncodingAliases::convert($name, "UTF-8", "UTF7-IMAP")`.
#[must_use]
pub fn encode_utf7_imap(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut non_ascii: Vec<u16> = Vec::new();

    let flush_non_ascii = |buf: &mut Vec<u16>, out: &mut String| {
        if buf.is_empty() {
            return;
        }
        out.push('&');
        let mut bytes = Vec::with_capacity(buf.len() * 2);
        for unit in buf.iter() {
            bytes.push((unit >> 8) as u8);
            bytes.push((unit & 0xFF) as u8);
        }
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i];
            let b1 = bytes.get(i + 1).copied();
            let b2 = bytes.get(i + 2).copied();

            out.push(MODIFIED_B64_ENCODE[(b0 >> 2) as usize] as char);
            let idx1 = ((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4);
            out.push(MODIFIED_B64_ENCODE[idx1 as usize] as char);
            if let Some(v1) = b1 {
                let idx2 = ((v1 & 0x0F) << 2) | (b2.unwrap_or(0) >> 6);
                out.push(MODIFIED_B64_ENCODE[idx2 as usize] as char);
            }
            if let Some(v2) = b2 {
                out.push(MODIFIED_B64_ENCODE[(v2 & 0x3F) as usize] as char);
            }
            i += 3;
        }
        out.push('-');
        buf.clear();
    };

    for ch in input.chars() {
        let code = ch as u32;
        if (0x20..=0x7E).contains(&code) {
            flush_non_ascii(&mut non_ascii, &mut out);
            if ch == '&' {
                out.push_str("&-");
            } else {
                out.push(ch);
            }
        } else {
            let mut units = [0u16; 2];
            for unit in ch.encode_utf16(&mut units) {
                non_ascii.push(*unit);
            }
        }
    }
    flush_non_ascii(&mut non_ascii, &mut out);
    out
}

/// Decodes an RFC 3501 Section 5.1.3 modified UTF-7 (`UTF7-IMAP`) mailbox name to UTF-8.
///
/// Rejects malformed base64 characters, unclosed `&...-` shifts, truncated UTF-16BE pairs,
/// and non-printable ASCII bytes outside `0x20..=0x7E`.
///
/// PHP equivalent: `EncodingAliases::convert($name, "UTF7-IMAP", "UTF-8")`.
pub fn decode_utf7_imap(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'&' {
            i += 1;
            if i >= bytes.len() {
                return Err(ImapError::BadResponse(
                    "unterminated modified UTF-7 shift sequence".into(),
                ));
            }
            if bytes[i] == b'-' {
                out.push('&');
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i] != b'-' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(ImapError::BadResponse(
                    "unterminated modified UTF-7 shift sequence".into(),
                ));
            }
            let encoded = &bytes[start..i];
            i += 1; // consume '-'

            let mut decoded_bytes = Vec::with_capacity((encoded.len() * 3) / 4);
            let mut acc: u32 = 0;
            let mut bits: u32 = 0;
            for &ch in encoded {
                let val = b64_decode_val(ch)
                    .ok_or_else(|| ImapError::BadResponse("invalid base64 byte in modified UTF-7".into()))?;
                acc = (acc << 6) | u32::from(val);
                bits += 6;
                while bits >= 8 {
                    bits -= 8;
                    decoded_bytes.push(((acc >> bits) & 0xFF) as u8);
                }
            }
            // RFC 3501 requires unused trailing bits to be zero.
            if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
                return Err(ImapError::BadResponse(
                    "non-zero trailing padding bits in modified UTF-7".into(),
                ));
            }
            if decoded_bytes.len() % 2 != 0 {
                return Err(ImapError::BadResponse(
                    "odd byte count in modified UTF-7 UTF-16BE sequence".into(),
                ));
            }
            let units: Vec<u16> = decoded_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            for ch in char::decode_utf16(units) {
                let ch = ch.map_err(|_| {
                    ImapError::BadResponse("invalid UTF-16 surrogate in modified UTF-7".into())
                })?;
                out.push(ch);
            }
        } else if (0x20..=0x7E).contains(&b) {
            out.push(b as char);
            i += 1;
        } else {
            return Err(ImapError::BadResponse(
                "non-printable or non-ASCII byte in modified UTF-7".into(),
            ));
        }
    }

    Ok(out)
}

/// Resolves a charset name or common IANA/RFC alias to a canonical encoding name.
///
/// PHP equivalent: `EncodingAliases::get($encoding, $fallback)`.
#[must_use]
pub fn resolve_charset_alias(encoding: Option<&str>, fallback: &str) -> String {
    let Some(raw) = encoding else {
        return fallback.to_owned();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return fallback.to_owned();
    }
    let lower = trimmed.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !matches!(c, '-' | '_' | ' ')).collect();

    match compact.as_str() {
        "utf8" => return "UTF-8".to_owned(),
        "utf7imap" => return "UTF7-IMAP".to_owned(),
        "usascii" | "ascii" | "ansi341968" | "iso646us" => return "US-ASCII".to_owned(),
        "latin1" | "iso88591" | "isolatin1" | "l1" => return "ISO-8859-1".to_owned(),
        "latin2" | "iso88592" => return "ISO-8859-2".to_owned(),
        "latin9" | "iso885915" => return "ISO-8859-15".to_owned(),
        "cp1250" | "windows1250" => return "windows-1250".to_owned(),
        "cp1251" | "windows1251" => return "windows-1251".to_owned(),
        "cp1252" | "windows1252" => return "windows-1252".to_owned(),
        "cp1254" | "windows1254" => return "windows-1254".to_owned(),
        "cp1255" | "windows1255" => return "windows-1255".to_owned(),
        "cp1256" | "windows1256" => return "windows-1256".to_owned(),
        "gb2312" | "gbk" | "gb18030" => {
            return if compact == "gb18030" {
                "GB18030".to_owned()
            } else {
                "GBK".to_owned()
            };
        }
        "big5" => return "Big5".to_owned(),
        "shiftjis" | "sjis" | "mskanji" => return "Shift_JIS".to_owned(),
        "eucjp" => return "EUC-JP".to_owned(),
        "euckr" | "ksc56011987" => return "EUC-KR".to_owned(),
        "koi8r" => return "KOI8-R".to_owned(),
        "koi8u" => return "KOI8-U".to_owned(),
        _ => {}
    }

    if let Some(enc) = Encoding::for_label(trimmed.as_bytes()) {
        return enc.name().to_owned();
    }

    fallback.to_owned()
}

/// Returns `true` if the encoding label refers to modified UTF-7 (`UTF7-IMAP`).
///
/// PHP equivalent: `EncodingAliases::isUtf7($encoding)`.
#[must_use]
pub fn is_utf7_imap(encoding: &str) -> bool {
    let compact: String = encoding
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .collect();
    matches!(compact.as_str(), "utf7imap" | "utf7")
}

/// Converts bytes from a named charset into UTF-8 with an explicit output byte cap.
///
/// PHP equivalent: `EncodingAliases::convert($str, $from, "UTF-8")`.
pub fn convert_to_utf8_bounded(bytes: &[u8], charset: &str, max_bytes: usize) -> Result<String> {
    if bytes.len() > max_bytes {
        return Err(ImapError::LimitExceeded {
            limit: "max_body_bytes",
            max: max_bytes,
        });
    }
    if is_utf7_imap(charset) {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| ImapError::MimeError("invalid UTF-7 input bytes".into()))?;
        let decoded = decode_utf7_imap(s)?;
        if decoded.len() > max_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_body_bytes",
                max: max_bytes,
            });
        }
        return Ok(decoded);
    }

    let canonical = resolve_charset_alias(Some(charset), "UTF-8");
    if canonical.eq_ignore_ascii_case("UTF-8") || canonical.eq_ignore_ascii_case("US-ASCII") {
        let text = String::from_utf8_lossy(bytes).into_owned();
        if text.len() > max_bytes {
            return Err(ImapError::LimitExceeded {
                limit: "max_body_bytes",
                max: max_bytes,
            });
        }
        return Ok(text);
    }

    let decoded = laravel_rust_mail_mime_core::decode_to_utf8_bounded(bytes, &canonical, max_bytes, false)
        .map_err(|err| ImapError::MimeError(err.to_string()))?;
    Ok(decoded)
}

/// Computes the 8-character lowercase hexadecimal Castagnoli CRC32C checksum matching PHP's
/// `hash('crc32c', $data)`.
#[must_use]
pub fn crc32c_hex(data: &[u8]) -> String {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    format!("{:08x}", !crc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf7_imap_roundtrip_examples() {
        for sample in [
            "INBOX",
            "R&D",
            "A&&B",
            "INBOX/Café",
            "INBOX/Entwürfe",
            "INBOX/受信トレイ",
            "INBOX/Übersicht & Notizen",
            "",
        ] {
            let encoded = encode_utf7_imap(sample);
            let decoded = decode_utf7_imap(&encoded).expect("decode should succeed");
            assert_eq!(decoded, sample, "roundtrip failed for {sample} -> {encoded}");
        }
        assert_eq!(encode_utf7_imap("INBOX/Entwürfe"), "INBOX/Entw&APw-rfe");
        assert_eq!(encode_utf7_imap("R&D"), "R&-D");
    }

    #[test]
    fn utf7_imap_rejects_malformed() {
        assert!(decode_utf7_imap("INBOX/&unclosed").is_err());
        assert!(decode_utf7_imap("INBOX/&!!!-").is_err());
        assert!(decode_utf7_imap("INBOX/\x01bad").is_err());
    }

    #[test]
    fn crc32c_matches_rfc_test_vector() {
        assert_eq!(crc32c_hex(b"123456789"), "e3069283");
    }
}
