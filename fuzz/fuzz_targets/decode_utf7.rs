#![no_main]

use laravel_rust_imap_core::{decode_utf7_imap, encode_utf7_imap};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = decode_utf7_imap(s);
        let encoded = encode_utf7_imap(s);
        let decoded = decode_utf7_imap(&encoded);
        debug_assert_eq!(decoded.as_deref().ok(), Some(s));
    }
});
