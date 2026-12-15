#![no_main]

use laravel_rust_imap_core::{Config, Message, ProtocolLimits, sanitize_attachment_filename};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ProtocolLimits::default()
        .with_max_body_bytes(64 * 1024)
        .with_max_attachment_bytes(32 * 1024);
    let cfg = Config::new();
    let _ = Message::from_bytes(data, &cfg, &limits);
    if let Ok(s) = std::str::from_utf8(data) {
        let safe = sanitize_attachment_filename(s, Some("seed"));
        debug_assert!(!safe.contains('/'));
        debug_assert!(!safe.contains('\\'));
        debug_assert!(!safe.contains('\0'));
        debug_assert!(safe.len() <= 255);
    }
});
