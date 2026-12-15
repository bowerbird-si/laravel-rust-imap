#![no_main]

use laravel_rust_imap_core::{ProtocolLimits, parse_raw_response_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ProtocolLimits::default()
        .with_max_line_bytes(4096)
        .with_max_literal_bytes(16 * 1024)
        .with_max_response_bytes(32 * 1024)
        .with_max_paren_depth(32);
    let _ = parse_raw_response_bytes(data, &limits);
});
