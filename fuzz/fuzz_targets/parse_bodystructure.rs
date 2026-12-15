#![no_main]

use laravel_rust_imap_core::{BodyStructure, ProtocolLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ProtocolLimits::default()
        .with_max_paren_depth(48)
        .with_max_bodystructure_depth(24)
        .with_max_bodystructure_parts(128)
        .with_max_response_bytes(32 * 1024);
    let _ = BodyStructure::parse_raw(data, &limits);
});
