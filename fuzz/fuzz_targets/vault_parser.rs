#![no_main]

use libfuzzer_sys::fuzz_target;
use vault_core::VaultFile;

fuzz_target!(|data: &[u8]| {
    // 1. Parsing arbitrary untrusted bytes must NEVER panic, overflow, or OOM.
    if let Ok(parsed) = VaultFile::from_bytes(data) {
        // 2. If parsing succeeded, invariants must hold and re-serialization must round-trip cleanly.
        assert!(parsed.header.kdf_params.validate().is_ok());
        if let Ok(reserialized) = parsed.to_bytes() {
            let reparsed = VaultFile::from_bytes(&reserialized);
            assert!(reparsed.is_ok());
        }
    }
});
