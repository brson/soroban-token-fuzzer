#![no_main]

use libfuzzer_sys::{fuzz_target, Corpus};
use soroban_token_fuzzer::*;
use std::sync::Once;

static AUDIT: Once = Once::new();

fuzz_target!(|input: Input| -> Corpus {
    AUDIT.call_once(|| audit_token_arguments(Config::native()));
    let config = Config::native();
    fuzz_token(config, input)
});
