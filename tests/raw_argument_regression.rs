use libfuzzer_sys::Corpus;
use soroban_sdk::testutils::arbitrary::arbitrary::{Arbitrary, Unstructured};
use soroban_sdk::{Address, Env, Error, IntoVal, InvokeError, Symbol, TryFromVal, Val, Vec};
use soroban_token_fuzzer::{audit_token_arguments, Config, ContractTokenOps, TokenAdminClient};
use soroban_token_fuzzer::{fuzz_token, Input};

// Built with stock wat2wasm from kalepail/bare-stellar token/published.wat and token/token.wat.
// The first is the historical X post; the second validates addresses at construction and in calls, and uses separate persistent entries.
const PUBLISHED: &[u8] = include_bytes!("fixtures/published-vulnerable.wasm");
const REVISED: &[u8] = include_bytes!("fixtures/revised.wasm");

struct WasmToken(&'static [u8]);

struct WasmAdmin {
    env: Env,
    contract: Address,
}

impl ContractTokenOps for WasmToken {
    fn register_contract_init(&self, env: &Env, admin: &Address) -> Address {
        env.register(self.0, (admin,))
    }

    fn reregister_contract(&self, _env: &Env, _token_contract_id: &Address) {}

    fn new_admin_client<'a>(
        &self,
        env: &Env,
        token_contract_id: &Address,
    ) -> Box<dyn TokenAdminClient<'a> + 'a> {
        Box::new(WasmAdmin {
            env: env.clone(),
            contract: token_contract_id.clone(),
        })
    }
}

impl<'a> TokenAdminClient<'a> for WasmAdmin {
    fn try_mint(
        &self,
        to: &Address,
        amount: &i128,
    ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>> {
        let args: Vec<Val> = (to, *amount).into_val(&self.env);
        self.env
            .try_invoke_contract(&self.contract, &Symbol::new(&self.env, "mint"), args)
    }
}

#[test]
fn malformed_address_audit_distinguishes_published_and_revised_wasm() {
    audit_token_arguments(Config::contract(WasmToken(REVISED)));
    let failure = std::panic::catch_unwind(|| {
        audit_token_arguments(Config::contract(WasmToken(PUBLISHED)));
    })
    .expect_err("published vulnerable WASM unexpectedly passed the audit");
    let message = failure
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| failure.downcast_ref::<&str>().copied())
        .unwrap_or_default();
    assert!(message.contains("approve accepted Bytes"), "{message}");
}

#[test]
fn revised_wasm_model_smoke() {
    audit_token_arguments(Config::contract(WasmToken(REVISED)));
    let mut kept = 0;
    for seed in 0..1024u64 {
        let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let raw: std::vec::Vec<u8> = (0..512)
            .map(|_| {
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
            })
            .collect();
        let mut input = Unstructured::new(&raw);
        if let Ok(case) = Input::arbitrary(&mut input) {
            kept += matches!(
                fuzz_token(Config::contract(WasmToken(REVISED)), case),
                Corpus::Keep
            ) as usize;
        }
    }
    assert!(kept >= 200, "only {kept} inputs exercised the token");
}
