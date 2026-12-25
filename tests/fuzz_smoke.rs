use soroban_sdk::testutils::arbitrary::arbitrary::{Arbitrary, Unstructured};
use soroban_sdk::token::TokenClient;
use soroban_sdk::{Address, Env, Error, InvokeError, String, TryFromVal, Val};
use soroban_token_fuzzer::addrgen::{AddressGenerator, AddressType};
use soroban_token_fuzzer::input::{
    ApproveInput, BurnFromInput, BurnInput, Command, MintInput, Transaction, TransferFromInput,
    TransferInput,
};
use soroban_token_fuzzer::util::SmartI128;
use soroban_token_fuzzer::*;
use std::sync::{Arc, Mutex};

struct ExampleTokenOps {
    final_balances: Option<Arc<Mutex<Vec<i128>>>>,
    address_generator: Option<AddressGenerator>,
}

impl ExampleTokenOps {
    fn plain() -> Self {
        Self {
            final_balances: None,
            address_generator: None,
        }
    }

    fn recording(address_generator: AddressGenerator, out: Arc<Mutex<Vec<i128>>>) -> Self {
        Self {
            final_balances: Some(out),
            address_generator: Some(address_generator),
        }
    }
}

struct ExampleAdminClient<'a> {
    client: example_token::TokenClient<'a>,
}

impl ContractTokenOps for ExampleTokenOps {
    fn register_contract_init(&self, env: &Env, admin: &Address) -> Address {
        env.register(
            example_token::contract::Token,
            (
                admin,
                10_u32,
                String::from_str(env, "token"),
                String::from_str(env, "TKN"),
            ),
        )
    }

    fn reregister_contract(&self, env: &Env, token_contract_id: &Address) {
        reregister_native_contract(env, token_contract_id, example_token::contract::Token);
        if let (Some(out), Some(gen)) = (&self.final_balances, &self.address_generator) {
            let client = TokenClient::new(env, token_contract_id);
            let signers = gen.generate_signers(env);
            let balances = signers.iter().map(|s| client.balance(&s.address)).collect();
            *out.lock().unwrap() = balances;
        }
    }

    fn new_admin_client<'a>(
        &self,
        env: &Env,
        token_contract_id: &Address,
    ) -> Box<dyn TokenAdminClient<'a> + 'a> {
        Box::new(ExampleAdminClient {
            client: example_token::TokenClient::new(env, token_contract_id),
        })
    }
}

impl<'a> TokenAdminClient<'a> for ExampleAdminClient<'a> {
    fn try_mint(
        &self,
        to: &Address,
        amount: &i128,
    ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>> {
        self.client.try_mint(to, amount)
    }
}

fn directed_muxed_and_lifecycle_input(address_types: [AddressType; 3]) -> Input {
    Input {
        address_generator: AddressGenerator {
            address_seed: 42,
            address_types,
        },
        transactions: vec![
            Transaction {
                commands: vec![
                    Command::Mint(MintInput {
                        amount: SmartI128(1_000),
                        to_account_index: 1,
                        auths: [true, true, true],
                    }),
                    // Plain transfer
                    Command::Transfer(TransferInput {
                        amount: SmartI128(200),
                        from_account_index: 1,
                        to_account_index: 2,
                        to_muxed_id: None,
                        auths: [true, true, true],
                    }),
                    // Muxed transfer (CAP-67 M... for Account, CAP-84 W... for Contract)
                    Command::Transfer(TransferInput {
                        amount: SmartI128(150),
                        from_account_index: 1,
                        to_account_index: 2,
                        to_muxed_id: Some(987654321),
                        auths: [true, true, true],
                    }),
                    Command::Approve(ApproveInput {
                        amount: SmartI128(300),
                        expiration_ledger: 50_000,
                        from_account_index: 1,
                        spender_account_index: 2,
                        auths: [true, true, true],
                    }),
                    // Zero-amount transfer_from should not modify temporary TTLs
                    Command::TransferFrom(TransferFromInput {
                        amount: SmartI128(0),
                        spender_account_index: 2,
                        from_account_index: 1,
                        to_account_index: 0,
                        auths: [true, true, true],
                    }),
                    Command::TransferFrom(TransferFromInput {
                        amount: SmartI128(100),
                        spender_account_index: 2,
                        from_account_index: 1,
                        to_account_index: 0,
                        auths: [true, true, true],
                    }),
                    Command::BurnFrom(BurnFromInput {
                        amount: SmartI128(50),
                        spender_account_index: 2,
                        from_account_index: 1,
                        auths: [true, true, true],
                    }),
                    Command::Burn(BurnInput {
                        amount: SmartI128(25),
                        from_account_index: 0,
                        auths: [true, true, true],
                    }),
                ],
                // Multi-increment ledger advance (triggers snapshot + keep_contracts_alive + reregister)
                advance_ledgers: 10_000,
            },
            Transaction {
                commands: vec![Command::Transfer(TransferInput {
                    amount: SmartI128(50),
                    from_account_index: 2,
                    to_account_index: 0,
                    to_muxed_id: Some(42),
                    auths: [true, true, true],
                })],
                advance_ledgers: 500,
            },
        ],
    }
}

fn seeded_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    (0..len)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

#[test]
fn fuzz_native_token_public_api_smoke() {
    audit_token_arguments(Config::native());
    for types in [
        [
            AddressType::Account,
            AddressType::Account,
            AddressType::Account,
        ],
        [
            AddressType::Account,
            AddressType::Contract,
            AddressType::Account,
        ],
        [
            AddressType::Contract,
            AddressType::Contract,
            AddressType::Contract,
        ],
    ] {
        fuzz_token(Config::native(), directed_muxed_and_lifecycle_input(types));
    }

    for seed in 0..16u64 {
        let raw = seeded_bytes(seed, 512);
        let mut u = Unstructured::new(&raw);
        if let Ok(input) = Input::arbitrary(&mut u) {
            let _ = fuzz_token(Config::native(), input);
        }
    }
}

#[test]
fn fuzz_example_token_public_api_smoke() {
    audit_token_arguments(Config::contract(ExampleTokenOps::plain()));
    for types in [
        [
            AddressType::Account,
            AddressType::Account,
            AddressType::Account,
        ],
        [
            AddressType::Account,
            AddressType::Contract,
            AddressType::Account,
        ],
        [
            AddressType::Contract,
            AddressType::Contract,
            AddressType::Contract,
        ],
    ] {
        let input = directed_muxed_and_lifecycle_input(types);
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let ops = ExampleTokenOps::recording(input.address_generator.clone(), recorded.clone());
        fuzz_token(Config::contract(ops), input);
        assert_eq!(*recorded.lock().unwrap(), vec![125, 500, 300]);
    }

    for seed in 0..16u64 {
        let raw = seeded_bytes(seed, 512);
        let mut u = Unstructured::new(&raw);
        if let Ok(input) = Input::arbitrary(&mut u) {
            let _ = fuzz_token(Config::contract(ExampleTokenOps::plain()), input);
        }
    }
}
