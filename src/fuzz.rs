use crate::addrgen::{AddressGenerator, TestSigner};
use crate::config::*;
use crate::input::*;
use crate::util::*;
use crate::DAY_IN_LEDGERS;
use ed25519_dalek::{Signer, SigningKey};
use itertools::Itertools;
use libfuzzer_sys::Corpus;
use num_bigint::BigInt;
use sha2::{Digest, Sha256};
use soroban_sdk::testutils::MuxedAddress as _;
use soroban_sdk::testutils::Snapshot;
use soroban_sdk::testutils::{EnvTestConfig, Events, Ledger, LedgerInfo};
use soroban_sdk::xdr::{ContractDataDurability, LedgerKey};
use soroban_sdk::xdr::{
    HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs, ScAddress, ScSymbol,
    ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, VecM,
};
use soroban_sdk::xdr::{Limited, Limits, WriteXdr};
use soroban_sdk::xdr::{ScErrorCode, ScErrorType};
use soroban_sdk::{
    contract, contractimpl, contracttype, token::TokenClient, Address, Bytes, BytesN, Env, Error,
    IntoVal, InvokeError, MuxedAddress, Symbol, TryFromVal, Val,
};
use std::collections::BTreeMap;
use std::vec::Vec as RustVec;

// Default `min_persistent_entry_ttl - 1` (4096 - 1) in test `LedgerInfo`.
const MAX_LEDGERS_TO_ADVANCE: u32 = 4095;

type TokenContractResult =
    Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>>;

pub fn fuzz_token(config: Config, input: Input) -> Corpus {
    fuzz_token_inner(config, input).0
}

/// Run directed positive and malformed-argument checks before fuzzing a token.
/// Typed `TokenClient` calls cannot send a Bytes value in an Address position.
/// A separate environment keeps mock authorization from weakening the main fuzzer.
pub fn audit_token_arguments(config: Config) {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.cost_estimate().disable_resource_limits();
    let addresses = AddressGenerator {
        address_seed: 42,
        address_types: [
            crate::addrgen::AddressType::Account,
            crate::addrgen::AddressType::Account,
            crate::addrgen::AddressType::Account,
        ],
    };
    addresses.setup_account_storage(&env);
    let signers = addresses.generate_signers(&env);
    let admin = &signers[0].address;
    let recipient = &signers[1].address;
    let contract = config.register_contract_init(&env, admin);
    env.mock_all_auths();

    // A reject-all contract must fail this audit even if it rejects every bad input.
    let admin_client = config.new_admin_client(&env, &contract);
    admin_client
        .try_mint(admin, &2)
        .expect("valid mint was rejected")
        .expect("valid mint returned the wrong type");
    let token = TokenClient::new(&env, &contract);
    assert_eq!(
        token.balance(admin),
        2,
        "valid mint did not credit the admin"
    );
    token.transfer(admin, &MuxedAddress::from(recipient), &1);
    assert_eq!(
        token.balance(recipient),
        1,
        "valid transfer did not credit the recipient"
    );

    let malformed = Bytes::from_slice(&env, &[0; 21_704]);
    let cases: [(&str, soroban_sdk::Vec<Val>); 3] = [
        ("approve", (admin, &malformed, 0_i128, 0_u32).into_val(&env)),
        ("burn_from", (recipient, &malformed, 0_i128).into_val(&env)),
        (
            "transfer_from",
            (recipient, &malformed, admin, 0_i128).into_val(&env),
        ),
    ];
    for (function, args) in cases {
        let before = env.to_snapshot().ledger;
        let result =
            env.try_invoke_contract::<Val, Error>(&contract, &Symbol::new(&env, function), args);
        assert!(
            result.is_err(),
            "{function} accepted Bytes in an Address position"
        );
        assert_eq!(
            env.to_snapshot().ledger,
            before,
            "{function} changed ledger state after malformed input"
        );
    }
}

fn fuzz_token_inner(config: Config, input: Input) -> (Corpus, Option<ContractState>) {
    if input.transactions.iter().all(|tx| tx.commands.is_empty()) {
        return (Corpus::Reject, None);
    }

    //eprintln!("input: {input:#?}");

    // We use a new Env each transaction, and the prng seed needs to be set
    // explicitly. This variable tracks the seed. If we don't change the seed we
    // see mysterious errors calling unknown contract methods because we
    // accidentally generated duplicate addresses (in Env::register)
    // and installed different contracts to them.
    //
    // cc https://discord.com/channels/897514728459468821/1202349664196632677/1216880949124534293
    let mut env_prng_seed: u64 = 0;

    // The initial Env. This will be destroyed and recreated when we advance time,
    // to simulate distinct transactions.
    let mut env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.cost_estimate().disable_resource_limits();
    set_env_prng_seed(&env, &mut env_prng_seed);

    let token_contract_id_bytes: RustVec<u8>;

    // Do initial setup, including registering the contract.
    {
        input.address_generator.setup_account_storage(&env);

        let signers = input.address_generator.generate_signers(&env);
        let admin = &signers[0].address;

        let token_contract_id = config.register_contract_init(&env, admin);
        token_contract_id_bytes = address_to_bytes(&token_contract_id);
    }

    let mut contract_state = ContractState::init();
    let mut current_state = CurrentState::new(
        &env,
        &config,
        &token_contract_id_bytes,
        &input.address_generator,
    );
    let mut signature_nonce = 0;

    // Save some values that should never change
    // fixme put this in the ContractState ctor
    {
        let token_client = &current_state.token_client;
        let signers = input.address_generator.generate_signers(&env);
        let admin = &signers[0].address;

        // Some tokens have an initial balance > 0.
        // e.g. CometDEX LP token needs some initial balance for the pool to be "finalized" (activated).
        // This assumes that balance is minted to the admin and asks the contract for the initial balance.
        let init_balance = token_client.balance(admin);
        if init_balance > 0 {
            contract_state.set_balance(admin, init_balance);
            contract_state.set_sum_of_mints(init_balance);
        }

        contract_state.name = string_to_bytes(token_client.name());
        contract_state.symbol = string_to_bytes(token_client.symbol());
        contract_state.decimals = token_client.decimals();
    }

    for transaction in &input.transactions {
        // The Env will be different for each tx, so we need to reconstruct
        // everything that depends on it.
        env.cost_estimate().budget().reset_unlimited();

        for command in &transaction.commands {
            exec_command(
                &command,
                &env,
                &token_contract_id_bytes,
                &mut contract_state,
                &current_state,
                &mut signature_nonce,
            );
        }

        // Advance time and begin new transaction
        {
            env = advance_time(
                &config,
                env,
                &token_contract_id_bytes,
                transaction.advance_ledgers,
                &mut env_prng_seed,
            );
            // NB: This env is reconstructed and all previous env-based objects are invalid

            current_state = CurrentState::new(
                &env,
                &config,
                &token_contract_id_bytes,
                &input.address_generator,
            );

            // update saved allowance number after advance ledgers
            // fixme track expiration ledger instead of asking the contract
            {
                let pairs = current_state
                    .accounts
                    .iter()
                    .cartesian_product(current_state.accounts.iter());
                for (signer1, signer2) in pairs {
                    let expected_allowance =
                        contract_state.get_allowance(&signer1.address, &signer2.address);
                    let actual_allowance = current_state
                        .token_client
                        .allowance(&signer1.address, &signer2.address);
                    if actual_allowance == 0 && expected_allowance != 0 {
                        // Assume the allowance expired.
                        contract_state.set_allowance(
                            &signer1.address,
                            &signer2.address,
                            actual_allowance,
                        );
                    }
                }
            }

            assert_state(&contract_state, &current_state);
        }
    }

    (Corpus::Keep, Some(contract_state))
}

fn exec_command(
    command: &Command,
    env: &Env,
    token_contract_id_bytes: &[u8],
    contract_state: &mut ContractState,
    current_state: &CurrentState,
    signature_nonce: &mut i64,
) {
    let admin_client = &current_state.admin_client;
    let token_client = &current_state.token_client;
    let accounts = &current_state.accounts;

    match command {
        Command::Mint(input) => {
            mock_auths_for_command(
                env,
                "mint",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (&accounts[input.to_account_index].address, input.amount.0).into_val(env),
            );

            let r =
                admin_client.try_mint(&accounts[input.to_account_index].address, &input.amount.0);

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if !input.auths[0] {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                contract_state
                    .add_balance(&accounts[input.to_account_index].address, input.amount.0);
                contract_state.sum_of_mints =
                    contract_state.sum_of_mints.clone() + BigInt::from(input.amount.0);
            }
        }
        Command::Approve(input) => {
            mock_auths_for_command(
                env,
                "approve",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (
                    &accounts[input.from_account_index].address,
                    &accounts[input.spender_account_index].address,
                    input.amount.0,
                    input.expiration_ledger,
                )
                    .into_val(env),
            );

            let r = token_client.try_approve(
                &accounts[input.from_account_index].address,
                &accounts[input.spender_account_index].address,
                &input.amount.0,
                &input.expiration_ledger,
            );

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if input.auths[input.from_account_index] == false {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                contract_state.set_allowance(
                    &accounts[input.from_account_index].address,
                    &accounts[input.spender_account_index].address,
                    input.amount.0,
                );
            }
        }
        Command::TransferFrom(input) => {
            mock_auths_for_command(
                env,
                "transfer_from",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (
                    &accounts[input.spender_account_index].address,
                    &accounts[input.from_account_index].address,
                    &accounts[input.to_account_index].address,
                    input.amount.0,
                )
                    .into_val(env),
            );

            let pre_snapshot = env.to_snapshot();

            let r = token_client.try_transfer_from(
                &accounts[input.spender_account_index].address,
                &accounts[input.from_account_index].address,
                &accounts[input.to_account_index].address,
                &input.amount.0,
            );

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if input.auths[input.spender_account_index] == false {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                let post_snapshot = env.to_snapshot();
                check_for_zero_allowance_bug(
                    &current_state.token_client.address,
                    input.amount.0,
                    pre_snapshot,
                    post_snapshot,
                );

                contract_state
                    .sub_balance(&accounts[input.from_account_index].address, input.amount.0);
                contract_state
                    .add_balance(&accounts[input.to_account_index].address, input.amount.0);

                contract_state.sub_allowance(
                    &accounts[input.from_account_index].address,
                    &accounts[input.spender_account_index].address,
                    input.amount.0,
                );
            }
        }
        Command::Transfer(input) => {
            let to_addr = &accounts[input.to_account_index].address;
            let to_muxed = match input.to_muxed_id {
                Some(id) => MuxedAddress::new(to_addr, id),
                None => MuxedAddress::from(to_addr),
            };

            mock_auths_for_command(
                env,
                "transfer",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (
                    &accounts[input.from_account_index].address,
                    &to_muxed,
                    input.amount.0,
                )
                    .into_val(env),
            );

            let r = token_client.try_transfer(
                &accounts[input.from_account_index].address,
                &to_muxed,
                &input.amount.0,
            );

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if input.auths[input.from_account_index] == false {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                contract_state
                    .sub_balance(&accounts[input.from_account_index].address, input.amount.0);
                contract_state
                    .add_balance(&accounts[input.to_account_index].address, input.amount.0);
            }
        }
        Command::BurnFrom(input) => {
            mock_auths_for_command(
                env,
                "burn_from",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (
                    &accounts[input.spender_account_index].address,
                    &accounts[input.from_account_index].address,
                    input.amount.0,
                )
                    .into_val(env),
            );

            let r = token_client.try_burn_from(
                &accounts[input.spender_account_index].address,
                &accounts[input.from_account_index].address,
                &input.amount.0,
            );

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if input.auths[input.spender_account_index] == false {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                contract_state
                    .sub_balance(&accounts[input.from_account_index].address, input.amount.0);

                contract_state.sub_allowance(
                    &accounts[input.from_account_index].address,
                    &accounts[input.spender_account_index].address,
                    input.amount.0,
                );

                contract_state.sum_of_burns =
                    contract_state.sum_of_burns.clone() + &BigInt::from(input.amount.0);
            }
        }
        Command::Burn(input) => {
            mock_auths_for_command(
                env,
                "burn",
                &input.auths,
                current_state,
                token_contract_id_bytes,
                signature_nonce,
                (&accounts[input.from_account_index].address, input.amount.0).into_val(env),
            );

            let r =
                token_client.try_burn(&accounts[input.from_account_index].address, &input.amount.0);

            verify_token_contract_result(&env, &r);

            if input.amount.0 < 0 {
                assert!(r.is_err());
            }

            if input.auths[input.from_account_index] == false {
                assert!(r.is_err());
            }

            if let Ok(r) = r {
                let _r = r.expect("ok");

                contract_state
                    .sub_balance(&accounts[input.from_account_index].address, input.amount.0);

                contract_state.sum_of_burns =
                    contract_state.sum_of_burns.clone() + &BigInt::from(input.amount.0);
            }
        }
        Command::ApproveAndTransferFrom(input) => {
            exec_command(
                &Command::Approve(input.to_approve_input()),
                env,
                token_contract_id_bytes,
                contract_state,
                current_state,
                signature_nonce,
            );

            exec_command(
                &Command::TransferFrom(input.to_transfer_from_input()),
                env,
                token_contract_id_bytes,
                contract_state,
                current_state,
                signature_nonce,
            );
        }
        Command::ApproveAndBurnFrom(input) => {
            exec_command(
                &Command::Approve(input.to_approve_input()),
                env,
                token_contract_id_bytes,
                contract_state,
                current_state,
                signature_nonce,
            );

            exec_command(
                &Command::BurnFrom(input.to_burn_from_input()),
                env,
                token_contract_id_bytes,
                contract_state,
                current_state,
                signature_nonce,
            );
        }
    }
}

/// This tracks what we believe is true about the internal contract state.
///
/// We mirror calculations about balances etc that we expect the contract
/// is making, which means we will be wrong if the token implements economics
/// that differ from the example token.
///
/// This kind of state mirroring I would not generally do in a fuzz test
/// but since the token interface is small and it can be used to test that
/// multiple implementations behave in similar ways, I think it is worth
/// the potential maintenance brittleness.
///
/// Since this state is persistent across transactions,
/// it can not store anything containing an `Env`. Instead
/// it can contain accessors that instantiate various contract
/// types from any `Env`.
pub struct ContractState {
    name: RustVec<u8>,
    symbol: RustVec<u8>,
    decimals: u32,
    balances: BTreeMap<RustVec<u8>, i128>,
    allowances: BTreeMap<(RustVec<u8>, RustVec<u8>), i128>, // (from, spender)
    sum_of_mints: BigInt,
    sum_of_burns: BigInt,
}

impl ContractState {
    fn init() -> Self {
        ContractState {
            name: Vec::<u8>::new(),
            symbol: Vec::<u8>::new(),
            decimals: 0,
            balances: BTreeMap::default(),
            allowances: BTreeMap::default(),
            sum_of_mints: BigInt::default(),
            sum_of_burns: BigInt::default(),
        }
    }

    fn set_sum_of_mints(&mut self, amount: i128) {
        assert!(amount >= 0);

        self.sum_of_mints = BigInt::from(amount);
    }

    fn set_balance(&mut self, addr: &Address, new_balance: i128) {
        assert!(new_balance >= 0);

        let addr_bytes = address_to_bytes(addr);
        self.balances.insert(addr_bytes, new_balance);
    }

    fn get_balance(&self, addr: &Address) -> i128 {
        let addr_bytes = address_to_bytes(addr);
        self.balances.get(&addr_bytes).copied().unwrap_or(0)
    }

    fn sub_balance(&mut self, addr: &Address, amount: i128) {
        let addr_bytes = address_to_bytes(addr);
        let balance = self.get_balance(addr);
        let new_balance = balance.checked_sub(amount).expect("overflow");
        assert!(new_balance >= 0);
        self.balances.insert(addr_bytes, new_balance);
    }

    fn add_balance(&mut self, addr: &Address, amount: i128) {
        let addr_bytes = address_to_bytes(addr);
        let balance = self.get_balance(addr);
        let new_balance = balance.checked_add(amount).expect("overflow");
        assert!(new_balance >= 0);
        self.balances.insert(addr_bytes, new_balance);
    }

    fn set_allowance(&mut self, from: &Address, spender: &Address, amount: i128) {
        assert!(amount >= 0);
        let from_bytes = address_to_bytes(from);
        let spender_bytes = address_to_bytes(spender);
        self.allowances.insert((from_bytes, spender_bytes), amount);
    }

    fn get_allowance(&self, from: &Address, spender: &Address) -> i128 {
        let from_bytes = address_to_bytes(from);
        let spender_bytes = address_to_bytes(spender);
        self.allowances
            .get(&(from_bytes, spender_bytes))
            .copied()
            .unwrap_or(0)
    }

    fn sub_allowance(&mut self, from: &Address, spender: &Address, amount: i128) {
        let allowance = self.get_allowance(from, spender);
        let new_allowance = allowance.checked_sub(amount).expect("overflow");
        assert!(new_allowance >= 0);
        self.set_allowance(from, spender, new_allowance);
    }
}

/// State that dependso on the `Env` and is reconstructed
/// every transaction.
struct CurrentState<'a> {
    accounts: Vec<TestSigner>,
    admin_client: Box<dyn TokenAdminClient<'a> + 'a>,
    token_client: TokenClient<'a>,
}

impl<'a> CurrentState<'a> {
    fn new(
        env: &Env,
        config: &Config,
        token_contract_id_bytes: &[u8],
        address_generator: &AddressGenerator,
    ) -> Self {
        let token_contract_id =
            Address::from_string_bytes(&Bytes::from_slice(env, &token_contract_id_bytes));
        let admin_client = config.new_admin_client(env, &token_contract_id);
        let token_client = TokenClient::new(env, &token_contract_id);

        let accounts = address_generator.generate_signers(env);

        CurrentState {
            accounts,
            admin_client,
            token_client,
        }
    }
}

fn assert_state(contract: &ContractState, current: &CurrentState) {
    let token_client = &current.token_client;

    assert!(contract.name.eq(&string_to_bytes(token_client.name())));
    assert!(contract.symbol.eq(&string_to_bytes(token_client.symbol())));
    assert_eq!(contract.decimals, token_client.decimals());

    for signer in &current.accounts {
        assert_eq!(
            contract.get_balance(&signer.address),
            token_client.balance(&signer.address)
        );
        assert!(token_client.balance(&signer.address) >= 0)
    }

    let pairs = current
        .accounts
        .iter()
        .cartesian_product(current.accounts.iter());

    for (signer1, signer2) in pairs {
        assert_eq!(
            contract.get_allowance(&signer1.address, &signer2.address),
            token_client.allowance(&signer1.address, &signer2.address),
        );
    }

    let sum_of_balances_0 = &contract.sum_of_mints - &contract.sum_of_burns;
    let sum_of_balances_1 = current
        .accounts
        .iter()
        .map(|a| BigInt::from(token_client.balance(&a.address)))
        .sum();

    assert_eq!(sum_of_balances_0, sum_of_balances_1);
}

/// Advance time, but do it in increments, periodically pinging the contract to
/// keep it alive.
fn advance_time(
    config: &Config,
    mut env: Env,
    token_contract_id_bytes: &[u8],
    ledgers: u32,
    env_prng_seed: &mut u64,
) -> Env {
    let to_ledger = env
        .ledger()
        .sequence()
        .checked_add(ledgers)
        .expect("end of time");

    loop {
        let curr_ledger = env.ledger().get().sequence_number;
        assert!(curr_ledger < to_ledger);

        let next_ledger = curr_ledger
            .checked_add(MAX_LEDGERS_TO_ADVANCE)
            .expect("end of time");
        let next_ledger = next_ledger.min(to_ledger);

        let advance_ledgers = next_ledger - curr_ledger;

        env = advance_env(env, advance_ledgers, env_prng_seed);

        let token_contract_id =
            Address::from_string_bytes(&Bytes::from_slice(&env, &token_contract_id_bytes));
        config.reregister_contract(&env, &token_contract_id);

        if next_ledger == to_ledger {
            break;
        } else {
            config.keep_contracts_alive(&env, &token_contract_id);
        }
    }

    env
}

/// Produces a new `Env` after advancing some number of ledgers
fn advance_env(prev_env: Env, ledgers: u32, env_prng_seed: &mut u64) -> Env {
    use soroban_sdk::testutils::Ledger as _;

    let secs_per_ledger = {
        let secs_per_day = 60 * 60 * 24;
        let ledgers_per_day = DAY_IN_LEDGERS as u64;
        secs_per_day / ledgers_per_day
    };
    let ledger_time = secs_per_ledger
        .checked_mul(ledgers as u64)
        .expect("end of time");

    // We can either advance the ledger by
    // completely reconstructing the `Env` from a snapshot (prefered),
    // or by just frobbing the ledger of the storage and preserving
    // the same `Env`.
    let use_snapshot = true;

    if !use_snapshot {
        let env = prev_env.clone();
        env.ledger().with_mut(|ledger| {
            ledger.sequence_number = ledger
                .sequence_number
                .checked_add(ledgers)
                .expect("end of time");
            ledger.timestamp = ledger
                .timestamp
                .checked_add(ledger_time)
                .expect("end of time");
        });

        env
    } else {
        let mut snapshot = prev_env.to_snapshot();
        snapshot.ledger.sequence_number = snapshot
            .ledger
            .sequence_number
            .checked_add(ledgers)
            .expect("end of time");
        snapshot.ledger.timestamp = snapshot
            .ledger
            .timestamp
            .checked_add(ledger_time)
            .expect("end of time");

        purge_expired_entries(&mut snapshot);
        // todo purge events and auths?

        let mut env = Env::from_snapshot(snapshot);
        env.set_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.cost_estimate().disable_resource_limits();
        set_env_prng_seed(&env, env_prng_seed);

        env
    }
}

/// Purge expired temporary ledger entries before restoring the snapshot.
///
/// Under CAP-66 (Protocol 23+), expired `Persistent` and `ContractCode` entries
/// are archived rather than deleted and are auto-restored by the host on access,
/// so they must remain in the snapshot. Only `Temporary` entries vanish on
/// expiration.
fn purge_expired_entries(snapshot: &mut Snapshot) {
    let curr_ledger = snapshot.ledger.sequence_number;
    snapshot
        .ledger
        .ledger_entries
        .retain(|(key, (_entry, expiration_ledger))| {
            let is_temporary = matches!(
                key.as_ref(),
                LedgerKey::ContractData(data)
                    if data.durability == ContractDataDurability::Temporary
            );
            if !is_temporary {
                return true;
            }

            expiration_ledger.map_or(true, |exp| exp >= curr_ledger)
        });
}

// Note: `soroban-env-host` normalizes recoverable non-contract errors to
// `Context/InvalidAction` before returning to `try_*` clients, so bare panics
// currently surface as `Context/InvalidAction` rather than `WasmVm/InvalidAction`.
// Preserved as-is for parity with existing token contracts (including `example-token`).
fn verify_token_contract_result(env: &Env, r: &TokenContractResult) {
    match r {
        Err(Ok(e)) => {
            if e.is_type(ScErrorType::WasmVm) && e.is_code(ScErrorCode::InvalidAction) {
                let msg = "contract failed with InvalidAction - unexpected panic?";
                eprintln!("{msg}");
                print_diagnostics(env);
                panic!("{msg}");
            }
        }
        _ => {}
    }
}

fn print_diagnostics(env: &Env) {
    eprintln!("recent events (10):");
    for (i, event) in env
        .events()
        .all()
        .events()
        .iter()
        .rev()
        .take(10)
        .enumerate()
    {
        eprintln!("{i}: {event:?}");
    }
}

#[contract]
pub struct MockAuthContract;

#[contractimpl]
impl MockAuthContract {
    #[allow(non_snake_case)]
    pub fn __check_auth(_signature_payload: Val, _signatures: Val, _auth_context: Val) {}
}

fn mock_auths_for_command(
    env: &Env,
    fn_name: &str,
    auths: &[bool],
    current_state: &CurrentState,
    token_contract_id_bytes: &[u8],
    signature_nonce: &mut i64,
    args: soroban_sdk::Vec<Val>,
) {
    let curr_ledger = env.ledger().sequence();
    let max_entry_ttl = env.ledger().get().max_entry_ttl;
    let expiration_ledger = curr_ledger + max_entry_ttl - 1;

    let token_contract_id =
        Address::from_string_bytes(&Bytes::from_slice(env, token_contract_id_bytes));
    let token_contract_sc_address = ScAddress::try_from(token_contract_id).unwrap();

    let mut auth_entries = RustVec::new();

    for i in 0..NUMBER_OF_ADDRESSES {
        if auths[i] {
            let signer = &current_state.accounts[i];
            let sc_address = ScAddress::try_from(signer.address.clone()).unwrap();

            let is_contract_address = signer.key.is_none();

            // contract addresses need to have registered contracts to be authorizers,
            // at least according to the sdk's mock_auths method
            if is_contract_address {
                env.register_at(&signer.address, MockAuthContract, ());
            }

            let mut credentials = SorobanAddressCredentials {
                address: sc_address,
                nonce: *signature_nonce,
                signature_expiration_ledger: expiration_ledger,
                signature: ScVal::Void, // updated below for non-contract addresses
            };

            let root_invocation = SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: token_contract_sc_address.clone(),
                    function_name: ScSymbol(fn_name.try_into().unwrap()),
                    args: VecM::try_from(args.clone()).unwrap(),
                }),
                sub_invocations: Default::default(),
            };

            if let Some(key) = &signer.key {
                let signature_payload_preimage =
                    HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
                        network_id: env
                            .host()
                            .with_ledger_info(|li: &LedgerInfo| Ok(li.network_id))
                            .unwrap()
                            .try_into()
                            .unwrap(),
                        invocation: root_invocation.clone(),
                        nonce: *signature_nonce,
                        signature_expiration_ledger: expiration_ledger,
                    });

                let mut buf = vec![];
                let mut unlimited_buf = Limited::new(&mut buf, Limits::none());
                signature_payload_preimage
                    .write_xdr(&mut unlimited_buf)
                    .unwrap();
                let signature_payload: [u8; 32] = Sha256::digest(&buf).try_into().unwrap();

                let signature = sign_payload_for_account(env, key, &signature_payload);
                let signatures = soroban_sdk::vec![env, signature];
                credentials.signature = signatures.try_into().unwrap();
            }

            *signature_nonce += 1;

            let auth_entry = SorobanAuthorizationEntry {
                credentials: SorobanCredentials::Address(credentials),
                root_invocation,
            };
            auth_entries.push(auth_entry);
        }
    }

    env.set_auths(&auth_entries);
}

#[contracttype]
pub(crate) struct AccountEd25519Signature {
    pub(crate) public_key: BytesN<32>,
    pub(crate) signature: BytesN<64>,
}

fn sign_payload_for_account(
    env: &Env,
    signer: &SigningKey,
    payload: &[u8],
) -> AccountEd25519Signature {
    AccountEd25519Signature {
        public_key: BytesN::<32>::try_from_val(env, &signer.verifying_key().to_bytes()).unwrap(),
        signature: BytesN::<64>::try_from_val(env, &signer.sign(payload).to_bytes()).unwrap(),
    }
}

/// Check that after transfer_from,
/// if the transfer amount is 0,
/// that the ttl of the allowance has not changed.
///
/// Because we can't know the storage key of the allowance,
/// we use a heuristic - that _no_ temporary ttls have changed.
//
// cc https://github.com/brson/soroban-token-fuzzer/issues/1
fn check_for_zero_allowance_bug(
    contract_address: &Address,
    amount: i128,
    pre_snapshot: Snapshot,
    post_snapshot: Snapshot,
) {
    let contract_address = ScAddress::try_from(contract_address).unwrap();

    if amount != 0 {
        return;
    }

    let get_temp_ttls = |snapshot: &Snapshot| -> BTreeMap<LedgerKey, Option<u32>> {
        snapshot
            .ledger
            .ledger_entries
            .iter()
            .filter_map(|(key, (_entry, ttl))| match **key {
                LedgerKey::ContractData(ref data) => {
                    // Only worry about storage for the contract under test
                    if data.contract != contract_address {
                        return None;
                    }
                    match data.durability {
                        ContractDataDurability::Temporary => Some(((**key).clone(), *ttl)),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect()
    };

    let pre_ttls = get_temp_ttls(&pre_snapshot);
    let post_ttls = get_temp_ttls(&post_snapshot);
    assert_eq!(pre_ttls, post_ttls);
}

fn set_env_prng_seed(env: &Env, env_prng_seed: &mut u64) {
    let mut seed: [u8; 32] = [0; 32];
    seed[0] = (*env_prng_seed >> (8 * 0)) as u8;
    seed[1] = (*env_prng_seed >> (8 * 1)) as u8;
    seed[2] = (*env_prng_seed >> (8 * 2)) as u8;
    seed[3] = (*env_prng_seed >> (8 * 3)) as u8;
    seed[4] = (*env_prng_seed >> (8 * 4)) as u8;
    seed[5] = (*env_prng_seed >> (8 * 5)) as u8;
    seed[6] = (*env_prng_seed >> (8 * 6)) as u8;
    seed[7] = (*env_prng_seed >> (8 * 7)) as u8;

    env.host().set_base_prng_seed(seed).unwrap();

    *env_prng_seed += 1;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addrgen::AddressType;
    use soroban_sdk::String;

    struct ExampleTokenOps;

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
        ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>>
        {
            self.client.try_mint(to, amount)
        }
    }

    fn directed_lifecycle_input(address_types: [AddressType; 3]) -> Input {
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
                        // Unauthorized mint must be rejected and leave state unchanged.
                        Command::Mint(MintInput {
                            amount: SmartI128(500),
                            to_account_index: 1,
                            auths: [false, true, true],
                        }),
                        // Plain transfer: 1 -> 2 (200)
                        Command::Transfer(TransferInput {
                            amount: SmartI128(200),
                            from_account_index: 1,
                            to_account_index: 2,
                            to_muxed_id: None,
                            auths: [true, true, true],
                        }),
                        // Muxed transfer (CAP-67 M... for Account, CAP-84 W... for Contract): 1 -> 2 (150)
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
                        // Zero-amount transfer_from must not touch temporary TTLs.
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
                    // Multi-increment ledger advance (> MAX_LEDGERS_TO_ADVANCE).
                    advance_ledgers: 10_000,
                },
                Transaction {
                    commands: vec![
                        // Muxed transfer after time advance: 2 -> 0 (50)
                        Command::Transfer(TransferInput {
                            amount: SmartI128(50),
                            from_account_index: 2,
                            to_account_index: 0,
                            to_muxed_id: Some(42),
                            auths: [true, true, true],
                        }),
                    ],
                    advance_ledgers: 500,
                },
            ],
        }
    }

    fn assert_directed_state(address_types: [AddressType; 3], state: &ContractState) {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        let signers = AddressGenerator {
            address_seed: 42,
            address_types,
        }
        .generate_signers(&env);

        // After tx 1: balances [75, 500, 350], allowance 1->2 = 150.
        // After tx 2: 2 -> 0 (50) via muxed recipient => [125, 500, 300], allowance 1->2 = 150.
        assert_eq!(state.get_balance(&signers[0].address), 125);
        assert_eq!(state.get_balance(&signers[1].address), 500);
        assert_eq!(state.get_balance(&signers[2].address), 300);
        assert_eq!(
            state.get_allowance(&signers[1].address, &signers[2].address),
            150
        );
        assert_eq!(state.sum_of_mints, BigInt::from(1_000));
        assert_eq!(state.sum_of_burns, BigInt::from(75));
    }

    #[test]
    fn directed_lifecycle_exact_state_native_and_example() {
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
            let (corpus, state) =
                fuzz_token_inner(Config::native(), directed_lifecycle_input(types.clone()));
            assert!(matches!(corpus, Corpus::Keep));
            assert_directed_state(types.clone(), state.as_ref().unwrap());

            let (corpus, state) = fuzz_token_inner(
                Config::contract(ExampleTokenOps),
                directed_lifecycle_input(types.clone()),
            );
            assert!(matches!(corpus, Corpus::Keep));
            assert_directed_state(types, state.as_ref().unwrap());
        }
    }

    /// Minimal token contract whose getters never bump persistent TTLs.
    /// Verifies CAP-66 archival behavior: persistent entries survive ledger
    /// advances past `min_persistent_entry_ttl` and are auto-restored by host 30.
    #[contract]
    struct NonBumpingToken;

    #[contracttype]
    #[derive(Clone)]
    enum NonBumpingKey {
        Admin,
        Bal(Address),
        Allow(Address, Address),
    }

    #[contractimpl]
    impl NonBumpingToken {
        pub fn __constructor(e: Env, admin: Address) {
            e.storage().instance().set(&NonBumpingKey::Admin, &admin);
        }

        pub fn mint(e: Env, to: Address, amount: i128) {
            assert!(amount >= 0);
            let admin: Address = e.storage().instance().get(&NonBumpingKey::Admin).unwrap();
            admin.require_auth();
            let bal: i128 = e
                .storage()
                .persistent()
                .get(&NonBumpingKey::Bal(to.clone()))
                .unwrap_or(0);
            e.storage()
                .persistent()
                .set(&NonBumpingKey::Bal(to), &(bal + amount));
        }

        pub fn allowance(e: Env, from: Address, spender: Address) -> i128 {
            // Deliberately does NOT extend instance or persistent TTL.
            e.storage()
                .temporary()
                .get(&NonBumpingKey::Allow(from, spender))
                .unwrap_or(0)
        }

        pub fn approve(
            e: Env,
            from: Address,
            spender: Address,
            amount: i128,
            expiration_ledger: u32,
        ) {
            assert!(amount >= 0);
            from.require_auth();
            if amount > 0 && expiration_ledger < e.ledger().sequence() {
                panic!("expired");
            }
            let key = NonBumpingKey::Allow(from, spender);
            e.storage().temporary().set(&key, &amount);
            if amount > 0 {
                let live_for = expiration_ledger - e.ledger().sequence();
                e.storage().temporary().extend_ttl(&key, live_for, live_for);
            }
        }

        pub fn balance(e: Env, id: Address) -> i128 {
            e.storage()
                .persistent()
                .get(&NonBumpingKey::Bal(id))
                .unwrap_or(0)
        }

        pub fn transfer(e: Env, from: Address, to: MuxedAddress, amount: i128) {
            assert!(amount >= 0);
            from.require_auth();
            let to_addr = to.address();
            let from_bal = Self::balance(e.clone(), from.clone());
            assert!(from_bal >= amount);
            e.storage()
                .persistent()
                .set(&NonBumpingKey::Bal(from), &(from_bal - amount));
            let to_bal = Self::balance(e.clone(), to_addr.clone());
            e.storage()
                .persistent()
                .set(&NonBumpingKey::Bal(to_addr), &(to_bal + amount));
        }

        pub fn transfer_from(
            _e: Env,
            _spender: Address,
            _from: Address,
            _to: Address,
            _amount: i128,
        ) {
            panic!("unused")
        }

        pub fn burn(_e: Env, _from: Address, _amount: i128) {
            panic!("unused")
        }

        pub fn burn_from(_e: Env, _spender: Address, _from: Address, _amount: i128) {
            panic!("unused")
        }

        pub fn decimals(_e: Env) -> u32 {
            7
        }

        pub fn name(e: Env) -> String {
            String::from_str(&e, "nonbumping")
        }

        pub fn symbol(e: Env) -> String {
            String::from_str(&e, "NB")
        }
    }

    struct NonBumpingOps;

    struct NonBumpingAdmin<'a> {
        client: NonBumpingTokenClient<'a>,
    }

    impl ContractTokenOps for NonBumpingOps {
        fn register_contract_init(&self, env: &Env, admin: &Address) -> Address {
            env.register(NonBumpingToken, (admin,))
        }

        fn reregister_contract(&self, env: &Env, token_contract_id: &Address) {
            reregister_native_contract(env, token_contract_id, NonBumpingToken);
        }

        fn new_admin_client<'a>(
            &self,
            env: &Env,
            token_contract_id: &Address,
        ) -> Box<dyn TokenAdminClient<'a> + 'a> {
            Box::new(NonBumpingAdmin {
                client: NonBumpingTokenClient::new(env, token_contract_id),
            })
        }
    }

    impl<'a> TokenAdminClient<'a> for NonBumpingAdmin<'a> {
        fn try_mint(
            &self,
            to: &Address,
            amount: &i128,
        ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>>
        {
            self.client.try_mint(to, amount)
        }
    }

    #[test]
    fn cap66_persistent_entries_auto_restore_without_getter_ttl_bumps() {
        let address_types = [
            AddressType::Account,
            AddressType::Contract,
            AddressType::Account,
        ];
        let input = Input {
            address_generator: AddressGenerator {
                address_seed: 77,
                address_types: address_types.clone(),
            },
            transactions: vec![
                Transaction {
                    commands: vec![
                        Command::Mint(MintInput {
                            amount: SmartI128(500),
                            to_account_index: 1,
                            auths: [true, true, true],
                        }),
                        Command::Approve(ApproveInput {
                            amount: SmartI128(100),
                            expiration_ledger: 2_000,
                            from_account_index: 1,
                            spender_account_index: 2,
                            auths: [true, true, true],
                        }),
                    ],
                    // Advance past default min_persistent_entry_ttl (4096) and temp expiry (2000).
                    advance_ledgers: 10_000,
                },
                Transaction {
                    commands: vec![Command::Transfer(TransferInput {
                        amount: SmartI128(125),
                        from_account_index: 1,
                        to_account_index: 2,
                        to_muxed_id: Some(7),
                        auths: [true, true, true],
                    })],
                    advance_ledgers: 100,
                },
            ],
        };

        let (corpus, state) = fuzz_token_inner(Config::contract(NonBumpingOps), input);
        assert!(matches!(corpus, Corpus::Keep));

        let state = state.unwrap();
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        let signers = AddressGenerator {
            address_seed: 77,
            address_types,
        }
        .generate_signers(&env);

        // Persistent balances survived archival and transferred cleanly;
        // temporary allowance expired as expected.
        assert_eq!(state.get_balance(&signers[1].address), 375);
        assert_eq!(state.get_balance(&signers[2].address), 125);
        assert_eq!(
            state.get_allowance(&signers[1].address, &signers[2].address),
            0
        );
    }
}
