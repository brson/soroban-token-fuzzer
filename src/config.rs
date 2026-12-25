use soroban_sdk::testutils::{Address as _, ContractFunctionSet};
use soroban_sdk::token;
use soroban_sdk::token::StellarAssetClient;
use soroban_sdk::xdr::{
    ContractDataDurability, ContractExecutable, LedgerEntryData, LedgerKey, LedgerKeyContractCode,
    LedgerKeyContractData, ScAddress, ScVal, SorobanAuthorizationEntry,
};
use soroban_sdk::{Address, BytesN, Env};
use soroban_sdk::{Error, InvokeError, TryFromVal, Val};
use std::rc::Rc;

/// Token-specific configuration and customization.
///
/// Most tokens will construct this with the
/// [`Config::contract`] constructor, providing
/// an implementation of [`ContractTokenOps`]
/// customized to their token.
pub struct Config {
    kind: TokenKind,
}

pub enum TokenKind {
    Native,
    Contract(ContractTokenConfig),
}

pub struct ContractTokenConfig {
    ops: Box<dyn ContractTokenOps>,
}

pub trait ContractTokenOps {
    /// Register the contract with the environment and perform
    /// contract-specific one-time initialization.
    ///
    /// This function will be called once.
    fn register_contract_init(&self, env: &Env, admin: &Address) -> Address;

    /// Re-register the contract with the environment after a snapshot restore.
    ///
    /// This is called on every subsequent transaction after the first, whenever
    /// time is advanced and the `Env` is recreated from a snapshot.
    ///
    /// - For native Rust contracts registered via `env.register(MyContract, ...)`,
    ///   call [`reregister_native_contract`] so the in-memory Rust implementation
    ///   is re-attached without re-invoking `__constructor` or altering storage/TTLs.
    /// - For compiled WASM contracts registered via `env.register(WASM, ...)`,
    ///   this can be a no-op because the bytecode persists in the ledger snapshot.
    fn reregister_contract(&self, env: &Env, token_contract_id: &Address);

    /// Create an admin client.
    fn new_admin_client<'a>(
        &self,
        env: &Env,
        token_contract_id: &Address,
    ) -> Box<dyn TokenAdminClient<'a> + 'a>;

    fn keep_contracts_alive(&self, env: &Env, token_contract_id: &Address) {
        let token_client = token::TokenClient::new(env, token_contract_id);
        let r = token_client.try_allowance(&Address::generate(env), &Address::generate(env));
        assert!(r.is_ok());
    }
}

pub trait TokenAdminClient<'a> {
    /// Mint tokens.
    fn try_mint(
        &self,
        to: &Address,
        amount: &i128,
    ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>>;

    /// Unused.
    ///
    /// This is just defined to make sure the lifetimes work;
    /// we don't actually need to implement it yet.
    fn set_auths(&self, _auths: &'a [SorobanAuthorizationEntry]) -> Box<dyn TokenAdminClient<'_>> {
        todo!()
    }
}

struct NativeTokenAdminClient<'a> {
    admin_client: StellarAssetClient<'a>,
}

impl Config {
    pub fn native() -> Config {
        Config {
            kind: TokenKind::Native,
        }
    }

    pub fn contract(ops: impl ContractTokenOps + 'static) -> Config {
        Config {
            kind: TokenKind::Contract(ContractTokenConfig { ops: Box::new(ops) }),
        }
    }

    pub fn register_contract_init(&self, env: &Env, admin: &Address) -> Address {
        match &self.kind {
            TokenKind::Native => {
                let sac = env.register_stellar_asset_contract_v2(admin.clone());
                assert_eq!(
                    sac.issuer().address(),
                    crate::addrgen::expected_sac_issuer(env),
                    "SAC issuer drifted from default trustlines created in setup_account_storage"
                );
                sac.address()
            }
            TokenKind::Contract(cfg) => cfg.register_contract_init(env, admin),
        }
    }

    pub fn reregister_contract(&self, env: &Env, token_contract_id: &Address) {
        match &self.kind {
            TokenKind::Native => { /* nop */ }
            TokenKind::Contract(cfg) => cfg.reregister_contract(env, token_contract_id),
        }
    }

    pub fn keep_contracts_alive(&self, env: &Env, token_contract_id: &Address) {
        match &self.kind {
            TokenKind::Native => { /* nop */ }
            TokenKind::Contract(cfg) => cfg.keep_contracts_alive(env, token_contract_id),
        }
    }

    pub fn new_admin_client<'a>(
        &self,
        env: &Env,
        token_contract_id: &Address,
    ) -> Box<dyn TokenAdminClient<'a> + 'a> {
        match &self.kind {
            TokenKind::Native => Box::new(NativeTokenAdminClient {
                admin_client: { StellarAssetClient::new(env, &token_contract_id) },
            }),
            TokenKind::Contract(cfg) => cfg.new_admin_client(env, token_contract_id),
        }
    }
}

impl<'a> TokenAdminClient<'a> for NativeTokenAdminClient<'a> {
    fn try_mint(
        &self,
        to: &Address,
        amount: &i128,
    ) -> Result<Result<(), <() as TryFromVal<Env, Val>>::Error>, Result<Error, InvokeError>> {
        self.admin_client.try_mint(to, amount)
    }

    fn set_auths(&self, _auths: &'a [SorobanAuthorizationEntry]) -> Box<dyn TokenAdminClient<'_>> {
        todo!()
    }
}

impl ContractTokenConfig {
    pub fn register_contract_init(&self, env: &Env, admin: &Address) -> Address {
        self.ops.register_contract_init(env, admin)
    }

    pub fn reregister_contract(&self, env: &Env, token_contract_id: &Address) {
        self.ops.reregister_contract(env, token_contract_id)
    }

    pub fn new_admin_client<'a>(
        &self,
        env: &Env,
        token_contract_id: &Address,
    ) -> Box<dyn TokenAdminClient<'a> + 'a> {
        self.ops.new_admin_client(env, token_contract_id)
    }

    pub fn keep_contracts_alive(&self, env: &Env, token_contract_id: &Address) {
        self.ops.keep_contracts_alive(env, token_contract_id)
    }
}

/// Re-attach a native Rust contract implementation after restoring an `Env`
/// from a snapshot, without re-invoking `__constructor` or altering storage/TTLs.
///
/// Under CAP-66 (Protocol 23+), persistent contract instance and code entries
/// remain in the snapshot when archived and are auto-restored by the host on
/// access. If either entry is absent from the snapshot, this is a no-op so the
/// missing entry is surfaced on the next call.
pub fn reregister_native_contract<C>(env: &Env, token_contract_id: &Address, contract: C)
where
    C: ContractFunctionSet + 'static,
{
    let sc_addr = ScAddress::try_from(token_contract_id.clone()).unwrap();
    let instance_key = Rc::new(LedgerKey::ContractData(LedgerKeyContractData {
        contract: sc_addr,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    }));

    let Some((instance_entry, _)) = env.host().get_ledger_entry(&instance_key).unwrap() else {
        return;
    };

    let LedgerEntryData::ContractData(data) = &instance_entry.data else {
        return;
    };
    let ScVal::ContractInstance(instance) = &data.val else {
        return;
    };
    let ContractExecutable::Wasm(wasm_hash) = &instance.executable else {
        return;
    };

    let code_key = Rc::new(LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: wasm_hash.clone(),
    }));
    // Load the code entry into the host storage map first so `upload_at` only
    // updates the in-memory native contract registry and never overwrites the
    // entry or revives an expired code entry.
    if env.host().get_ledger_entry(&code_key).unwrap().is_none() {
        return;
    }

    env.upload_at(BytesN::from_array(env, &wasm_hash.0), contract);
}
