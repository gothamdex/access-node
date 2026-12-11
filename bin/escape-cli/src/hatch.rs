//! The escape hatch and the batch manager on L1, as this tool calls them.

use alloy::providers::Provider;
use alloy_primitives::{Address, B256};
use anyhow::{Context, bail};

pub use abi::{BatchHeader, Deposit, IBatchManager, IEscapeHatch, IVault, Price};

mod abi {
    use alloy::sol;

    sol! {
    #[derive(Debug)]
    struct TokenAmount {
        address token;
        uint128 amount;
    }

    // The same struct as `gothamdex_types::header::BatchHeader`. A header is
    // moved between the two by its ABI bytes, and its hash is compared with
    // L1's before it is sent.
    #[derive(Debug, Default)]
    struct BatchHeader {
        uint64 batchId;
        uint64 epoch;
        uint32 engineVersion;
        uint64 round;
        bytes32 prevStateRoot;
        bytes32 stateRoot;
        bytes32 accountsRoot;
        bytes32[] shardRoots;
        bytes32 dataRoot;
        bytes32 eventsRoot;
        bytes32 withdrawalsRoot;
        bytes32 pricesRoot;
        uint64 depositCount;
        bytes32 depositQueueHash;
        uint64 forcedCount;
        bytes32 forcedQueueHash;
        TokenAmount[] totalLiabilities;
    }

    // `EscapeHatch.Deposit` of the contracts.
    #[derive(Debug)]
    struct Deposit {
        uint64 index;
        address account;
        address token;
        uint128 amount;
    }

    // `EscapeHatch.Price` of the contracts.
    #[derive(Debug)]
    struct Price {
        uint32 market;
        uint64 price;
        uint64 unit;
        int256 fundingLong;
        int256 fundingShort;
    }

    #[sol(rpc)]
    interface IEscapeHatch {
        function batchManager() external view returns (address);
        function vault() external view returns (address);
        function exitDepositCount() external view returns (uint64);
        function tallied() external view returns (uint64);
        function isRefunded(uint64 index) external view returns (bool);
        function begin(BatchHeader calldata header) external;
        function tally(Deposit[] calldata deposits) external;
        function seal() external;
        function refund(Deposit calldata d) external;
        function LP_VAULT() external view returns (address);
        function begun() external view returns (bool);
        function sealedForExit() external view returns (bool);
        function exitAccountsRoot() external view returns (bytes32);
        function exitPricesRoot() external view returns (bytes32);
        function exited(address account) external view returns (bool);
        function vaultOpened() external view returns (bool);
        function exit(bytes calldata leaf, bytes32[] calldata siblings, Price[] calldata prices, bytes32[][] calldata priceProofs) external;
        function openVault(bytes calldata leaf, bytes32[] calldata siblings, Price[] calldata prices, bytes32[][] calldata priceProofs) external;
    }

    #[sol(rpc)]
    interface IBatchManager {
        function frozen() external view returns (bool);
        function tip() external view returns (uint64);
        function finalizedTip() external view returns (uint64);
        function finalizedHeaderHash(uint64 batchId) external view returns (bytes32);
    }

    #[sol(rpc)]
    interface IVault {
        function depositCount() external view returns (uint64);
        event Deposited(uint64 indexed index, address indexed account, address indexed token, uint256 amount, bytes32 queueHash);
    }
    }
}

/// How far the exit has come on L1.
#[derive(Debug, Clone, Copy)]
pub struct Stage {
    pub batch_manager: Address,
    pub vault: Address,
    pub lp_vault: Address,
    pub frozen: bool,
    /// Last batch posted, and last batch whose challenge period is over.
    pub tip: u64,
    pub finalized_tip: u64,
    pub begun: bool,
    pub sealed: bool,
    pub vault_opened: bool,
    /// Deposits the exit state had applied, deposits counted by `tally` so
    /// far, and deposits the Vault ever took.
    pub exit_deposit_count: u64,
    pub tallied: u64,
    pub deposit_count: u64,
    /// The roots exits are proved against; zero before `begin`.
    pub accounts_root: B256,
    pub prices_root: B256,
}

pub async fn stage(provider: &impl Provider, hatch: Address) -> anyhow::Result<Stage> {
    let contract = IEscapeHatch::new(hatch, provider);
    let batch_manager = contract
        .batchManager()
        .call()
        .await
        .context("reading the escape hatch; is the address right?")?;
    let manager = IBatchManager::new(batch_manager, provider);
    let vault = contract.vault().call().await?;
    Ok(Stage {
        batch_manager,
        vault,
        exit_deposit_count: contract.exitDepositCount().call().await?,
        tallied: contract.tallied().call().await?,
        deposit_count: IVault::new(vault, provider).depositCount().call().await?,
        lp_vault: contract.LP_VAULT().call().await?,
        frozen: manager.frozen().call().await?,
        tip: manager.tip().call().await?,
        finalized_tip: manager.finalizedTip().call().await?,
        begun: contract.begun().call().await?,
        sealed: contract.sealedForExit().call().await?,
        vault_opened: contract.vaultOpened().call().await?,
        accounts_root: contract.exitAccountsRoot().call().await?,
        prices_root: contract.exitPricesRoot().call().await?,
    })
}

impl Stage {
    /// What stands between now and an exit, in words; `None` when exits
    /// are open.
    pub fn waits_for(&self) -> Option<&'static str> {
        if !self.frozen {
            Some("the exchange is not frozen: withdraw the normal way")
        } else if self.tip != self.finalized_tip {
            Some("batches posted before the freeze are still in their challenge period")
        } else if !self.begun {
            Some("the exit state is not fixed yet: run begin")
        } else if !self.sealed && self.tallied < self.deposit_count {
            Some("the deposits are not all counted yet: run tally")
        } else if !self.sealed {
            Some("every deposit is counted: run seal")
        } else {
            None
        }
    }

    pub fn require_open(&self) -> anyhow::Result<()> {
        match self.waits_for() {
            Some(reason) => bail!("exits are not open: {reason}"),
            None => Ok(()),
        }
    }
}
