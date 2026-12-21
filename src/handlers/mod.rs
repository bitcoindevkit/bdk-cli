pub mod config;
pub mod descriptor;
#[cfg(feature = "dns_payment")]
pub mod dns;
#[cfg(feature = "hwi")]
pub mod hwi;
pub mod key;
pub mod offline;
pub mod online;
#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "cbf",
    feature = "rpc"
))]
pub mod payjoin;
pub mod repl;

#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "rpc",
    feature = "cbf"
))]
use crate::client::BlockchainClient;
use std::path::PathBuf;

use crate::{error::BDKCliError as Error, persister::WalletSigners};
use bdk_wallet::{Wallet, bitcoin::Network};
use serde_json::Value;

// The state for no wallet, no client.
pub struct Init;

/// Offline wallet operations.
/// Requires only a wallet.
pub struct OfflineOperations<'a> {
    pub wallet: &'a mut Wallet,
    pub signers: &'a WalletSigners,
}

#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "rpc",
    feature = "cbf"
))]
/// Online wallet operations.
/// Requires a wallet and a client.
pub struct OnlineOperations<'a> {
    pub wallet: &'a mut Wallet,
    pub signers: &'a WalletSigners,
    pub client: &'a BlockchainClient,
    pub wallet_name: String,
}

/// The generic context
pub struct AppContext<S> {
    pub network: Network,
    pub datadir: PathBuf,
    pub state: S,
}

/// Construct for a specific state.
impl AppContext<Init> {
    pub fn new(network: Network, datadir: PathBuf) -> Self {
        Self {
            network,
            datadir,
            state: Init,
        }
    }
}

impl<'a> AppContext<OfflineOperations<'a>> {
    pub fn new_offline_wallet(
        datadir: PathBuf,
        wallet: &'a mut Wallet,
        signers: &'a WalletSigners,
    ) -> Self {
        Self {
            network: wallet.network(),
            datadir,
            state: OfflineOperations { wallet, signers },
        }
    }
}

#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "rpc",
    feature = "cbf"
))]
impl<'a> AppContext<OnlineOperations<'a>> {
    pub fn new_online_wallet(
        datadir: PathBuf,
        wallet: &'a mut Wallet,
        signers: &'a WalletSigners,
        client: &'a BlockchainClient,
        wallet_name: String,
    ) -> Self {
        Self {
            network: wallet.network(),
            datadir,
            state: OnlineOperations {
                wallet,
                signers,
                client,
                wallet_name,
            },
        }
    }
}

pub trait AppCommand<C> {
    fn execute(&self, ctx: &mut C) -> Result<Value, Error>;
}

#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "rpc",
    feature = "cbf",
    feature = "dns_payment",
    feature = "hwi"
))]
pub trait AsyncAppCommand<C> {
    async fn execute(&self, ctx: &mut C) -> Result<Value, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    const DESCRIPTOR: &str = "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)";

    #[test]
    fn offline_wallet_context_uses_wallet_network() {
        let mut wallet = Wallet::create_single(DESCRIPTOR)
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();

        let signers = crate::persister::WalletSigners {
            external: Default::default(),
            internal: Default::default(),
        };
        let ctx = AppContext::new_offline_wallet(PathBuf::new(), &mut wallet, &signers);

        assert_eq!(ctx.network, Network::Regtest);
    }
}
