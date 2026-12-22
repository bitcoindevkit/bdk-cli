use crate::commands::OfflineWalletSubCommand;
use crate::{commands::WalletOpts, config::WalletConfig, error::BDKCliError as Error};
#[cfg(feature = "cbf")]
use bdk_kyoto::{Info, Receiver, UnboundedReceiver, Warning};
#[cfg(feature = "message_signer")]
use bdk_message_signer::SignatureFormat;
#[cfg(feature = "silent-payments")]
use bdk_sp::encoding::SilentPaymentCode;
use bdk_wallet::TxBuilder;
use bdk_wallet::Wallet;
#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "cbf",
    feature = "rpc"
))]
use bdk_wallet::WalletEvent;
use bdk_wallet::bip39::Mnemonic;
use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::base64::{Engine, prelude::BASE64_STANDARD};
use bdk_wallet::bitcoin::bip32::{Fingerprint, Xpriv};
use bdk_wallet::bitcoin::key::Secp256k1;
use bdk_wallet::bitcoin::script::PushBytesBuf;
use bdk_wallet::bitcoin::{
    Address, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Transaction, Weight,
};
use bdk_wallet::keys::{DerivableKey, ExtendedKey};
use std::{
    path::{Path, PathBuf},
    str::FromStr,
};

/// Limit directory permissions of reading, writing, opening and listing to only owner.
pub(crate) const DIR_MODE: u32 = 0o700;

/// Only owner has full read and write access.
pub(crate) const FILE_MODE: u32 = 0o600;

/// 1 vB is 4 wu and 1 kwu is 1000 wu, so 1 vB is 4/1000 kwu (i.e. 1/250 kwu),
/// which makes 1 sat/vB equal to 250 sat/kwu.
const SAT_PER_KWU_PER_SAT_PER_VB: f64 = 250.0;

/// Smallest fee rate `FeeRate` can represent, in sat/vB.
const MIN_SAT_PER_VB: f64 = 1.0 / SAT_PER_KWU_PER_SAT_PER_VB;

/// Determine if PSBT has final script sigs or witnesses for all unsigned tx inputs.
#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "cbf",
    feature = "rpc"
))]
pub(crate) fn is_final(psbt: &Psbt) -> Result<(), Error> {
    let unsigned_tx_inputs = psbt.unsigned_tx.input.len();
    let psbt_inputs = psbt.inputs.len();
    if unsigned_tx_inputs != psbt_inputs {
        return Err(Error::Generic(format!(
            "Malformed PSBT, {unsigned_tx_inputs} unsigned tx inputs and {psbt_inputs} psbt inputs."
        )));
    }
    let sig_count = psbt.inputs.iter().fold(0, |count, input| {
        if input.final_script_sig.is_some() || input.final_script_witness.is_some() {
            count + 1
        } else {
            count
        }
    });
    if unsigned_tx_inputs > sig_count {
        return Err(Error::Generic(
            "The PSBT is not finalized, inputs are are not fully signed.".to_string(),
        ));
    }
    Ok(())
}

/// Parse the recipient (Address,Amount) argument from cli input.
pub(crate) fn parse_recipient(s: &str) -> Result<(Address<NetworkUnchecked>, u64), String> {
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 2 {
        return Err("Invalid format".to_string());
    }
    let addr = Address::from_str(parts[0]).map_err(|e| e.to_string())?;
    let val = u64::from_str(parts[1]).map_err(|e| e.to_string())?;

    Ok((addr, val))
}

pub(crate) fn check_send_all_amounts(amounts: impl IntoIterator<Item = u64>) -> Result<(), Error> {
    if amounts.into_iter().any(|amount| amount != 0) {
        return Err(Error::Generic(
            "--send_all requires a recipient amount of 0".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn configure_drain<Cs>(
    tx_builder: &mut TxBuilder<'_, Cs>,
    recipient: ScriptBuf,
    manual_selection: bool,
) {
    if manual_selection {
        tx_builder.manually_selected_only();
    } else {
        tx_builder.drain_wallet();
    }
    tx_builder.drain_to(recipient);
}

/// Validate an address against the wallet's network and return its script pubkey.
pub(crate) fn checked_script_pubkey(
    address: &Address<NetworkUnchecked>,
    network: Network,
) -> Result<ScriptBuf, Error> {
    Ok(address.clone().require_network(network)?.script_pubkey())
}

/// Whether a silent payment code can be used to pay on `network`.
///
/// The `tsp` prefix is shared by testnet, testnet4 and signet, so codes have to
/// be matched by network family rather than by equality: `bdk_sp` reports every
/// `tsp` code as [`Network::Testnet`] no matter which of those networks it came
/// from. Only the prefix matters, the keys and the payment derivation are the
/// same on all networks.
#[cfg(feature = "silent-payments")]
pub(crate) fn sp_code_valid_for_network(code: &SilentPaymentCode, network: Network) -> bool {
    match network {
        Network::Bitcoin => code.network == Network::Bitcoin,
        Network::Testnet | Network::Testnet4 | Network::Signet => matches!(
            code.network,
            Network::Testnet | Network::Testnet4 | Network::Signet
        ),
        Network::Regtest => code.network == Network::Regtest,
    }
}

#[cfg(any(feature = "electrum", feature = "esplora", feature = "rpc"))]
/// Parse the proxy (Socket:Port) argument from the cli input.
pub(crate) fn parse_proxy_auth(s: &str) -> Result<(String, String), Error> {
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 2 {
        return Err(Error::Generic("Invalid format".to_string()));
    }

    let user = parts[0].to_string();
    let passwd = parts[1].to_string();

    Ok((user, passwd))
}

/// Parse a outpoint (Txid:Vout) argument from input.
pub(crate) fn parse_outpoint(s: &str) -> Result<OutPoint, Error> {
    Ok(OutPoint::from_str(s)?)
}

/// Parse an address string into `Address<NetworkChecked>`, requiring `network`.
#[cfg(feature = "message_signer")]
pub(crate) fn parse_address(address_str: &str, network: Network) -> Result<Address, Error> {
    let unchecked_address = Address::from_str(address_str)?;
    Ok(unchecked_address.require_network(network)?)
}

/// Parse a fee rate, given in sat/vB, from input.
///
/// [`FeeRate`] counts sat/kwu, so fractional rates are kept at 1/250 sat/vB
/// precision rather than being truncated to a whole sat/vB. A rate that cannot be
/// represented is rejected instead of silently becoming zero or a default.
pub(crate) fn parse_fee_rate(s: &str) -> Result<FeeRate, Error> {
    let sat_vb = f64::from_str(s.trim()).map_err(|_| {
        Error::Generic(format!(
            "Invalid fee rate '{s}', expected a number in sat/vB"
        ))
    })?;

    if !sat_vb.is_finite() {
        return Err(Error::Generic(format!(
            "Invalid fee rate '{s}', must be a finite number of sat/vB"
        )));
    }
    if sat_vb < MIN_SAT_PER_VB {
        return Err(Error::Generic(format!(
            "Fee rate '{s}' sat/vB is below the smallest usable rate of {MIN_SAT_PER_VB} sat/vB"
        )));
    }

    let sat_kwu = (sat_vb * SAT_PER_KWU_PER_SAT_PER_VB).round();
    if sat_kwu >= u64::MAX as f64 {
        return Err(Error::Generic(format!(
            "Fee rate '{s}' sat/vB is too large to represent"
        )));
    }

    Ok(FeeRate::from_sat_per_kwu(sat_kwu as u64))
}

/// Parse an `OP_RETURN` payload given as a UTF-8 string.
pub(crate) fn parse_op_return_string(s: &str) -> Result<PushBytesBuf, Error> {
    Ok(PushBytesBuf::try_from(s.as_bytes().to_vec())?)
}

/// Parse an `OP_RETURN` payload given as base64.
pub(crate) fn parse_op_return_base64(s: &str) -> Result<PushBytesBuf, Error> {
    Ok(PushBytesBuf::try_from(BASE64_STANDARD.decode(s)?)?)
}

/// Reject a transaction over Bitcoin Core's standard weight limit (`tx-size`).
///
/// This also bounds `OP_RETURN` data: Core derives its default `-datacarriersize`
/// from this limit, so its `datacarrier` check cannot reject a transaction that
/// passes this one.
pub(crate) fn check_standard_weight(weight: Weight) -> Result<(), Error> {
    if weight > Transaction::MAX_STANDARD_WEIGHT {
        return Err(Error::NonStandardTxWeight { weight });
    }
    Ok(())
}

/// The most `psbt` can weigh once its inputs are signed.
///
/// An unsigned transaction can be under the standard limit and over it once
/// signed, so each wallet input counts the largest witness its descriptor can
/// need, as coin selection does. Inputs the wallet does not own count none.
pub(crate) fn max_signed_weight(wallet: &Wallet, psbt: &Psbt) -> Result<Weight, Error> {
    let tx = &psbt.unsigned_tx;
    // The unsigned transaction is serialized without the segwit marker and flag
    // (2 wu) or the witness count of each input (1 wu).
    let mut weight = tx.weight() + Weight::from_wu(2 + tx.input.len() as u64);
    for txin in &tx.input {
        // Not `get_utxo`: the inputs of a fee bump are already spent.
        if let Some(((keychain, _), _)) = wallet.spk_index().txout(txin.previous_output) {
            weight += wallet.public_descriptor(keychain).max_weight_to_satisfy()?;
        }
    }
    Ok(weight)
}

/// Prepare bdk-cli home directory
///
/// This function is called to check if [`crate::CliOpts`] datadir is set.
/// If not the default home directory is created at `~/.bdk-bitcoin`.
#[allow(dead_code)]
pub(crate) fn prepare_home_dir(home_path: Option<PathBuf>) -> Result<PathBuf, Error> {
    let dir = match home_path {
        Some(dir) => dir,
        None => {
            let mut dir =
                dirs::home_dir().ok_or_else(|| Error::Generic("Home dir not found".to_string()))?;
            dir.push(".bdk-bitcoin");
            dir
        }
    };

    if !dir.exists() {
        create_restricted_dir(&dir).map_err(|e| Error::Generic(e.to_string()))?;
    } else if let Err(e) = limit_access(&dir, DIR_MODE) {
        eprintln!("WARNING: could not restrict {}: {e}\n", dir.display());
    }

    Ok(dir)
}

/// Prepare wallet database directory.
#[allow(dead_code)]
pub(crate) fn prepare_wallet_db_dir(
    home_path: &Path,
    wallet_name: &str,
) -> Result<std::path::PathBuf, Error> {
    let mut dir = home_path.to_owned();
    dir.push(wallet_name);

    if !dir.exists() {
        create_restricted_dir(&dir).map_err(|e| Error::Generic(e.to_string()))?;
    }

    Ok(dir)
}

pub fn is_mnemonic(s: &str) -> bool {
    let word_count = s.split_whitespace().count();
    (12..=24).contains(&word_count) && s.chars().all(|c| c.is_alphanumeric() || c.is_whitespace())
}

/// Derives the master key from a mnemonic and optional passphrase.
pub fn derive_master_key_from_mnemonic(
    mnemonic: &Mnemonic,
    passphrase: Option<String>,
    network: Network,
) -> Result<(Xpriv, Fingerprint), Error> {
    let secp = Secp256k1::new();
    let xkey: ExtendedKey = (mnemonic.clone(), passphrase).into_extended_key()?;
    let xprv = xkey
        .into_xprv(network.into())
        .ok_or_else(|| Error::Generic("Private key info not found".to_string()))?;
    let fingerprint = xprv.fingerprint(&secp);

    Ok((xprv, fingerprint))
}

#[cfg(feature = "cbf")]
pub async fn trace_logger(
    mut info_subcriber: Receiver<Info>,
    mut warning_subscriber: UnboundedReceiver<Warning>,
) {
    loop {
        tokio::select! {
            info = info_subcriber.recv() => {
                if let Some(info) = info {
                    tracing::info!("{info}")
                }
            }
            warn = warning_subscriber.recv() => {
                if let Some(warn) = warn {
                    tracing::warn!("{warn}")
                }
            }
        }
    }
}

pub fn load_wallet_config(
    home_dir: &Path,
    wallet_name: &str,
) -> Result<(WalletOpts, Network), Error> {
    let config = WalletConfig::load(home_dir)?.ok_or(Error::Generic(format!(
        "No config found for wallet {wallet_name}",
    )))?;

    let wallet_opts = config.get_wallet_opts(wallet_name)?;
    let wallet_config = config
        .wallets
        .get(wallet_name)
        .ok_or(Error::Generic(format!(
            "Wallet '{wallet_name}' not found in config"
        )))?;

    let network = Network::from_str(&wallet_config.network)
        .map_err(|_| Error::Generic("Invalid network in config".to_string()))?;

    Ok((wallet_opts, network))
}

#[cfg(feature = "silent-payments")]
pub(crate) fn parse_sp_code_value_pairs(s: &str) -> Result<(SilentPaymentCode, u64), Error> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        return Err(Error::Generic(format!(
            "Invalid format '{}'. Expected 'key:value'",
            s
        )));
    }

    let value_0 = parts[0].trim();
    let key = SilentPaymentCode::try_from(value_0)?;

    let value = parts[1]
        .trim()
        .parse::<u64>()
        .map_err(|_| Error::Generic(format!("Invalid number '{}' for key '{}'", parts[1], key)))?;

    Ok((key, value))
}

/// Function to parse the signature format from a string
#[cfg(feature = "message_signer")]
pub(crate) fn parse_signature_format(format_str: &str) -> Result<SignatureFormat, Error> {
    match format_str.to_lowercase().as_str() {
        "legacy" => Ok(SignatureFormat::Legacy),
        "simple" => Ok(SignatureFormat::Simple),
        "full" => Ok(SignatureFormat::Full),
        "fullproofoffunds" => Ok(SignatureFormat::FullProofOfFunds),
        _ => Err(Error::Generic(
            "Invalid signature format. Use 'legacy', 'simple', 'full', or 'fullproofoffunds'"
                .to_string(),
        )),
    }
}

pub fn command_requires_db(command: &OfflineWalletSubCommand) -> bool {
    match command {
        OfflineWalletSubCommand::Balance(_)
        | OfflineWalletSubCommand::Unspent(_)
        | OfflineWalletSubCommand::Transactions(_)
        | OfflineWalletSubCommand::BumpFee(_)
        | OfflineWalletSubCommand::NewAddress(_)
        | OfflineWalletSubCommand::UnusedAddress(_)
        | OfflineWalletSubCommand::CreateTx(_)
        | OfflineWalletSubCommand::LockUtxo(_)
        | OfflineWalletSubCommand::UnlockUtxo(_)
        | OfflineWalletSubCommand::LockedUtxos(_) => true,

        OfflineWalletSubCommand::Policies(_)
        | OfflineWalletSubCommand::PublicDescriptor(_)
        | OfflineWalletSubCommand::Sign(_)
        | OfflineWalletSubCommand::ExtractPsbt(_)
        | OfflineWalletSubCommand::FinalizePsbt(_)
        | OfflineWalletSubCommand::CombinePsbt(_) => false,

        #[cfg(feature = "message_signer")]
        OfflineWalletSubCommand::SignMessage(_) => true,

        #[cfg(feature = "message_signer")]
        OfflineWalletSubCommand::VerifyMessage(_) => true,
        #[cfg(feature = "silent-payments")]
        OfflineWalletSubCommand::CreateSpTx(_) => true,
        #[cfg(feature = "dns_payment")]
        OfflineWalletSubCommand::CreateDnsTx(_) => true,
    }
}

/// Print a human-readable summary of the wallet events produced by a sync or scan.
///
/// Emitted to stderr so it does not pollute the JSON result on stdout.
#[cfg(any(
    feature = "electrum",
    feature = "esplora",
    feature = "rpc",
    feature = "cbf"
))]
pub fn print_wallet_events(events: &[WalletEvent]) {
    for event in events {
        match event {
            WalletEvent::ChainTipChanged { old_tip, new_tip } => {
                eprintln!(
                    "Chain tip advanced from height {} to {}",
                    old_tip.height, new_tip.height
                );
            }
            WalletEvent::TxConfirmed {
                txid,
                block_time,
                old_block_time,
                ..
            } => match old_block_time {
                Some(old) => eprintln!(
                    "Transaction {txid} re-confirmed at height {} (was height {}, likely a reorg)",
                    block_time.block_id.height, old.block_id.height
                ),
                None => eprintln!(
                    "Transaction {txid} confirmed at height {}",
                    block_time.block_id.height
                ),
            },
            WalletEvent::TxUnconfirmed {
                txid,
                old_block_time,
                ..
            } => match old_block_time {
                Some(old) => eprintln!(
                    "Transaction {txid} became unconfirmed (was confirmed at height {}, likely a reorg)",
                    old.block_id.height
                ),
                None => eprintln!("Transaction {txid} seen in mempool"),
            },
            WalletEvent::TxReplaced {
                txid, conflicts, ..
            } => {
                let ids: Vec<String> = conflicts.iter().map(|(_, c)| c.to_string()).collect();
                eprintln!(
                    "Transaction {txid} was replaced (conflicts with: {})",
                    ids.join(", ")
                );
            }
            WalletEvent::TxDropped { txid, .. } => {
                eprintln!("Transaction {txid} dropped from the mempool");
            }
            _ => {}
        }
    }
}

#[cfg(feature = "dns_payment")]
/// Parse dns recipients in the form "test@me.com:10000" from cli input
pub(crate) fn parse_dns_recipient(s: &str) -> Result<(String, u64), String> {
    let parts: Vec<_> = s.split(':').collect();
    if parts.len() != 2 {
        return Err("Invalid format".to_string());
    }
    let sending_amount = u64::from_str(parts[1]).map_err(|e| e.to_string())?;
    Ok((parts[0].to_string(), sending_amount))
}

/// Create `dir` and limit access to only owner.
#[cfg(unix)]
pub(crate) fn create_restricted_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
}

#[cfg(not(unix))]
pub(crate) fn create_restricted_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Restrict access to existing `path` to only owner.
///
/// A path that is already owner-only or does not exist, is unaltered
///  and is not an error.
/// Only applicable to platforms with Unix permission bits.
#[cfg(unix)]
pub(crate) fn limit_access(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let current = metadata.permissions().mode();
    if current & 0o077 == 0 {
        return Ok(());
    }

    eprintln!(
        "WARNING: {} was accessible to other users on this system ({:03o}).
        Restricting it to {:03o}.\n",
        path.display(),
        current & 0o777,
        mode
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
pub(crate) fn limit_access(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Write `contents` to `path`, readable by its owner only.
#[cfg(unix)]
pub(crate) fn write_file_content(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(path)?;

    file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;

    file.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
pub(crate) fn write_file_content(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)
}

pub(crate) fn path_exists(path: &std::path::Path) -> Result<bool, Error> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::Generic(format!(
            "Failed to inspect wallet data at {path:?}: {error}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    mod datadir_file_permissions_tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::TempDir;

        fn mode_of(path: &Path) -> u32 {
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        }

        #[test]
        fn test_write_file_content_creates_an_owner_only_file() {
            let temp_dir = TempDir::new().unwrap();
            let path = temp_dir.path().join("config.toml");

            write_file_content(&path, "tprv").unwrap();

            assert_eq!(mode_of(&path), FILE_MODE);
            assert_eq!(fs::read_to_string(&path).unwrap(), "tprv");
        }

        #[test]
        fn test_limit_access_hardens_only_exposed_file() {
            let temp_dir = TempDir::new().unwrap();
            let exposed = temp_dir.path().join("exposed.toml");
            let private = temp_dir.path().join("private.toml");
            fs::write(&exposed, "tprv").unwrap();
            fs::write(&private, "tprv").unwrap();
            fs::set_permissions(&exposed, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(&private, fs::Permissions::from_mode(0o400)).unwrap();

            limit_access(&exposed, FILE_MODE).unwrap();
            limit_access(&private, FILE_MODE).unwrap();

            assert_eq!(mode_of(&exposed), FILE_MODE);
            assert_eq!(
                mode_of(&private),
                0o400,
                "an owner-only file is not updated"
            );
        }

        #[test]
        fn test_limit_access_hardens_a_directory() {
            let temp_dir = TempDir::new().unwrap();
            let dir = temp_dir.path().join("datadir");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

            limit_access(&dir, DIR_MODE).unwrap();

            assert_eq!(mode_of(&dir), DIR_MODE);
        }

        #[test]
        fn test_limit_access_ignores_a_missing_path() {
            let temp_dir = TempDir::new().unwrap();

            limit_access(&temp_dir.path().join("absent"), FILE_MODE).unwrap();
        }

        #[test]
        fn test_write_file_content_restricts_a_pre_existing_exposed_file() {
            let temp_dir = TempDir::new().unwrap();
            let path = temp_dir.path().join("config.toml");
            fs::write(&path, "stale").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

            write_file_content(&path, "tprv").unwrap();

            assert_eq!(mode_of(&path), FILE_MODE);
            assert_eq!(fs::read_to_string(&path).unwrap(), "tprv");
        }

        #[test]
        fn test_prepare_home_dir_creates_owner_only_datadir() {
            let temp_dir = TempDir::new().unwrap();
            let dir = temp_dir.path().join("datadir").join("nested");

            prepare_home_dir(Some(dir.clone())).unwrap();

            assert_eq!(mode_of(&dir), DIR_MODE);
            assert_eq!(mode_of(dir.parent().unwrap()), DIR_MODE);
        }

        #[test]
        fn test_prepare_home_dir_hardens_an_exposed_chosen_datadir() {
            let temp_dir = TempDir::new().unwrap();
            let dir = temp_dir.path().join("shared");
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

            prepare_home_dir(Some(dir.clone())).unwrap();

            assert_eq!(mode_of(&dir), DIR_MODE);
        }

        #[test]
        fn test_prepare_wallet_db_dir_is_owner_only() {
            let temp_dir = TempDir::new().unwrap();
            let home = temp_dir.path();

            let dir = prepare_wallet_db_dir(home, "hot").unwrap();

            assert_eq!(mode_of(&dir), DIR_MODE);
        }
    }

    #[test]
    fn parses_whole_and_fractional_fee_rates() {
        let one_sat_vb = FeeRate::from_sat_per_vb(1).unwrap();
        assert_eq!(parse_fee_rate("1").unwrap(), one_sat_vb);
        assert_eq!(parse_fee_rate("1.0").unwrap(), one_sat_vb);
        assert_eq!(parse_fee_rate(" 1 ").unwrap(), one_sat_vb);
        assert_eq!(
            parse_fee_rate("2.7").unwrap(),
            FeeRate::from_sat_per_kwu(675)
        );
        assert_eq!(
            parse_fee_rate("0.004").unwrap(),
            FeeRate::from_sat_per_kwu(1)
        );
        assert_eq!(
            parse_fee_rate("0.9").unwrap(),
            FeeRate::from_sat_per_kwu(225)
        );
    }

    #[test]
    fn parses_op_return_payloads() {
        assert_eq!(parse_op_return_string("hi").unwrap().as_bytes(), b"hi");
        assert_eq!(parse_op_return_base64("aGk=").unwrap().as_bytes(), b"hi");
        assert!(parse_op_return_base64("!!!not-base64!!!").is_err());
    }

    #[test]
    fn standard_weight_limit_is_inclusive() {
        let max = Transaction::MAX_STANDARD_WEIGHT;
        assert!(check_standard_weight(max).is_ok());
        assert!(check_standard_weight(max + Weight::from_wu(1)).is_err());
    }

    mod max_signed_weight_tests {
        use super::*;
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{Amount, TxIn, TxOut, Txid, absolute, transaction};
        use bdk_wallet::{KeychainKind, SignOptions};

        const TPRV: &str = "tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L";

        /// A wallet for `template`, with `KEY` replaced by each keychain's key,
        /// holding `utxos` unconfirmed coins.
        fn funded_wallet(template: &str, utxos: usize) -> Wallet {
            let desc = |keychain: u32| template.replace("KEY", &format!("{TPRV}/{keychain}/*"));
            let mut wallet = Wallet::create(desc(0), desc(1))
                .network(Network::Regtest)
                .create_wallet_no_persist()
                .unwrap();
            let output = (0..utxos)
                .map(|_| TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: wallet
                        .reveal_next_address(KeychainKind::External)
                        .script_pubkey(),
                })
                .collect();
            let funding = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
                    ..Default::default()
                }],
                output,
            };
            wallet.apply_unconfirmed_txs([(funding, 0)]);
            wallet
        }

        /// Sign `psbt` and check `estimate` bounds the result.
        ///
        /// It may overshoot by the segwit marker, flag and witness counts a
        /// legacy transaction does not have, and per input by the byte or two a
        /// signature is shorter than assumed, at 4 wu each in a scriptSig.
        fn assert_bounds(wallet: &Wallet, mut psbt: Psbt, estimate: Weight) -> Transaction {
            assert!(wallet.sign(&mut psbt, SignOptions::default()).unwrap());
            let tx = psbt.extract_tx().unwrap();
            let slack = Weight::from_wu(2 + 9 * tx.input.len() as u64);
            assert!(
                tx.weight() <= estimate && estimate - tx.weight() <= slack,
                "signed weight {} vs estimate {estimate}",
                tx.weight()
            );
            tx
        }

        #[test]
        fn bounds_the_signed_weight_for_each_script_type() {
            for template in ["tr(KEY)", "wpkh(KEY)", "sh(wpkh(KEY))", "pkh(KEY)"] {
                let mut wallet = funded_wallet(template, 3);
                let to = wallet.peek_address(KeychainKind::External, 100);
                let mut builder = wallet.build_tx();
                builder.drain_wallet().drain_to(to.script_pubkey());
                let psbt = builder.finish().unwrap();

                let estimate = max_signed_weight(&wallet, &psbt).unwrap();
                assert_bounds(&wallet, psbt, estimate);
            }
        }

        #[test]
        fn bounds_a_fee_bump_spending_the_same_inputs() {
            let mut wallet = funded_wallet("wpkh(KEY)", 2);
            let to = wallet.peek_address(KeychainKind::External, 100);
            let mut builder = wallet.build_tx();
            builder
                .add_recipient(to.script_pubkey(), Amount::from_sat(150_000))
                .fee_rate(FeeRate::from_sat_per_vb(1).unwrap());
            let psbt = builder.finish().unwrap();
            let estimate = max_signed_weight(&wallet, &psbt).unwrap();
            let original = assert_bounds(&wallet, psbt, estimate);
            let txid = original.compute_txid();
            wallet.apply_unconfirmed_txs([(original, 1)]);

            // The inputs are now spent, so they are no longer wallet UTXOs.
            let mut builder = wallet.build_fee_bump(txid).unwrap();
            builder.fee_rate(FeeRate::from_sat_per_vb(10).unwrap());
            let psbt = builder.finish().unwrap();
            let estimate = max_signed_weight(&wallet, &psbt).unwrap();
            assert_bounds(&wallet, psbt, estimate);
        }
    }

    #[test]
    fn rejects_fee_rates_that_cannot_be_honoured() {
        for input in ["0", "-5", "NaN", "inf", "1e30", "abc", ""] {
            assert!(
                parse_fee_rate(input).is_err(),
                "fee rate '{input}' should be rejected"
            );
        }
    }

    #[test]
    fn checked_script_pubkey_accepts_addresses_valid_for_the_network() {
        let regtest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
            .parse::<Address<NetworkUnchecked>>()
            .unwrap();
        assert_eq!(
            checked_script_pubkey(&regtest, Network::Regtest).unwrap(),
            regtest.assume_checked_ref().script_pubkey()
        );

        // `tb1` addresses belong to testnet, testnet4 and signet alike.
        let testnet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
            .parse::<Address<NetworkUnchecked>>()
            .unwrap();
        for network in [Network::Testnet, Network::Testnet4, Network::Signet] {
            assert!(
                checked_script_pubkey(&testnet, network).is_ok(),
                "a tb1 address should be valid on {network}"
            );
        }
    }

    #[test]
    fn checked_script_pubkey_rejects_addresses_from_another_network() {
        let testnet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
            .parse::<Address<NetworkUnchecked>>()
            .unwrap();

        for network in [Network::Bitcoin, Network::Regtest] {
            let error = checked_script_pubkey(&testnet, network).unwrap_err();
            assert!(
                error.to_string().contains("is not valid on"),
                "unexpected error for {network}: {error}"
            );
        }
    }

    #[cfg(feature = "silent-payments")]
    mod silent_payment_network_tests {
        use super::*;

        fn code(network: Network) -> SilentPaymentCode {
            let scan = bdk_sp::bitcoin::secp256k1::PublicKey::from_str(
                "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            )
            .unwrap();
            let spend = bdk_sp::bitcoin::secp256k1::PublicKey::from_str(
                "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
            )
            .unwrap();
            SilentPaymentCode::new_v0(scan, spend, network)
        }

        #[test]
        fn testnet_codes_are_accepted_on_every_test_network() {
            // Parsing a `tsp` code always reports `Network::Testnet`, but the
            // same code must also be accepted on testnet4 and signet.
            let encoded = code(Network::Testnet).to_string();
            let parsed = SilentPaymentCode::try_from(encoded.as_str()).unwrap();
            assert_eq!(parsed.network, Network::Testnet);

            for network in [Network::Testnet, Network::Testnet4, Network::Signet] {
                assert!(
                    sp_code_valid_for_network(&parsed, network),
                    "a tsp code should be valid on {network}"
                );
            }
            assert!(!sp_code_valid_for_network(&parsed, Network::Bitcoin));
            assert!(!sp_code_valid_for_network(&parsed, Network::Regtest));
        }

        #[test]
        fn mainnet_and_regtest_codes_are_not_interchangeable() {
            let mainnet = code(Network::Bitcoin);
            assert!(sp_code_valid_for_network(&mainnet, Network::Bitcoin));
            for network in [
                Network::Testnet,
                Network::Testnet4,
                Network::Signet,
                Network::Regtest,
            ] {
                assert!(!sp_code_valid_for_network(&mainnet, network));
            }

            let regtest = code(Network::Regtest);
            assert!(sp_code_valid_for_network(&regtest, Network::Regtest));
            for network in [
                Network::Bitcoin,
                Network::Testnet,
                Network::Testnet4,
                Network::Signet,
            ] {
                assert!(!sp_code_valid_for_network(&regtest, network));
            }
        }
    }
}
