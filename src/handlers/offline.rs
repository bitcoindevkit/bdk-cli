use crate::commands::OfflineWalletSubCommand;
use crate::error::BDKCliError as Error;
use crate::handlers::{AppCommand, AppContext, OfflineOperations};
use crate::utils::output::FormatOutput;
use crate::utils::{
    check_standard_weight, checked_script_pubkey, max_signed_weight, parse_fee_rate,
    parse_op_return_base64, parse_op_return_string, parse_outpoint, parse_recipient,
};
use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::base64::{Engine, prelude::BASE64_STANDARD};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::script::PushBytesBuf;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, OutPoint, Psbt, Sequence, Txid};
use bdk_wallet::descriptor::ExtractPolicy;
use bdk_wallet::descriptor::policy::{BuildSatisfaction, Condition};
use bdk_wallet::signer::SignersContainer;
use bdk_wallet::{KeychainKind, SignOptions};
use clap::Parser;
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[cfg(feature = "silent-payments")]
use {
    crate::utils::common::{parse_sp_code_value_pairs, sp_code_valid_for_network},
    bdk_sp::{
        bitcoin::{PrivateKey, PublicKey},
        encoding::SilentPaymentCode,
        send::psbt::derive_sp,
    },
    bdk_wallet::bitcoin::ScriptBuf,
    bdk_wallet::bitcoin::key::Secp256k1,
    bdk_wallet::keys::{DescriptorPublicKey, DescriptorSecretKey, SinglePubKey},
    std::collections::HashMap,
};
#[cfg(feature = "message_signer")]
use {
    crate::utils::parse_address,
    crate::utils::parse_signature_format,
    bdk_message_signer::{MessageProof, MessageSigner},
};

impl OfflineWalletSubCommand {
    pub fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<(), Error> {
        match self {
            Self::NewAddress(new_address) => new_address.execute(ctx)?.write_out(std::io::stdout()),
            Self::Balance(balance) => balance.execute(ctx)?.write_out(std::io::stdout()),
            Self::UnusedAddress(unused_address_command) => unused_address_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::Unspent(unspent_command) => {
                unspent_command.execute(ctx)?.write_out(std::io::stdout())
            }
            Self::Transactions(transactions_command) => transactions_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::CreateTx(createtx_command) => {
                createtx_command.execute(ctx)?.write_out(std::io::stdout())
            }
            #[cfg(feature = "silent-payments")]
            Self::CreateSpTx(cmd) => cmd.execute(ctx)?.write_out(std::io::stdout()),
            Self::BumpFee(bumpfee_command) => {
                bumpfee_command.execute(ctx)?.write_out(std::io::stdout())
            }
            Self::Policies(policies_command) => {
                policies_command.execute(ctx)?.write_out(std::io::stdout())
            }
            Self::PublicDescriptor(public_descriptor_command) => public_descriptor_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::Sign(sign_command) => sign_command.execute(ctx)?.write_out(std::io::stdout()),
            Self::ExtractPsbt(extract_psbt_command) => extract_psbt_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::FinalizePsbt(finalize_psbt_command) => finalize_psbt_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::CombinePsbt(combine_psbt_command) => combine_psbt_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            #[cfg(feature = "message_signer")]
            Self::SignMessage(sign_message_command) => sign_message_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            #[cfg(feature = "message_signer")]
            Self::VerifyMessage(verify_message_command) => verify_message_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            Self::LockUtxo(lock_utxo) => lock_utxo.execute(ctx)?.write_out(std::io::stdout()),
            Self::UnlockUtxo(unlock_utxo) => unlock_utxo.execute(ctx)?.write_out(std::io::stdout()),
            Self::LockedUtxos(locked_utxos) => {
                locked_utxos.execute(ctx)?.write_out(std::io::stdout())
            }
            #[cfg(feature = "dns_payment")]
            Self::CreateDnsTx(_) => Err(Error::Generic(
                "CreateDnsTx is dispatched asynchronously through main".to_string(),
            )),
        }
    }
}

#[derive(Parser, Debug, Clone, PartialEq)]
pub struct NewAddressCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for NewAddressCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let address_info = wallet.reveal_next_address(KeychainKind::External);
        Ok(json!({
            "address": address_info.address.to_string(),
            "index": address_info.index,
        }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct UnusedAddressCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for UnusedAddressCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let address_info = wallet.next_unused_address(KeychainKind::External);
        Ok(json!({
            "address": address_info.address.to_string(),
            "index": address_info.index,
        }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct UnspentCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for UnspentCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let outputs: Vec<_> = wallet.list_unspent().collect();
        let utxos: Vec<Value> = outputs
            .into_iter()
            .map(|utxo| {
                json!({
                    "outpoint": utxo.outpoint.to_string(),
                    "txout": utxo.txout,
                    "keychain": format!("{:?}", utxo.keychain),
                    "is_spent": utxo.is_spent,
                    "derivation_index": utxo.derivation_index,
                    "chain_position": utxo.chain_position,
                    "is_locked": wallet.is_outpoint_locked(utxo.outpoint),
                })
            })
            .collect();

        Ok(json!({ "count": utxos.len(), "items": utxos }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct TransactionsCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for TransactionsCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let transactions = &mut ctx.state.wallet.transactions();

        let txns: Vec<Value> = transactions
            .map(|tx| {
                json!({
                    "txid": tx.tx_node.txid.to_string(),
                    "is_coinbase": tx.tx_node.is_coinbase(),
                    "wtxid": tx.tx_node.compute_wtxid().to_string(),
                    "version": tx.tx_node.version,
                    "is_rbf": tx.tx_node.is_explicitly_rbf(),
                    "inputs": tx.tx_node.input,
                    "outputs": tx.tx_node.output,
                })
            })
            .collect();

        Ok(json!({ "count": txns.len(), "items": txns }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct BalanceCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for BalanceCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let balance = ctx.state.wallet.balance();
        Ok(json!({
            "total": balance.total().to_sat(),
            "trusted_pending": balance.trusted_pending.to_sat(),
            "untrusted_pending": balance.untrusted_pending.to_sat(),
            "immature": balance.immature.to_sat(),
            "confirmed": balance.confirmed.to_sat(),
        }))
    }
}
#[derive(Debug, Parser, Clone, PartialEq)]
pub struct CreateTxCommand {
    /// Adds a recipient to the transaction.
    #[arg(env = "ADDRESS_SAT", long = "to", required = true, value_parser = parse_recipient)]
    pub recipients: Vec<(Address<NetworkUnchecked>, u64)>,

    /// Sends all the funds (or all the selected utxos). Requires only one recipient with value 0.
    #[arg(long = "send_all", short = 'a')]
    pub send_all: bool,

    /// Enables Replace-By-Fee (BIP125).
    #[arg(long = "enable_rbf", short = 'r', default_value_t = true)]
    pub enable_rbf: bool,

    /// Make a PSBT that can be signed by offline signers and hardware wallets. Forces the addition of `PSBT_GLOBAL_XPUB` and more details to let the signer identify the change output.
    #[arg(long = "offline_signer")]
    pub offline_signer: bool,

    /// Selects which utxos *must* be spent.
    #[arg(env = "MUST_SPEND_TXID_VOUT", long = "utxos", value_parser = parse_outpoint)]
    pub utxos: Option<Vec<OutPoint>>,

    /// Marks a utxo as unspendable.
    #[arg(env = "CANT_SPEND_TXID_VOUT", long = "unspendable", value_parser = parse_outpoint)]
    pub unspendable: Option<Vec<OutPoint>>,

    /// Fee rate to use in sat/vbyte.
    #[arg(env = "SATS_VBYTE", short = 'f', long = "fee_rate", value_parser = parse_fee_rate)]
    pub fee_rate: Option<FeeRate>,

    /// Selects which policy should be used to satisfy the external descriptor.
    #[arg(env = "EXT_POLICY", long = "external_policy")]
    pub external_policy: Option<String>,

    /// Selects which policy should be used to satisfy the internal descriptor.
    #[arg(env = "INT_POLICY", long = "internal_policy")]
    pub internal_policy: Option<String>,

    /// Optionally create an OP_RETURN output containing given String in utf8 encoding. The transaction must stay within Bitcoin Core's 100,000 vB standard size limit.
    #[arg(
        env = "ADD_STRING",
        long = "add_string",
        short = 's',
        conflicts_with = "add_data",
        value_parser = parse_op_return_string,
    )]
    pub add_string: Option<PushBytesBuf>,

    /// Optionally create an OP_RETURN output containing given base64 encoded String. The transaction must stay within Bitcoin Core's 100,000 vB standard size limit.
    #[arg(
        env = "ADD_DATA",
        long = "add_data",
        short = 'o',
        conflicts_with = "add_string",
        value_parser = parse_op_return_base64,
    )]
    pub add_data: Option<PushBytesBuf>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for CreateTxCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let network = ctx.state.wallet.network();
        let mut condition = Condition::default();
        for (keychain, descriptor) in ctx.state.wallet.keychains() {
            let policy = descriptor
                .extract_policy(
                    &SignersContainer::default(),
                    BuildSatisfaction::None,
                    ctx.state.wallet.secp_ctx(),
                )?
                .expect("wallet descriptors must have a policy");

            let policy_path = match keychain {
                KeychainKind::External => self.external_policy.as_deref(),
                KeychainKind::Internal => self.internal_policy.as_deref(),
            }
            .map(serde_json::from_str::<BTreeMap<String, Vec<usize>>>)
            .transpose()?
            .unwrap_or_default();

            let policy_condition = policy
                .get_condition(&policy_path)
                .map_err(|e| Error::Generic(e.to_string()))?;
            condition = condition
                .merge(&policy_condition)
                .map_err(|e| Error::Generic(e.to_string()))?;
        }
        let mut tx_builder = ctx.state.wallet.build_tx();

        if self.send_all {
            if self.recipients.len() == 1 {
                tx_builder
                    .drain_wallet()
                    .drain_to(checked_script_pubkey(&self.recipients[0].0, network)?);
            } else {
                return Err(Error::Generic(
                    "Wallet can only be drained to a single output".to_string(),
                ));
            }
        } else {
            let recipients = self
                .recipients
                .iter()
                .map(|(address, amount)| {
                    Ok((
                        checked_script_pubkey(address, network)?,
                        Amount::from_sat(*amount),
                    ))
                })
                .collect::<Result<_, Error>>()?;
            tx_builder.set_recipients(recipients);
        }

        if !self.enable_rbf {
            tx_builder.set_exact_sequence(Sequence::MAX);
        }

        if self.offline_signer {
            tx_builder.add_global_xpubs();
        }

        if let Some(fee_rate) = self.fee_rate {
            tx_builder.fee_rate(fee_rate);
        }

        if let Some(utxos) = &self.utxos {
            tx_builder.add_utxos(&utxos[..])?;
        }

        if let Some(unspendable) = &self.unspendable {
            tx_builder.unspendable(unspendable.to_vec());
        }

        if let Some(data) = self.add_data.as_ref().or(self.add_string.as_ref()) {
            tx_builder.add_data(data);
        }

        tx_builder.set_condition(condition);

        let psbt = tx_builder.finish()?;

        check_standard_weight(max_signed_weight(ctx.state.wallet, &psbt)?)?;

        Ok(json!({ "psbt": psbt.to_string(), "is_finalized": false }))
    }
}

#[cfg(feature = "silent-payments")]
#[derive(Debug, Parser, Clone, PartialEq)]
pub struct CreateSpTxCommand {
    /// Adds a recipient to the transaction.
    // Clap Doesn't support complex vector parsing https://github.com/clap-rs/clap/issues/1704.
    // Address and amount parsing is done at run time in handler function.
    #[arg(env = "ADDRESS_SAT", long = "to", required = false, value_parser = parse_recipient)]
    pub recipients: Option<Vec<(Address<NetworkUnchecked>, u64)>>,
    /// Parse silent payment recipients
    #[arg(long = "to-sp", required = true, value_parser = parse_sp_code_value_pairs)]
    pub silent_payment_recipients: Vec<(SilentPaymentCode, u64)>,
    /// Sends all the funds (or all the selected utxos). Requires only one recipient with value 0.
    #[arg(long = "send_all", short = 'a')]
    pub send_all: bool,
    /// Make a PSBT that can be signed by offline signers and hardware wallets. Forces the addition of `non_witness_utxo` and more details to let the signer identify the change output.
    #[arg(long = "offline_signer")]
    pub offline_signer: bool,
    /// Selects which utxos *must* be spent.
    #[arg(env = "MUST_SPEND_TXID_VOUT", long = "utxos", value_parser = parse_outpoint)]
    pub utxos: Option<Vec<OutPoint>>,
    /// Marks a utxo as unspendable.
    #[arg(env = "CANT_SPEND_TXID_VOUT", long = "unspendable", value_parser = parse_outpoint)]
    pub unspendable: Option<Vec<OutPoint>>,
    /// Fee rate to use in sat/vbyte.
    #[arg(env = "SATS_VBYTE", short = 'f', long = "fee_rate", value_parser = parse_fee_rate)]
    pub fee_rate: Option<FeeRate>,
    /// Selects which policy should be used to satisfy the external descriptor.
    #[arg(env = "EXT_POLICY", long = "external_policy")]
    pub external_policy: Option<String>,
    /// Selects which policy should be used to satisfy the internal descriptor.
    #[arg(env = "INT_POLICY", long = "internal_policy")]
    pub internal_policy: Option<String>,
    /// Optionally create an OP_RETURN output containing given String in utf8 encoding. The transaction must stay within Bitcoin Core's 100,000 vB standard size limit.
    #[arg(
        env = "ADD_STRING",
        long = "add_string",
        short = 's',
        conflicts_with = "add_data",
        value_parser = parse_op_return_string,
    )]
    pub add_string: Option<PushBytesBuf>,
    /// Optionally create an OP_RETURN output containing given base64 encoded String. The transaction must stay within Bitcoin Core's 100,000 vB standard size limit.
    #[arg(
        env = "ADD_DATA",
        long = "add_data",
        short = 'o',
        conflicts_with = "add_string",
        value_parser = parse_op_return_base64,
    )]
    pub add_data: Option<PushBytesBuf>,
}

#[cfg(feature = "silent-payments")]
impl AppCommand<AppContext<OfflineOperations<'_>>> for CreateSpTxCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let network = ctx.state.wallet.network();
        let mut condition = Condition::default();
        for (keychain, descriptor) in ctx.state.wallet.keychains() {
            let policy = descriptor
                .extract_policy(
                    &SignersContainer::default(),
                    BuildSatisfaction::None,
                    ctx.state.wallet.secp_ctx(),
                )?
                .expect("wallet descriptors must have a policy");

            let policy_path = match keychain {
                KeychainKind::External => self.external_policy.as_deref(),
                KeychainKind::Internal => self.internal_policy.as_deref(),
            }
            .map(serde_json::from_str::<BTreeMap<String, Vec<usize>>>)
            .transpose()?
            .unwrap_or_default();

            let policy_condition = policy
                .get_condition(&policy_path)
                .map_err(|e| Error::Generic(e.to_string()))?;
            condition = condition
                .merge(&policy_condition)
                .map_err(|e| Error::Generic(e.to_string()))?;
        }
        let mut tx_builder = ctx.state.wallet.build_tx();

        let sp_recipients: Vec<SilentPaymentCode> = self
            .silent_payment_recipients
            .iter()
            .map(|(sp_code, _)| {
                if !sp_code_valid_for_network(sp_code, network) {
                    return Err(Error::Generic(format!(
                        "Silent payment code {sp_code} is not valid for {network}"
                    )));
                }
                Ok(sp_code.clone())
            })
            .collect::<Result<_, Error>>()?;

        if self.send_all {
            if sp_recipients.len() == 1 && self.recipients.is_none() {
                tx_builder
                    .drain_wallet()
                    .drain_to(sp_recipients[0].get_placeholder_p2tr_spk());
            } else if let Some(ref recipients) = self.recipients
                && sp_recipients.is_empty()
            {
                if recipients.len() == 1 {
                    tx_builder
                        .drain_wallet()
                        .drain_to(checked_script_pubkey(&recipients[0].0, network)?);
                } else {
                    return Err(Error::Generic(
                        "Wallet can only be drain to a single output".to_string(),
                    ));
                }
            } else {
                return Err(Error::Generic(
                    "Wallet can only be drain to a single output".to_string(),
                ));
            }
        } else {
            let mut outputs: Vec<(ScriptBuf, Amount)> = self
                .silent_payment_recipients
                .iter()
                .map(|(sp_code, amount)| {
                    let script = sp_code.get_placeholder_p2tr_spk();
                    (script, Amount::from_sat(*amount))
                })
                .collect();

            if let Some(recipients) = &self.recipients {
                let recipients = recipients
                    .iter()
                    .map(|(address, amount)| {
                        Ok((
                            checked_script_pubkey(address, network)?,
                            Amount::from_sat(*amount),
                        ))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;

                outputs.extend(recipients);
            }

            tx_builder.set_recipients(outputs);
        }

        // Do not enable RBF for this transaction
        tx_builder.set_exact_sequence(Sequence::MAX);

        if self.offline_signer {
            tx_builder.add_global_xpubs();
        }

        if let Some(fee_rate) = self.fee_rate {
            tx_builder.fee_rate(fee_rate);
        }

        if let Some(utxos) = &self.utxos {
            tx_builder.add_utxos(&utxos[..])?;
        }

        if let Some(unspendable) = &self.unspendable {
            tx_builder.unspendable(unspendable.to_vec());
        }

        if let Some(data) = self.add_data.as_ref().or(self.add_string.as_ref()) {
            tx_builder.add_data(data);
        }

        tx_builder.set_condition(condition);

        let mut psbt = tx_builder.finish()?;

        check_standard_weight(max_signed_weight(ctx.state.wallet, &psbt)?)?;

        let unsigned_psbt = psbt.clone();

        let wallet = &ctx.state.wallet;
        ctx.state.signers.sign_psbt(wallet, &mut psbt)?;
        let finalized = wallet.finalize_psbt(&mut psbt, SignOptions::default())?;

        if !finalized {
            return Err(Error::Generic(
                "Cannot produce silent payment outputs without intermediate signing phase."
                    .to_string(),
            ));
        }

        for (full_input, psbt_input) in unsigned_psbt.inputs.iter().zip(psbt.inputs.iter_mut()) {
            // repopulate key derivation data
            psbt_input.bip32_derivation = full_input.bip32_derivation.clone();
            psbt_input.tap_key_origins = full_input.tap_key_origins.clone();
        }

        let secp = Secp256k1::new();
        let mut external_signers = ctx.state.signers.external.clone();
        let internal_signers = ctx.state.signers.internal.clone();
        external_signers.extend(internal_signers);

        let external_signer = external_signers
            .iter()
            .next()
            .ok_or_else(|| Error::Generic("No signers found in wallet".to_string()))?;

        match external_signer {
            (DescriptorPublicKey::Single(single_pub), DescriptorSecretKey::Single(prv)) => {
                match single_pub.key {
                    SinglePubKey::FullKey(pk) => {
                        let keys: HashMap<PublicKey, PrivateKey> = [(pk, prv.key)].into();
                        derive_sp(&mut psbt, &keys, &sp_recipients, &secp)?;
                    }
                    SinglePubKey::XOnly(xonly) => {
                        let keys: HashMap<bdk_sp::bitcoin::XOnlyPublicKey, PrivateKey> =
                            [(xonly, prv.key)].into();
                        derive_sp(&mut psbt, &keys, &sp_recipients, &secp)?;
                    }
                };
            }
            (_, DescriptorSecretKey::XPrv(k)) => {
                derive_sp(&mut psbt, &k.xkey, &sp_recipients, &secp)?;
            }
            _ => {
                return Err(Error::Generic(
                    "Multi xkey signer not implemented".to_string(),
                ));
            }
        };

        // Unfinalize PSBT to resign
        for psbt_input in psbt.inputs.iter_mut() {
            psbt_input.final_script_sig = None;
            psbt_input.final_script_witness = None;
        }

        ctx.state.signers.sign_psbt(wallet, &mut psbt)?;
        let _resigned = wallet.finalize_psbt(&mut psbt, SignOptions::default())?;

        let raw_tx = psbt.extract_tx()?;

        Ok(json!({ "raw_tx": serialize_hex(&raw_tx) }))
    }
}

#[derive(Debug, Parser, Clone, PartialEq)]
pub struct BumpFeeCommand {
    /// TXID of the transaction to update.
    #[arg(env = "TXID", long = "txid")]
    pub txid: Txid,

    /// Allows the wallet to reduce the amount to the specified address in order to increase fees.
    #[arg(env = "SHRINK_ADDRESS", long = "shrink")]
    pub shrink_address: Option<Address<NetworkUnchecked>>,

    /// Make a PSBT that can be signed by offline signers and hardware wallets. Forces the addition of `non_witness_utxo` and more details to let the signer identify the change output.
    #[arg(long = "offline_signer")]
    pub offline_signer: bool,

    /// Selects which utxos *must* be added to the tx. Unconfirmed utxos cannot be used.
    #[arg(env = "MUST_SPEND_TXID_VOUT", long = "utxos", value_parser = parse_outpoint)]
    pub utxos: Option<Vec<OutPoint>>,

    /// Marks an utxo as unspendable, in case more inputs are needed to cover the extra fees.
    #[arg(env = "CANT_SPEND_TXID_VOUT", long = "unspendable", value_parser = parse_outpoint)]
    pub unspendable: Option<Vec<OutPoint>>,

    /// The new targeted fee rate in sat/vbyte.
    #[arg(
        env = "SATS_VBYTE",
        short = 'f',
        long = "fee_rate",
        default_value = "1.0",
        value_parser = parse_fee_rate
    )]
    pub fee_rate: FeeRate,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for BumpFeeCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let network = ctx.state.wallet.network();
        let wallet = &mut ctx.state.wallet;

        let mut tx_builder = wallet.build_fee_bump(self.txid)?;
        tx_builder.fee_rate(self.fee_rate);

        if let Some(address) = &self.shrink_address {
            tx_builder.drain_to(checked_script_pubkey(address, network)?);
        }

        if self.offline_signer {
            tx_builder.add_global_xpubs();
        }

        if let Some(utxos) = &self.utxos {
            tx_builder.add_utxos(&utxos[..])?;
        }

        if let Some(unspendable) = &self.unspendable {
            tx_builder.unspendable(unspendable.to_vec());
        }

        let psbt = tx_builder.finish()?;

        check_standard_weight(max_signed_weight(wallet, &psbt)?)?;

        Ok(json!({ "psbt": psbt.to_string(), "is_finalized": false }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct PoliciesCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for PoliciesCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &ctx.state.wallet;
        let signers = SignersContainer::default();
        let external_policy = wallet
            .public_descriptor(KeychainKind::External)
            .extract_policy(&signers, BuildSatisfaction::None, wallet.secp_ctx())?;
        let internal_policy = wallet
            .public_descriptor(KeychainKind::Internal)
            .extract_policy(&signers, BuildSatisfaction::None, wallet.secp_ctx())?;

        Ok(json!({ "external": external_policy, "internal": internal_policy }))
    }
}

#[derive(Parser, Debug, PartialEq, Clone)]
pub struct PublicDescriptorCommand;

impl AppCommand<AppContext<OfflineOperations<'_>>> for PublicDescriptorCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        Ok(json!({
            "external": wallet.public_descriptor(KeychainKind::External).to_string(),
            "internal": wallet.public_descriptor(KeychainKind::Internal).to_string(),
        }))
    }
}

#[derive(Debug, Parser, Clone, PartialEq)]
pub struct SignCommand {
    /// Sets the PSBT to sign.
    #[arg(env = "BASE64_PSBT")]
    pub psbt: String,

    /// Assume the blockchain has reached a specific height. This affects the transaction finalization, if there are timelocks in the descriptor.
    #[arg(env = "HEIGHT", long = "assume_height")]
    pub assume_height: Option<u32>,

    /// Whether the signer should trust the witness_utxo, if the non_witness_utxo hasn’t been provided.
    #[arg(env = "WITNESS", long = "trust_witness_utxo")]
    pub trust_witness_utxo: Option<bool>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for SignCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let psbt_bytes = BASE64_STANDARD.decode(&self.psbt)?;
        let mut psbt = Psbt::deserialize(&psbt_bytes)?;

        let signopt = SignOptions {
            assume_height: self.assume_height,
            trust_witness_utxo: self.trust_witness_utxo.unwrap_or(false),
            ..Default::default()
        };
        ctx.state.signers.sign_psbt(wallet, &mut psbt)?;
        let finalized = wallet.finalize_psbt(&mut psbt, signopt)?;
        Ok(json!({ "psbt": psbt.to_string(), "is_finalized": finalized }))
    }
}

#[derive(Debug, Parser, Clone, PartialEq)]
pub struct ExtractPsbtCommand {
    /// Sets the PSBT to extract
    #[arg(env = "BASE64_PSBT")]
    pub psbt: String,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for ExtractPsbtCommand {
    fn execute(&self, _ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let psbt_serialized = BASE64_STANDARD.decode(self.psbt.clone())?;
        let psbt = Psbt::deserialize(&psbt_serialized)?;
        let raw_tx = psbt.extract_tx()?;

        Ok(json!({ "raw_tx": serialize_hex(&raw_tx) }))
    }
}

#[derive(Debug, Parser, Clone, PartialEq)]
pub struct FinalizePsbtCommand {
    /// Sets the PSBT to finalize.
    #[arg(env = "BASE64_PSBT")]
    pub psbt: String,

    /// Assume the blockchain has reached a specific height.
    #[arg(env = "HEIGHT", long = "assume_height")]
    pub assume_height: Option<u32>,

    /// Whether the signer should trust the witness_utxo, if the non_witness_utxo hasn’t been provided.
    #[arg(env = "WITNESS", long = "trust_witness_utxo")]
    pub trust_witness_utxo: Option<bool>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for FinalizePsbtCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let psbt_bytes = BASE64_STANDARD.decode(&self.psbt)?;
        let mut psbt = Psbt::deserialize(&psbt_bytes)?;

        let signopt = SignOptions {
            assume_height: self.assume_height,
            trust_witness_utxo: self.trust_witness_utxo.unwrap_or(false),
            ..Default::default()
        };

        let finalized = wallet.finalize_psbt(&mut psbt, signopt)?;

        Ok(json!({ "psbt": psbt.to_string(), "is_finalized": finalized }))
    }
}

#[derive(Debug, Parser, Clone, PartialEq)]
pub struct CombinePsbtCommand {
    /// Add one PSBT to combine. This option can be repeated multiple times, one for each PSBT.
    #[arg(env = "BASE64_PSBT", required = true)]
    pub psbt: Vec<String>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for CombinePsbtCommand {
    fn execute(&self, _ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let mut psbts = self
            .psbt
            .iter()
            .map(|s| {
                let psbt = BASE64_STANDARD.decode(s)?;
                Ok(Psbt::deserialize(&psbt)?)
            })
            .collect::<Result<Vec<_>, Error>>()?;

        let init_psbt = psbts
            .pop()
            .ok_or_else(|| Error::Generic("Invalid PSBT input".to_string()))?;
        let final_psbt =
            psbts
                .into_iter()
                .try_fold::<_, _, Result<Psbt, Error>>(init_psbt, |mut acc, x| {
                    acc.combine(x)?;
                    Ok(acc)
                })?;

        Ok(json!({ "psbt": final_psbt.to_string(), "is_finalized": false }))
    }
}

#[cfg(feature = "message_signer")]
#[derive(Debug, Parser, Clone, PartialEq)]
pub struct SignMessageCommand {
    /// The message to sign
    #[arg(long)]
    pub message: String,

    /// The signature format (e.g., Legacy, Simple, Full)
    #[arg(long, default_value = "simple")]
    pub signature_type: String,

    /// Address to sign
    #[arg(long)]
    pub address: String,

    /// Optional list of specific UTXOs for proof-of-funds (only for `FullWithProofOfFunds`)
    #[arg(long)]
    pub utxos: Option<Vec<OutPoint>>,
}

#[cfg(feature = "message_signer")]
impl AppCommand<AppContext<OfflineOperations<'_>>> for SignMessageCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let address: Address = parse_address(&self.address, wallet.network())?;
        let signature_format = parse_signature_format(&self.signature_type)?;

        if !wallet.is_mine(address.script_pubkey()) {
            return Err(Error::Generic(format!(
                "Address {} does not belong to this wallet.",
                address
            )));
        }

        let proof = wallet.sign_message(
            self.message.as_str(),
            signature_format,
            &address,
            self.utxos.clone(),
        )?;

        Ok(json!({ "proof": proof.to_base64() }))
    }
}

#[cfg(feature = "message_signer")]
#[derive(Debug, Parser, Clone, PartialEq)]
pub struct VerifyMessageCommand {
    /// The signature proof to verify
    #[arg(long)]
    pub proof: String,

    /// The message that was signed
    #[arg(long)]
    pub message: String,

    /// The address associated with the signature
    #[arg(long)]
    pub address: String,
}

#[cfg(feature = "message_signer")]
impl AppCommand<AppContext<OfflineOperations<'_>>> for VerifyMessageCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &ctx.state.wallet;

        let address: Address = parse_address(&self.address, wallet.network())?;

        let parsed_proof = MessageProof::from_base64(&self.proof)
            .map_err(|e| Error::Generic(format!("Invalid proof format: {e}")))?;

        let is_valid = wallet.verify_message(&parsed_proof, &self.message, &address)?;

        let mut output = json!({ "valid": is_valid.valid });
        if let Some(amount) = is_valid.proven_amount {
            output["proven_amount"] = json!(amount.to_sat());
        }
        Ok(output)
    }
}

#[derive(Parser, Debug, Clone, PartialEq)]
pub struct LockUtxoCommand {
    /// Outpoint(s) to lock, format TXID:VOUT.
    #[arg(env = "TXID", long = "utxo", required = true, value_parser = parse_outpoint)]
    pub utxos: Vec<OutPoint>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for LockUtxoCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        for out_point in &self.utxos {
            if wallet.get_utxo(*out_point).is_none() {
                eprintln!("warning: {out_point} is not a known wallet UTXO; skipping");
                continue;
            }
            wallet.lock_outpoint(*out_point);
        }
        let locked: Vec<String> = wallet
            .list_locked_outpoints()
            .map(|o| o.to_string())
            .collect();
        Ok(json!({ "count": locked.len(), "items": locked }))
    }
}

#[derive(Parser, Debug, Clone, PartialEq)]
pub struct UnlockUtxoCommand {
    /// Outpoint(s) to unlock, format TXID:VOUT.
    #[arg(env = "TXID", long = "utxo", required = true, value_parser = parse_outpoint)]
    pub utxos: Vec<OutPoint>,
}

impl AppCommand<AppContext<OfflineOperations<'_>>> for UnlockUtxoCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        for out_point in &self.utxos {
            wallet.unlock_outpoint(*out_point);
        }
        let locked: Vec<String> = wallet
            .list_locked_outpoints()
            .map(|o| o.to_string())
            .collect();
        Ok(json!({ "count": locked.len(), "items": locked }))
    }
}

#[derive(Parser, Debug, Clone, PartialEq)]
pub struct LockedUtxosCommand {}

impl AppCommand<AppContext<OfflineOperations<'_>>> for LockedUtxosCommand {
    fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let wallet = &mut ctx.state.wallet;
        let locked: Vec<String> = wallet
            .list_locked_outpoints()
            .map(|o| o.to_string())
            .collect();
        Ok(json!({ "count": locked.len(), "items": locked }))
    }
}
