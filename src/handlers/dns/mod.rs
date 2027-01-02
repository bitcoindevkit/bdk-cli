mod dns_payment_instructions;

use crate::error::BDKCliError as Error;
use crate::handlers::dns::dns_payment_instructions::{
    parse_dns_instructions, process_instructions, resolve_dns_recipient,
};
use crate::handlers::{AppContext, AsyncAppCommand, Init, OfflineOperations};
use crate::utils::{
    check_standard_weight, checked_script_pubkey, configure_send_all, max_signed_weight,
    parse_dns_recipient, parse_fee_rate, parse_op_return_base64, parse_op_return_string,
    parse_outpoint, parse_recipient,
};
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, OutPoint, ScriptBuf, Sequence, script::PushBytesBuf,
};
use bitcoin_payment_instructions::{PaymentInstructions, PaymentMethod};
use clap::Parser;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn check_send_all_instructions(instructions: &PaymentInstructions) -> Result<(), Error> {
    if matches!(instructions, PaymentInstructions::FixedAmount(_)) {
        return Err(Error::Generic(
            "--send_all cannot be used with a fixed-amount DNS recipient".to_string(),
        ));
    }
    Ok(())
}

/// Resolves BIP-353 DNS payment instructions for a human-readable name.
#[derive(Parser, Debug, Clone, PartialEq)]
pub struct ResolveDnsRecipientCommand {
    /// Human-readable name (e.g. user@domain.com)
    pub hrn: String,
    /// DNS resolver address
    #[arg(long, default_value = "8.8.8.8")]
    pub resolver: String,
}

impl AsyncAppCommand<AppContext<Init>> for ResolveDnsRecipientCommand {
    async fn execute(&self, ctx: &mut AppContext<Init>) -> Result<Value, Error> {
        let resolved = resolve_dns_recipient(&self.hrn, ctx.network, &self.resolver)
            .await
            .map_err(|e| Error::Generic(format!("{:?}", e)))?;
        let payment_methods: Vec<String> = resolved
            .payment_methods
            .iter()
            .map(|method| match method {
                PaymentMethod::LightningBolt11(bolt11) => format!("Bolt 11 invoice ({bolt11})"),
                PaymentMethod::LightningBolt12(offer) => format!("Bolt 12 invoice ({offer})"),
                PaymentMethod::OnChain(address) => format!("On chain ({address})"),
                PaymentMethod::Cashu(cashu) => format!("Cashu payment ({cashu})"),
            })
            .collect();

        let mut output = json!({
            "hrn": resolved.hrn,
            "payment_methods": payment_methods,
            "notes": resolved.notes,
        });
        if let Some(description) = resolved.description {
            output["description"] = json!(description);
        }
        if let Some(min_amount) = resolved.min_amount {
            output["min_amount"] = json!(min_amount.to_sat());
        }
        if let Some(max_amount) = resolved.max_amount {
            output["max_amount"] = json!(max_amount.to_sat());
        }
        Ok(output)
    }
}

/// Creates a new unsigned transaction from DNS payment instructions.
#[derive(Parser, Debug, Clone, PartialEq)]
pub struct CreateDnsTxCommand {
    #[arg(env = "ADDRESS_SAT", long = "to", value_parser = parse_recipient)]
    pub recipients: Vec<(Address<NetworkUnchecked>, u64)>,
    #[arg(long = "to_dns", value_parser = parse_dns_recipient)]
    pub dns_recipients: Vec<(String, u64)>,
    #[arg(long = "dns_resolver", default_value = "8.8.8.8")]
    pub dns_resolver: String,
    #[arg(long = "send_all", short = 'a')]
    pub send_all: bool,
    #[arg(long = "enable_rbf", short = 'r', default_value_t = true)]
    pub enable_rbf: bool,
    #[arg(long = "offline_signer")]
    pub offline_signer: bool,
    #[arg(env = "MUST_SPEND_TXID_VOUT", long = "utxos", value_parser = parse_outpoint)]
    pub utxos: Option<Vec<OutPoint>>,
    #[arg(env = "CANT_SPEND_TXID_VOUT", long = "unspendable", value_parser = parse_outpoint)]
    pub unspendable: Option<Vec<OutPoint>>,
    #[arg(env = "SATS_VBYTE", short = 'f', long = "fee_rate", value_parser = parse_fee_rate)]
    pub fee_rate: Option<FeeRate>,
    #[arg(env = "EXT_POLICY", long = "external_policy")]
    pub external_policy: Option<String>,
    #[arg(env = "INT_POLICY", long = "internal_policy")]
    pub internal_policy: Option<String>,
    #[arg(
        env = "ADD_STRING",
        long = "add_string",
        short = 's',
        conflicts_with = "add_data",
        value_parser = parse_op_return_string,
    )]
    pub add_string: Option<PushBytesBuf>,
    #[arg(
        env = "ADD_DATA",
        long = "add_data",
        short = 'o',
        conflicts_with = "add_string",
        value_parser = parse_op_return_base64,
    )]
    pub add_data: Option<PushBytesBuf>,
}

impl AsyncAppCommand<AppContext<OfflineOperations<'_>>> for CreateDnsTxCommand {
    async fn execute(&self, ctx: &mut AppContext<OfflineOperations<'_>>) -> Result<Value, Error> {
        let network = ctx.network;
        let mut recipients: Vec<(ScriptBuf, u64)> = self
            .recipients
            .iter()
            .map(|(address, amount)| Ok((checked_script_pubkey(address, network)?, *amount)))
            .collect::<Result<_, Error>>()?;

        for (hrn, amount_sat) in &self.dns_recipients {
            log::info!("Resolving DNS instructions for recipient {hrn}");
            let amount = Amount::from_sat(*amount_sat);
            let (resolver, instructions) = parse_dns_instructions(hrn, network, &self.dns_resolver)
                .await
                .map_err(|e| Error::Generic(format!("Parsing error occured {e:#?}")))?;

            if self.send_all {
                check_send_all_instructions(&instructions)?;
            }

            let payment = process_instructions(amount, &instructions, resolver).await?;
            recipients.push((payment.0.into(), payment.1.to_sat()));
        }

        if recipients.is_empty() {
            return Err(Error::Generic(
                "Either --to or --to_dns parameters must be specified".to_string(),
            ));
        }

        let mut tx_builder = ctx.state.wallet.build_tx();

        if self.send_all {
            if recipients.len() == 1 {
                let to = self.recipients.iter().map(|(_, amount)| *amount);
                let to_dns = self.dns_recipients.iter().map(|(_, amount)| *amount);
                configure_send_all(
                    &mut tx_builder,
                    recipients[0].0.clone(),
                    to.chain(to_dns),
                    self.utxos.is_some(),
                )?;
            } else {
                return Err(Error::Generic(
                    "Wallet can only be drained to a single output".to_string(),
                ));
            }
        } else {
            let recipients = recipients
                .into_iter()
                .map(|(script, amount)| (script, Amount::from_sat(amount)))
                .collect();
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

        let policies = vec![
            self.external_policy
                .as_ref()
                .map(|p| (p, KeychainKind::External)),
            self.internal_policy
                .as_ref()
                .map(|p| (p, KeychainKind::Internal)),
        ];
        for (policy, keychain) in policies.into_iter().flatten() {
            let policy = serde_json::from_str::<BTreeMap<String, Vec<usize>>>(policy)?;
            tx_builder.policy_path(policy, keychain);
        }

        let psbt = tx_builder.finish()?;
        check_standard_weight(max_signed_weight(ctx.state.wallet, &psbt)?)?;
        Ok(json!({ "psbt": psbt.to_string(), "is_finalized": false }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::Network;

    const URI: &str = "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    async fn check(uri: &str) -> Result<(), Error> {
        let (_, instructions) = parse_dns_instructions(uri, Network::Bitcoin, "127.0.0.1")
            .await
            .unwrap();
        check_send_all_instructions(&instructions)
    }

    #[tokio::test]
    async fn send_all_rejects_fixed_amount() {
        let err = check(&format!("{URI}?amount=0.0001")).await.unwrap_err();
        assert!(err.to_string().contains("fixed-amount"));
    }

    #[tokio::test]
    async fn send_all_allows_configurable_amount() {
        assert!(check(URI).await.is_ok());
    }
}
