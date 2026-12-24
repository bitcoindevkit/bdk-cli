use bdk_wallet::bitcoin::{Address, Amount, Network};
use bitcoin_payment_instructions::{
    FixedAmountPaymentInstructions, ParseError, PaymentInstructions, PaymentMethod,
    PaymentMethodType, amount, dns_resolver::DNSHrnResolver,
};
use core::{net::SocketAddr, str::FromStr};
use tokio::time::timeout;

use crate::error::BDKCliError as Error;

#[derive(Debug)]
pub struct ResolvedPaymentInfo {
    pub hrn: String,
    pub payment_methods: Vec<PaymentMethod>,
    pub description: Option<String>,
    pub min_amount: Option<Amount>,
    pub max_amount: Option<Amount>,
    pub notes: String,
}

pub(crate) async fn parse_dns_instructions(
    hrn: &str,
    network: Network,
    dns_resolver: &str,
) -> Result<(DNSHrnResolver, PaymentInstructions), ParseError> {
    let ip_address = if dns_resolver.contains(':') {
        dns_resolver
    } else {
        &format!("{dns_resolver}:53")
    };

    let sock_addr = SocketAddr::from_str(ip_address).map_err(|_| {
        ParseError::HrnResolutionError("Unable to create socket from provided address")
    })?;
    let resolver = DNSHrnResolver(sock_addr);
    let instructions = timeout(
        std::time::Duration::from_secs(30),
        PaymentInstructions::parse(hrn, network, &resolver, true),
    )
    .await
    .map_err(|_| ParseError::HrnResolutionError("Resolution request timed out"))??;
    Ok((resolver, instructions))
}

fn get_onchain_info(
    instructions: &FixedAmountPaymentInstructions,
) -> Result<(Address, Amount), Error> {
    // Look for on chain payment method as it's the only one we can support
    let PaymentMethod::OnChain(addr) = instructions
        .methods()
        .iter()
        .find(|ix| matches!(ix, PaymentMethod::OnChain(_)))
        .ok_or(Error::Generic(
            "Missing Onchain payment method option.".to_string(),
        ))?
    else {
        return Err(Error::Generic("Unsupported payment method".to_string()));
    };

    let Some(onchain_amount) = instructions.onchain_payment_amount() else {
        return Err(Error::Generic(
            "On chain amount should be specified".to_string(),
        ));
    };

    // We need this conversion since Amount from instructions is different from Amount from bitcoin
    let sats = onchain_amount.sats().map_err(|_| {
        Error::Generic("On-chain payment amount is not a whole number of satoshis".to_string())
    })?;

    Ok((addr.clone(), Amount::from_sat(sats)))
}

pub async fn process_instructions(
    amount_to_send: Amount,
    payment_instructions: &PaymentInstructions,
    resolver: DNSHrnResolver,
) -> Result<(Address, Amount), Error> {
    match payment_instructions {
        PaymentInstructions::ConfigurableAmount(instructions) => {
            // Look for on chain payment method as it's the only one we can support
            if !instructions
                .methods()
                .any(|method| matches!(method.method_type(), PaymentMethodType::OnChain))
            {
                return Err(Error::Generic("Unsupported payment method".to_string()));
            }

            let min_amount = instructions
                .min_amt()
                .map(|amnt| Amount::from_sat(amnt.sats_rounding_up()));

            let max_amount = instructions
                .max_amt()
                .map(|amnt| Amount::from_sat(amnt.sats_rounding_up()));

            if min_amount.is_some_and(|min| amount_to_send < min) {
                return Err(Error::Generic(
                    format!(
                        "Amount to send should be greater than min {}",
                        min_amount.unwrap()
                    )
                    .to_string(),
                ));
            }

            if max_amount.is_some_and(|max| amount_to_send > max) {
                return Err(Error::Generic(
                    format!(
                        "Amount to send should be lower than max {}",
                        max_amount.unwrap()
                    )
                    .to_string(),
                ));
            }

            let amount = amount::Amount::from_sats(amount_to_send.to_sat()).map_err(|_| {
                Error::Generic(format!(
                    "Amount to send of {} sats is above the maximum of {} sats",
                    amount_to_send.to_sat(),
                    Amount::MAX_MONEY.to_sat()
                ))
            })?;

            let fixed_instructions = instructions
                .clone()
                .set_amount(amount, &resolver)
                .await
                .map_err(|err| {
                    Error::Generic(format!("Error occured while parsing instructions {err}"))
                })?;

            let onchain_details = get_onchain_info(&fixed_instructions)?;

            Ok((onchain_details.0.clone(), onchain_details.1))
        }

        PaymentInstructions::FixedAmount(instructions) => {
            let (address, fixed_amount) = get_onchain_info(instructions)?;

            if amount_to_send != fixed_amount {
                return Err(Error::Generic(format!(
                    "Amount to send should be exactly {} sats, as requested by the recipient",
                    fixed_amount.to_sat()
                )));
            }

            Ok((address, fixed_amount))
        }
    }
}

/// Resolves the dns payment instructions found at the specified Human Readable Name
pub async fn resolve_dns_recipient(
    hrn: &str,
    network: Network,
    dns_resolver: &str,
) -> Result<ResolvedPaymentInfo, ParseError> {
    let (resolver, instructions) = parse_dns_instructions(hrn, network, dns_resolver).await?;

    match instructions {
        PaymentInstructions::ConfigurableAmount(ix) => {
            let description = ix.recipient_description().map(|s| s.to_string());
            let min_amount = ix
                .min_amt()
                .map(|amnt| Amount::from_sat(amnt.sats_rounding_up()));
            let max_amount = ix
                .max_amt()
                .map(|amnt| Amount::from_sat(amnt.sats_rounding_up()));

            // Let's set a dummy amount to resolve the payment methods accepted.
            let fixed_instructions = ix
                .set_amount(amount::Amount::ZERO, &resolver)
                .await
                .map_err(ParseError::InvalidInstructions)?;

            let payment = ResolvedPaymentInfo {
                min_amount,
                max_amount,
                payment_methods: fixed_instructions.methods().into(),
                description,
                hrn: hrn.to_string(),
                notes: "This is configurable payment instructions. You must send an amount between min_amount and max_amount if set.".to_string(),
            };

            Ok(payment)
        }

        PaymentInstructions::FixedAmount(ix) => {
            // Methods can ask for slightly different amounts. Only on-chain can be paid here.
            let max_amount = ix
                .onchain_payment_amount()
                .or(ix.max_amount())
                .map(|amnt| Amount::from_sat(amnt.sats_rounding_up()));

            let payment = ResolvedPaymentInfo {
                min_amount: None,
                max_amount,
                payment_methods: ix.methods().into(),
                description: ix.recipient_description().map(|s| s.to_string()),
                hrn: hrn.to_string(),
                notes: "This is a fixed payment instructions. You must send exactly the amount specified in max_amount.".to_string(),
            };

            Ok(payment)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    // `bitcoin:` URIs are parsed without a DNS lookup, so the resolver is never used.
    async fn pay(uri: &str, sats: u64) -> Result<Amount, Error> {
        let (resolver, instructions) = parse_dns_instructions(uri, Network::Bitcoin, "127.0.0.1")
            .await
            .unwrap();
        let (address, amount) =
            process_instructions(Amount::from_sat(sats), &instructions, resolver).await?;
        assert_eq!(address.to_string(), ADDRESS);
        Ok(amount)
    }

    #[tokio::test]
    async fn fixed_amount_is_paid_in_sats() {
        let uri = format!("bitcoin:{ADDRESS}?amount=0.0001");

        assert_eq!(pay(&uri, 10_000).await.unwrap(), Amount::from_sat(10_000));
    }

    #[tokio::test]
    async fn configurable_amount_is_paid_in_sats() {
        let uri = format!("bitcoin:{ADDRESS}");

        assert_eq!(pay(&uri, 10_000).await.unwrap(), Amount::from_sat(10_000));
        assert_eq!(pay(&uri, 1).await.unwrap(), Amount::from_sat(1));
    }

    #[tokio::test]
    async fn resolved_fixed_amount_is_shown_in_sats() {
        let uri = format!("bitcoin:{ADDRESS}?amount=0.0001");

        let resolved = resolve_dns_recipient(&uri, Network::Bitcoin, "127.0.0.1")
            .await
            .unwrap();

        assert_eq!(resolved.max_amount, Some(Amount::from_sat(10_000)));
    }

    #[tokio::test]
    async fn different_amount_for_fixed_instructions_is_rejected() {
        let uri = format!("bitcoin:{ADDRESS}?amount=0.0001");

        for sats in [0, 9_999, 10_001] {
            let err = pay(&uri, sats).await.unwrap_err().to_string();
            assert!(
                err.contains("exactly 10000 sats"),
                "unexpected error: {err}"
            );
        }
    }

    // A recipient may ask for slightly different on-chain and off-chain amounts.
    #[tokio::test]
    async fn resolved_fixed_amount_is_accepted_when_methods_differ() {
        // The Cashu request asks for 10,050 sats.
        let uri =
            format!("bitcoin:{ADDRESS}?amount=0.0001&creq=creqb1qgqqsqqqqqqqqqp8ggpsqqgqh22esn");

        let resolved = resolve_dns_recipient(&uri, Network::Bitcoin, "127.0.0.1")
            .await
            .unwrap();
        let shown = resolved.max_amount.unwrap();

        assert_eq!(pay(&uri, shown.to_sat()).await.unwrap(), shown);
    }

    #[tokio::test]
    async fn amount_over_21_million_btc_is_rejected() {
        let uri = format!("bitcoin:{ADDRESS}");

        assert!(pay(&uri, Amount::MAX_MONEY.to_sat() + 1).await.is_err());
    }
}
