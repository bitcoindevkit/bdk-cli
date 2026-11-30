use crate::commands::KeySubCommand;
use crate::error::BDKCliError as Error;
use crate::handlers::{AppCommand, AppContext, Init};
use crate::utils::output::FormatOutput;
use bdk_wallet::bip39::{Language, Mnemonic};
use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint, KeySource, Xpriv};
use bdk_wallet::bitcoin::{Network, key::Secp256k1};
use bdk_wallet::keys::{
    DerivableKey, DescriptorKey, ExtendedKey, GeneratableKey, GeneratedKey, bip39::WordCount,
};
use bdk_wallet::miniscript::{self, Segwitv0};
use clap::{Parser, ValueEnum};
use serde_json::{Value, json};

impl KeySubCommand {
    pub fn execute(&self, ctx: &mut AppContext<Init>) -> Result<(), Error> {
        match self {
            KeySubCommand::Generate(generate_key_command) => generate_key_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            KeySubCommand::Restore(restore_key_command) => restore_key_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
            KeySubCommand::Derive(derive_key_command) => derive_key_command
                .execute(ctx)?
                .write_out(std::io::stdout()),
        }
    }
}
/// Mnemonic lengths supported by `key generate`: 12 and 24, the lengths hardware
/// wallets and most BIP39 wallets generate. A local mirror of `WordCount`, which
/// doesn't derive `Clone` and so can't be parsed by clap directly.
#[derive(Clone, Copy, ValueEnum, Debug, Eq, PartialEq)]
pub enum MnemonicWordCount {
    #[value(name = "12")]
    Words12,
    #[value(name = "24")]
    Words24,
}

impl From<MnemonicWordCount> for WordCount {
    fn from(word_count: MnemonicWordCount) -> Self {
        match word_count {
            MnemonicWordCount::Words12 => WordCount::Words12,
            MnemonicWordCount::Words24 => WordCount::Words24,
        }
    }
}

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
pub struct GenerateKeyCommand {
    /// Entropy level based on number of random seed mnemonic words.
    #[arg(
        env = "WORD_COUNT",
        short = 'e',
        long = "entropy",
        value_enum,
        default_value_t = MnemonicWordCount::Words12
    )]
    word_count: MnemonicWordCount,
    /// Seed password.
    #[arg(env = "PASSWORD", short = 'p', long = "password")]
    password: Option<String>,
}

impl AppCommand<AppContext<Init>> for GenerateKeyCommand {
    fn execute(&self, ctx: &mut AppContext<Init>) -> Result<Value, Error> {
        let mnemonic: GeneratedKey<_, miniscript::BareCtx> =
            Mnemonic::generate((self.word_count.into(), Language::English))
                .map_err(|_| Error::Generic("Mnemonic generation error".to_string()))?;
        let mnemonic = mnemonic.into_key();
        let (xprv, fingerprint) =
            derive_master_key_from_mnemonic(&mnemonic, self.password.clone(), ctx.network)?;

        Ok(json!({
            "xprv": xprv.to_string(),
            "mnemonic": mnemonic.to_string(),
            "fingerprint": fingerprint.to_string(),
        }))
    }
}

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
pub struct DeriveKeyCommand {
    /// Extended private key to derive from.
    #[arg(env = "XPRV", short = 'x', long = "xprv")]
    xprv: Xpriv,
    /// Path to use to derive extended public key from extended private key.
    #[arg(env = "DERIVATION_PATH", short = 'p', long = "derivation_path")]
    path: DerivationPath,
}

impl AppCommand<AppContext<Init>> for DeriveKeyCommand {
    fn execute(&self, ctx: &mut AppContext<Init>) -> Result<Value, Error> {
        let secp = Secp256k1::new();

        let derived_xprv = &self.xprv.derive_priv(&secp, &self.path)?;

        let origin: KeySource = (self.xprv.fingerprint(&secp), self.path.clone());

        if self.xprv.network != ctx.network.into() {
            return Err(Error::Generic(
                "Extended key network does not match current network".to_string(),
            ));
        }

        let derived_xprv_desc_key: DescriptorKey<Segwitv0> =
            derived_xprv.into_descriptor_key(Some(origin), DerivationPath::default())?;

        if let DescriptorKey::Secret(desc_seckey, _, _) = derived_xprv_desc_key {
            let desc_pubkey = desc_seckey.to_public(&secp)?;

            Ok(json!({
                "xprv": desc_seckey.to_string(),
                "xpub": desc_pubkey.to_string(),
            }))
        } else {
            Err(Error::Generic(
                "Derived key is not a secret key".to_string(),
            ))
        }
    }
}

#[derive(Parser, Debug, Clone, PartialEq, Eq)]
pub struct RestoreKeyCommand {
    /// Seed mnemonic words, must be quoted (eg. "word1 word2 ...").
    #[arg(env = "MNEMONIC", short = 'm', long = "mnemonic")]
    mnemonic: String,
    /// Seed password.
    #[arg(env = "PASSWORD", short = 'p', long = "password")]
    password: Option<String>,
}

impl AppCommand<AppContext<Init>> for RestoreKeyCommand {
    fn execute(&self, ctx: &mut AppContext<Init>) -> Result<Value, Error> {
        let mnemonic = Mnemonic::parse_in(Language::English, &self.mnemonic)?;
        let (xprv, fingerprint) =
            derive_master_key_from_mnemonic(&mnemonic, self.password.clone(), ctx.network)?;

        Ok(json!({
            "xprv": xprv.to_string(),
            "mnemonic": mnemonic.to_string(),
            "fingerprint": fingerprint.to_string(),
        }))
    }
}

/// Derives the master key from a mnemonic and optional passphrase.
fn derive_master_key_from_mnemonic(
    mnemonic: &Mnemonic,
    password: Option<String>,
    network: Network,
) -> Result<(Xpriv, Fingerprint), Error> {
    let secp = Secp256k1::new();
    let xkey: ExtendedKey = (mnemonic.clone(), password).into_extended_key()?;
    let xprv = xkey
        .into_xprv(network.into())
        .ok_or_else(|| Error::Generic("Private key info not found".to_string()))?;
    let fingerprint = xprv.fingerprint(&secp);

    Ok((xprv, fingerprint))
}
