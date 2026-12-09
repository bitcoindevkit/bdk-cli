use bdk_wallet::bitcoin::Network;
#[cfg(feature = "hwi")]
use bdk_wallet::bitcoin::bip32::ChildNumber;
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::keys::GeneratableKey;
#[cfg(feature = "compiler")]
use bdk_wallet::{
    bitcoin::{
        XOnlyPublicKey,
        key::{Parity, rand},
        secp256k1::{PublicKey, Scalar, SecretKey},
    },
    miniscript::{
        ForEachKey, FromStrKey, Legacy, MiniscriptKey, ScriptContext, Tap, descriptor::TapTree,
        policy::Concrete,
    },
};
#[cfg(any(feature = "hwi", feature = "compiler"))]
use clap::ValueEnum;
use std::{str::FromStr, sync::Arc};

use bdk_wallet::keys::{DescriptorPublicKey, DescriptorSecretKey};
use bdk_wallet::{
    KeychainKind,
    bip39::{Language, Mnemonic},
    bitcoin::{
        NetworkKind,
        bip32::{DerivationPath, Fingerprint, Xpriv, Xpub},
        secp256k1::Secp256k1,
    },
    keys::{GeneratedKey, bip39::WordCount},
    miniscript::{
        Descriptor, Miniscript, Segwitv0, Terminal,
        descriptor::{DescriptorXKey, KeyMap, Wildcard},
    },
    template::DescriptorTemplate,
};

use crate::error::BDKCliError as Error;

/// External and internal descriptors generated from a single key.
pub struct KeychainDescriptors {
    pub external: Descriptor<DescriptorPublicKey>,
    pub internal: Descriptor<DescriptorPublicKey>,
    /// Secret keys for both descriptors; empty when generated from an xpub.
    pub keymap: KeyMap,
    pub fingerprint: Fingerprint,
}

pub fn generate_descriptors(
    desc_type: &str,
    key: &str,
    network: NetworkKind,
) -> Result<KeychainDescriptors, Error> {
    let is_private = key.starts_with("xprv") || key.starts_with("tprv");

    if is_private {
        generate_private_descriptors(desc_type, key, network)
    } else {
        let purpose = match desc_type.to_lowercase().as_str() {
            "pkh" => 44u32,
            "sh" => 49u32,
            "wpkh" | "wsh" => 84u32,
            "tr" => 86u32,
            _ => 84u32,
        };
        let coin_type = match network {
            NetworkKind::Main => 0u32,
            _ => 1u32,
        };
        let derivation_path = DerivationPath::from_str(&format!("m/{purpose}h/{coin_type}h/0h"))?;
        generate_public_descriptors(desc_type, key, &derivation_path)
    }
}

/// Generate descriptors from private key using BIP templates
fn generate_private_descriptors(
    desc_type: &str,
    key: &str,
    network: NetworkKind,
) -> Result<KeychainDescriptors, Error> {
    use bdk_wallet::template::{Bip44, Bip49, Bip84, Bip86};

    let secp = Secp256k1::new();
    let xprv: Xpriv = key.parse()?;
    let fingerprint = xprv.fingerprint(&secp);

    if desc_type.eq_ignore_ascii_case("wsh") {
        return generate_wsh_private_descriptors(&xprv, network);
    }

    let (external_desc, external_keymap, _) = match desc_type.to_lowercase().as_str() {
        "pkh" => Bip44(xprv, KeychainKind::External).build(network)?,
        "sh" => Bip49(xprv, KeychainKind::External).build(network)?,
        "wpkh" => Bip84(xprv, KeychainKind::External).build(network)?,
        "tr" => Bip86(xprv, KeychainKind::External).build(network)?,
        _ => {
            return Err(Error::Generic(format!(
                "Unsupported descriptor type: {desc_type}"
            )));
        }
    };

    let (internal_desc, internal_keymap, _) = match desc_type.to_lowercase().as_str() {
        "pkh" => Bip44(xprv, KeychainKind::Internal).build(network)?,
        "sh" => Bip49(xprv, KeychainKind::Internal).build(network)?,
        "wpkh" => Bip84(xprv, KeychainKind::Internal).build(network)?,
        "tr" => Bip86(xprv, KeychainKind::Internal).build(network)?,
        _ => {
            return Err(Error::Generic(format!(
                "Unsupported descriptor type: {desc_type}"
            )));
        }
    };

    let mut keymap = external_keymap;
    keymap.extend(internal_keymap);

    Ok(KeychainDescriptors {
        external: external_desc,
        internal: internal_desc,
        keymap,
        fingerprint,
    })
}

/// Generate `wsh(pk(..))` descriptors from a private key.
///
/// There is no BIP template for a bare `wsh` script, so the keys are built here using the same
/// `m/84'/coin'/0'` account path as the public-key flow.
fn generate_wsh_private_descriptors(
    xprv: &Xpriv,
    network: NetworkKind,
) -> Result<KeychainDescriptors, Error> {
    let secp = Secp256k1::new();
    let fingerprint = xprv.fingerprint(&secp);
    let coin_type = match network {
        NetworkKind::Main => 0u32,
        _ => 1u32,
    };
    let account_path = DerivationPath::from_str(&format!("m/84h/{coin_type}h/0h"))?;
    let account_xprv = xprv.derive_priv(&secp, &account_path)?;

    let mut keymap = KeyMap::new();
    let mut build = |branch: &str| -> Result<Descriptor<DescriptorPublicKey>, Error> {
        let secret_key = DescriptorSecretKey::XPrv(DescriptorXKey {
            origin: Some((fingerprint, account_path.clone())),
            xkey: account_xprv,
            derivation_path: DerivationPath::from_str(branch)?,
            wildcard: Wildcard::Unhardened,
        });
        let public_key = secret_key.to_public(&secp)?;
        keymap.insert(public_key.clone(), secret_key);
        build_public_descriptor("wsh", public_key)
    };
    let external = build("0")?;
    let internal = build("1")?;

    Ok(KeychainDescriptors {
        external,
        internal,
        keymap,
        fingerprint,
    })
}

/// Generate descriptors from public key (xpub/tpub)
pub fn generate_public_descriptors(
    desc_type: &str,
    key: &str,
    derivation_path: &DerivationPath,
) -> Result<KeychainDescriptors, Error> {
    let xpub: Xpub = key.parse()?;
    let fingerprint = xpub.fingerprint();

    let build_descriptor = |branch: &str| -> Result<Descriptor<DescriptorPublicKey>, Error> {
        let branch_path = DerivationPath::from_str(branch)?;
        let desc_xpub = DescriptorXKey {
            origin: Some((fingerprint, derivation_path.clone())),
            xkey: xpub,
            derivation_path: branch_path,
            wildcard: Wildcard::Unhardened,
        };
        let desc_pub = DescriptorPublicKey::XPub(desc_xpub);
        build_public_descriptor(desc_type, desc_pub)
    };

    Ok(KeychainDescriptors {
        external: build_descriptor("0")?,
        internal: build_descriptor("1")?,
        keymap: KeyMap::new(),
        fingerprint,
    })
}

/// Build a descriptor from a public key
pub fn build_public_descriptor(
    desc_type: &str,
    key: DescriptorPublicKey,
) -> Result<Descriptor<DescriptorPublicKey>, Error> {
    match desc_type.to_lowercase().as_str() {
        "pkh" => Descriptor::new_pkh(key).map_err(Error::from),
        "wpkh" => Descriptor::new_wpkh(key).map_err(Error::from),
        "sh" => Descriptor::new_sh_wpkh(key).map_err(Error::from),
        "wsh" => {
            let pk_k = Miniscript::from_ast(Terminal::PkK(key)).map_err(Error::from)?;
            let pk_ms: Miniscript<DescriptorPublicKey, Segwitv0> =
                Miniscript::from_ast(Terminal::Check(Arc::new(pk_k))).map_err(Error::from)?;
            Descriptor::new_wsh(pk_ms).map_err(Error::from)
        }
        "tr" => Descriptor::new_tr(key, None).map_err(Error::from),
        _ => Err(Error::Generic(format!(
            "Unsupported descriptor type: {desc_type}"
        ))),
    }
}

/// Generate new mnemonic and descriptors
pub fn generate_descriptor_with_mnemonic(
    network: NetworkKind,
    desc_type: &str,
) -> Result<(Mnemonic, KeychainDescriptors), Error> {
    let mnemonic: GeneratedKey<Mnemonic, Segwitv0> =
        Mnemonic::generate((WordCount::Words12, Language::English)).map_err(Error::BIP39Error)?;

    let seed = mnemonic.to_seed("");
    let xprv = Xpriv::new_master(network, &seed)?;

    let descriptors = generate_descriptors(desc_type, &xprv.to_string(), network)?;
    Ok((mnemonic.into_key(), descriptors))
}

/// Generate descriptors from existing mnemonic
pub fn generate_descriptor_from_mnemonic(
    mnemonic_str: &str,
    network: NetworkKind,
    desc_type: &str,
) -> Result<KeychainDescriptors, Error> {
    let mnemonic = Mnemonic::parse_in(Language::English, mnemonic_str)?;
    let seed = mnemonic.to_seed("");
    let xprv = Xpriv::new_master(network, &seed)?;

    generate_descriptors(desc_type, &xprv.to_string(), network)
}

/// Returns the number of derivation paths in `descriptor`.
///
/// Errors if the descriptor is unparseable or its keys don't match `network`.
fn descriptor_path_count(descriptor: &str, network: Network) -> Result<usize, Error> {
    let secp = Secp256k1::new();
    let (descriptor, _) = descriptor.into_wallet_descriptor(&secp, network.into())?;
    Ok(descriptor.into_single_descriptors()?.len())
}

/// Validates the external/internal descriptor pair, returning `true` if `ext_descriptor` is a
/// supported two-path BIP-389 multipath descriptor.
///
/// Errors if either descriptor is unparseable or doesn't match `network`, if `ext_descriptor` is
/// a multipath descriptor with a number of paths other than two (only external/internal two-path
/// multipath is supported), if a multipath `ext_descriptor` is paired with a separate
/// `int_descriptor`, or if `int_descriptor` is itself a multipath descriptor.
pub fn validate_descriptor_pair(
    ext_descriptor: &str,
    int_descriptor: Option<&str>,
    network: Network,
) -> Result<bool, Error> {
    let ext_paths = descriptor_path_count(ext_descriptor, network)?;
    if ext_paths > 2 {
        return Err(Error::Generic(format!(
            "Unsupported multipath descriptor: expected exactly 2 paths (external/internal), found {ext_paths}."
        )));
    }
    let ext_is_multipath = ext_paths == 2;

    if let Some(int_descriptor) = int_descriptor {
        if ext_is_multipath {
            return Err(Error::AmbiguousDescriptors);
        }
        if descriptor_path_count(int_descriptor, network)? > 1 {
            return Err(Error::MultipathInternalDescriptor);
        }
    }

    Ok(ext_is_multipath)
}

#[cfg(feature = "compiler")]
const NUMS_UNSPENDABLE_KEY_HEX: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// Script types the compiled policy can be embedded in.
#[cfg(feature = "compiler")]
#[derive(Clone, Copy, ValueEnum, Debug, Eq, PartialEq)]
pub enum CompileScriptType {
    Sh,
    Wsh,
    ShWsh,
    Tr,
}

/// Rejects keys that parse fine on their own but aren't valid for `Ctx` (e.g. an
/// x-only key under `Segwitv0`), which miniscript's compiler otherwise turns into
/// a panic instead of an error. A no-op for `Pk = String`, since `String` never
/// reports itself as uncompressed or x-only.
#[cfg(feature = "compiler")]
fn check_policy_keys<Pk: MiniscriptKey, Ctx: ScriptContext>(
    policy: &Concrete<Pk>,
) -> Result<(), Error> {
    let mut key_error = None;
    policy.for_each_key(|pk| match Ctx::check_pk(pk) {
        Ok(()) => true,
        Err(e) => {
            key_error = Some(e);
            false
        }
    });

    match key_error {
        Some(e) => Err(Error::Generic(format!("Invalid policy: {e}"))),
        None => Ok(()),
    }
}

/// Parses `policy_str` as `Pk` and compiles it for `script_type`. Returns the
/// descriptor string and, for `tr`, the random tweak `r` used to derive the
/// unspendable internal key so the caller can verify it.
#[cfg(feature = "compiler")]
pub fn compile_policy<Pk: FromStrKey>(
    policy_str: &str,
    script_type: CompileScriptType,
) -> Result<(String, Option<String>), Error> {
    let policy: Concrete<Pk> = Concrete::from_str(policy_str)
        .map_err(|e| Error::Generic(format!("Invalid policy: {e}")))?;

    let mut r = None;

    // Compile per branch, not once up front: the contexts have different script
    // limits, and the narrowest one would reject policies valid for the requested type.
    let descriptor = match script_type {
        CompileScriptType::Sh => {
            check_policy_keys::<Pk, Legacy>(&policy)?;
            Descriptor::new_sh(policy.compile()?)
        }
        CompileScriptType::Wsh => {
            check_policy_keys::<Pk, Segwitv0>(&policy)?;
            Descriptor::new_wsh(policy.compile()?)
        }
        CompileScriptType::ShWsh => {
            check_policy_keys::<Pk, Segwitv0>(&policy)?;
            Descriptor::new_sh_wsh(policy.compile()?)
        }
        CompileScriptType::Tr => {
            check_policy_keys::<Pk, Tap>(&policy)?;
            // Use a randomized unspendable internal key (H + rG) instead of a fixed NUMS
            // point. This improves privacy by preventing observers from determining whether
            // key-path spending is disabled. `r` is returned so the user can verify the key
            // is derived from the NUMS point. See BIP-341.
            let secp = Secp256k1::new();
            let r_secret = SecretKey::new(&mut rand::thread_rng());
            r = Some(r_secret.display_secret().to_string());

            let nums_key = XOnlyPublicKey::from_str(NUMS_UNSPENDABLE_KEY_HEX)
                .map_err(|e| Error::Generic(format!("Invalid NUMS key: {e}")))?;
            let nums_point = PublicKey::from_x_only_public_key(nums_key, Parity::Even);

            let internal_key_point = nums_point
                .add_exp_tweak(&secp, &Scalar::from(r_secret))
                .map_err(|e| Error::Generic(format!("Failed to tweak NUMS key: {e}")))?;
            let (xonly_internal_key, _) = internal_key_point.x_only_public_key();

            let tree = TapTree::Leaf(Arc::new(policy.compile()?));
            let internal_key = Pk::from_str(&xonly_internal_key.to_string())
                .map_err(|e| Error::Generic(format!("Failed to parse internal key: {e}")))?;
            Descriptor::new_tr(internal_key, Some(tree))
        }
    }?;

    Ok((descriptor.to_string(), r))
}
/// Strip a trailing descriptor checksum.
#[cfg(feature = "hwi")]
pub(crate) fn strip_checksum(descriptor: &str) -> &str {
    descriptor.split('#').next().unwrap_or(descriptor)
}

/// Returns `true` if `descriptor` is a BIP-389 multipath descriptor (more than
/// one derivation path).
///
/// Errors if the descriptor is unparseable or its keys don't match `network`.
#[cfg(feature = "hwi")]
pub fn is_multipath_descriptor(descriptor: &str, network: Network) -> Result<bool, Error> {
    Ok(descriptor_path_count(descriptor, network)? > 1)
}

/// Single-sig descriptor script types.
#[cfg(feature = "hwi")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SingleSigScriptType {
    Wpkh,
    Tr,
    ShWpkh,
    Pkh,
}

#[cfg(feature = "hwi")]
impl SingleSigScriptType {
    /// The BIP-43 purpose index for this type.
    pub fn purpose(self) -> u32 {
        match self {
            Self::Pkh => 44,
            Self::ShWpkh => 49,
            Self::Wpkh => 84,
            Self::Tr => 86,
        }
    }

    /// Map a BIP-43 purpose index back to a type.
    fn from_purpose(purpose: u32) -> Option<Self> {
        match purpose {
            44 => Some(Self::Pkh),
            49 => Some(Self::ShWpkh),
            84 => Some(Self::Wpkh),
            86 => Some(Self::Tr),
            _ => None,
        }
    }

    /// Infer the type from a derivation path's purpose (BIP-43). The purpose
    /// level must be hardened, so an unhardened path returns `None`.
    pub fn from_derivation_path(path: &DerivationPath) -> Option<Self> {
        let &ChildNumber::Hardened { index: purpose } = path.into_iter().next()? else {
            return None;
        };
        Self::from_purpose(purpose)
    }

    /// The `--type` / descriptor name for this type.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wpkh => "wpkh",
            Self::Tr => "tr",
            Self::ShWpkh => "sh-wpkh",
            Self::Pkh => "pkh",
        }
    }

    /// Build a checksummed single-sig descriptor from a key expression for the
    /// given keychain branch (0 = external, 1 = internal).
    pub fn descriptor(self, key_expr: &str, branch: u32) -> Result<String, Error> {
        let raw = match self {
            Self::Wpkh => format!("wpkh({key_expr}/{branch}/*)"),
            Self::Tr => format!("tr({key_expr}/{branch}/*)"),
            Self::ShWpkh => format!("sh(wpkh({key_expr}/{branch}/*))"),
            Self::Pkh => format!("pkh({key_expr}/{branch}/*)"),
        };
        let descriptor = Descriptor::<DescriptorPublicKey>::from_str(&raw)
            .map_err(|e| Error::Generic(format!("Failed to build descriptor: {e}")))?;
        Ok(descriptor.to_string())
    }
}

#[cfg(test)]
mod multipath_tests {
    use super::*;

    const MULTIPATH: &str = "wpkh([9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)";
    const SINGLE: &str = "wpkh([07234a14/84'/1'/0']tpubDCSgT6PaVLQH9h2TAxKryhvkEurUBcYRJc9dhTcMDyahhWiMWfEWvQQX89yaw7w7XU8bcVujoALfxq59VkFATri3Cxm5mkp9kfHfRFDckEh/0/*)#429nsxmg";

    #[test]
    fn rejects_multipath_with_internal_descriptor() {
        assert!(matches!(
            validate_descriptor_pair(MULTIPATH, Some(SINGLE), Network::Testnet),
            Err(Error::AmbiguousDescriptors)
        ));
    }

    #[test]
    fn accepts_single_path_with_internal_descriptor() {
        assert!(!validate_descriptor_pair(SINGLE, Some(SINGLE), Network::Testnet).unwrap());
    }
    #[cfg(feature = "hwi")]
    #[test]
    fn detects_multipath_descriptor() {
        assert!(is_multipath_descriptor(MULTIPATH, Network::Testnet).unwrap());
        assert!(!is_multipath_descriptor(SINGLE, Network::Testnet).unwrap());
    }

    #[cfg(feature = "hwi")]
    #[test]
    fn strips_trailing_checksum() {
        assert_eq!(strip_checksum(SINGLE), SINGLE.split('#').next().unwrap());
        assert!(!strip_checksum(SINGLE).contains('#'));
        assert_eq!(strip_checksum(MULTIPATH), MULTIPATH);
    }

    #[cfg(feature = "hwi")]
    #[test]
    fn infers_script_type_from_purpose() {
        let p = |s: &str| DerivationPath::from_str(s).unwrap();
        type T = SingleSigScriptType;
        assert_eq!(T::from_derivation_path(&p("m/44'/1'/0'")), Some(T::Pkh));
        assert_eq!(T::from_derivation_path(&p("m/49'/1'/0'")), Some(T::ShWpkh));
        assert_eq!(T::from_derivation_path(&p("m/84'/1'/0'")), Some(T::Wpkh));
        assert_eq!(T::from_derivation_path(&p("m/86h/0h/0h")), Some(T::Tr));
        assert_eq!(T::from_derivation_path(&p("m/48'/1'/0'/2'")), None);
        // BIP-43: an unhardened purpose is not a standard path.
        assert_eq!(T::from_derivation_path(&p("m/84/1/0")), None);
    }
}

#[cfg(test)]
mod generate_tests {
    use super::*;

    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn script_prefix(desc: &Descriptor<DescriptorPublicKey>) -> String {
        desc.to_string().split('(').next().unwrap().to_string()
    }

    #[test]
    fn mnemonic_wsh_generates_wsh_descriptors() {
        let d = generate_descriptor_from_mnemonic(MNEMONIC, NetworkKind::Test, "wsh").unwrap();
        assert_eq!(script_prefix(&d.external), "wsh");
        assert_eq!(script_prefix(&d.internal), "wsh");
        assert!(d.external.to_string().contains("/84'/1'/0']"));
        assert!(d.external.to_string().contains("/0/*"));
        assert!(d.internal.to_string().contains("/1/*"));
    }

    #[test]
    fn mnemonic_wsh_keymap_holds_both_secret_keys() {
        let d = generate_descriptor_from_mnemonic(MNEMONIC, NetworkKind::Test, "wsh").unwrap();
        assert_eq!(d.keymap.len(), 2);
    }

    #[test]
    fn mnemonic_wpkh_still_generates_wpkh_descriptors() {
        let d = generate_descriptor_from_mnemonic(MNEMONIC, NetworkKind::Test, "wpkh").unwrap();
        assert_eq!(script_prefix(&d.external), "wpkh");
        assert_eq!(script_prefix(&d.internal), "wpkh");
    }

    #[test]
    fn wsh_private_matches_wsh_public_for_the_same_account() {
        let secp = Secp256k1::new();
        let mnemonic = Mnemonic::parse_in(Language::English, MNEMONIC).unwrap();
        let xprv = Xpriv::new_master(NetworkKind::Test, &mnemonic.to_seed("")).unwrap();
        let path = DerivationPath::from_str("m/84h/1h/0h").unwrap();
        let account_xpub = Xpub::from_priv(&secp, &xprv.derive_priv(&secp, &path).unwrap());

        let private = generate_descriptors("wsh", &xprv.to_string(), NetworkKind::Test).unwrap();
        let public = generate_public_descriptors("wsh", &account_xpub.to_string(), &path).unwrap();

        // The public flow labels the origin with the account key's own fingerprint, so only
        // compare the part after the origin fingerprint and before the checksum.
        let tail = |d: &Descriptor<DescriptorPublicKey>| {
            let s = d.to_string();
            let start = s.find('/').unwrap();
            let end = s.find('#').unwrap();
            s[start..end].to_string()
        };
        assert_eq!(tail(&private.external), tail(&public.external));
        assert_eq!(tail(&private.internal), tail(&public.internal));
    }

    #[test]
    fn wsh_descriptors_round_trip_through_the_parser() {
        let d = generate_descriptor_from_mnemonic(MNEMONIC, NetworkKind::Test, "wsh").unwrap();
        let s = d.external.to_string();
        assert!(Descriptor::<DescriptorPublicKey>::from_str(&s).is_ok());
    }

    #[test]
    fn generated_mnemonic_with_wsh_is_wsh() {
        let (_, d) = generate_descriptor_with_mnemonic(NetworkKind::Test, "wsh").unwrap();
        assert_eq!(script_prefix(&d.external), "wsh");
    }
}
