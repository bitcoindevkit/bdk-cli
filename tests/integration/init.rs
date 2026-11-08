use crate::common::BdkCli;
use predicates::prelude::*;
use tempfile::TempDir;
// --- KEY COMMAND TESTS ---
mod test_key {
    use super::*;
    use serde_json::Value;

    #[test]
    fn test_cli_key_generate() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.key_cmd(&["generate"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"xprv\":"))
            .stdout(predicate::str::contains("\"mnemonic\":"))
            .stdout(predicate::str::contains("\"fingerprint\":"));
    }

    #[test]
    fn test_cli_key_generate_word_counts() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        for word_count in [12, 24] {
            let output = cli
                .key_cmd(&["generate", "--word_count", &word_count.to_string()])
                .output()
                .expect("Failed to execute generate command");
            assert!(output.status.success(), "Generate command failed");

            let json: Value = serde_json::from_slice(&output.stdout).expect("Invalid JSON");
            let mnemonic = json["mnemonic"].as_str().expect("Missing mnemonic");
            assert_eq!(mnemonic.split_whitespace().count(), word_count);
        }
    }

    #[test]
    fn test_cli_key_generate_rejects_invalid_word_count() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        for word_count in ["0", "13", "15", "18", "21", "999"] {
            cli.key_cmd(&["generate", "--word_count", word_count])
                .assert()
                .failure()
                .stderr(predicate::str::contains("possible values"));
        }
    }

    #[test]
    fn test_cli_key_derive() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let generate_output = cli
            .key_cmd(&["generate"])
            .output()
            .expect("Failed to execute generate command");
        assert!(generate_output.status.success(), "Generate command failed");

        let generate_json: Value =
            serde_json::from_slice(&generate_output.stdout).expect("Invalid JSON");
        let xprv = generate_json["xprv"].as_str().expect("Missing XPRV");

        let mut cmd = cli.key_cmd(&[
            "derive",
            "--xprv",
            xprv,
            "--derivation_path",
            "m/84'/1'/0'/0",
        ]);

        cmd.assert()
            .success()
            .stdout(predicate::str::contains("\"xprv\":"))
            .stdout(predicate::str::contains("\"xpub\":"));
    }

    #[test]
    fn test_cli_key_restore() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        // Execute the command and capture the output
        let generate_cmd = cli
            .key_cmd(&["generate"])
            .output()
            .expect("Failed to execute generate command");
        assert!(generate_cmd.status.success(), "Generate command failed");

        // Parse the JSON to extract the mnemonic
        let generate_json: Value =
            serde_json::from_slice(&generate_cmd.stdout).expect("Failed to parse JSON");

        let mnemonic = generate_json["mnemonic"]
            .as_str()
            .expect("Mnemonic missing");
        let xprv = generate_json["xprv"].as_str().expect("XPRV missing");
        let finger_print = generate_json["fingerprint"]
            .as_str()
            .expect("Fingerprint missing");

        // Restore using the mnemonic
        let output_restore = cli
            .key_cmd(&["restore", "--mnemonic", mnemonic])
            .output()
            .expect("Failed to execute restore command");
        assert!(output_restore.status.success(), "Restore command failed");

        // Parse the JSON from the restore command
        let restore_json: Value =
            serde_json::from_slice(&output_restore.stdout).expect("Failed to parse JSON");

        let restored_xprv = restore_json["xprv"]
            .as_str()
            .expect("Restored XPRV missing");
        let restored_fingerprint = restore_json["fingerprint"]
            .as_str()
            .expect("Restored fingerprint missing");

        // Assert that the restored data exactly matches the generated data
        assert_eq!(
            xprv, restored_xprv,
            "The restored XPRV does not match the generated XPRV!"
        );

        assert_eq!(
            finger_print, restored_fingerprint,
            "The restored fingerprint does not match the generated fingerprint!"
        );
    }

    #[test]
    fn test_cli_key_restore_with_passphrase() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let generate_cmd = cli
            .key_cmd(&["generate", "--passphrase", "foo"])
            .output()
            .expect("Failed to execute generate command");
        assert!(generate_cmd.status.success(), "Generate command failed");
        let generate_json: Value =
            serde_json::from_slice(&generate_cmd.stdout).expect("Failed to parse JSON");
        let mnemonic = generate_json["mnemonic"].as_str().unwrap();

        // Restoring with the same passphrase must give back the same key
        let restore_cmd = cli
            .key_cmd(&["restore", "--mnemonic", mnemonic, "--passphrase", "foo"])
            .output()
            .expect("Failed to execute restore command");
        assert!(restore_cmd.status.success(), "Restore command failed");
        let restore_json: Value =
            serde_json::from_slice(&restore_cmd.stdout).expect("Failed to parse JSON");
        assert_eq!(generate_json["xprv"], restore_json["xprv"]);
        assert_eq!(generate_json["fingerprint"], restore_json["fingerprint"]);

        // Restoring without the passphrase must give a different key
        let no_passphrase_cmd = cli
            .key_cmd(&["restore", "--mnemonic", mnemonic])
            .env_remove("PASSPHRASE")
            .output()
            .expect("Failed to execute restore command");
        assert!(no_passphrase_cmd.status.success(), "Restore command failed");
        let no_passphrase_json: Value =
            serde_json::from_slice(&no_passphrase_cmd.stdout).expect("Failed to parse JSON");
        assert_ne!(generate_json["xprv"], no_passphrase_json["xprv"]);
    }
}

// --- WALLETS COMMAND TESTS ---
mod test_wallets {
    use super::*;

    #[test]
    fn test_list_wallets_empty() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let mut cmd = cli.build_base_cmd();
        cmd.arg("wallets").arg("list");

        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("No wallets configured yet."));
    }

    #[test]
    fn test_mainnet_warning_shown_by_default() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("bitcoin", Some(temp_dir.path().to_path_buf()));

        cli.cmd("wallets", &["list"])
            .env_remove("RUST_LOG")
            .assert()
            .stderr(predicate::str::contains(
                "not currently recommended for use on Bitcoin mainnet",
            ));
    }

    #[test]
    fn test_mainnet_warning_hidden_with_rust_log_error() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("bitcoin", Some(temp_dir.path().to_path_buf()));

        cli.cmd("wallets", &["list"])
            .env("RUST_LOG", "error")
            .assert()
            .stderr(predicate::str::contains("not currently recommended").not());
    }

    #[cfg(feature = "rpc")]
    #[test]
    fn test_list_wallets_with_entries() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        for wallet_name in ["wallet_one", "wallet_two"] {
            let desc = cli
                .cmd("descriptor", &["--type", "tr"])
                .output()
                .expect("Command to generate descriptors failed");
            let desc_values: serde_json::Value = serde_json::from_slice(&desc.stdout).unwrap();
            let pub_desc = &desc_values["public_descriptors"];
            let ext_desc = pub_desc["external"].as_str().unwrap();
            let int_desc = pub_desc["internal"].as_str().unwrap();

            cli.build_base_cmd()
                .arg("wallet")
                .args(["--wallet", wallet_name])
                .arg("config")
                .args(["--ext-descriptor", ext_desc])
                .args(["--int-descriptor", int_desc])
                .args(["--client-type", "rpc"])
                .args(["--database-type", "sqlite"])
                .args(["--url", "http://localhost:18443"])
                .assert()
                .success();
        }

        cli.build_base_cmd()
            .arg("wallets")
            .arg("list")
            .assert()
            .success()
            .stdout(predicate::str::contains("wallet_one"))
            .stdout(predicate::str::contains("wallet_two"));
    }
}

// --- REDB WALLET CONFIGURATION TESTS ---
#[cfg(feature = "redb")]
mod test_redb_wallet_config {
    use super::*;
    use serde_json::Value;

    fn save_wallet(cli: &BdkCli, wallet_name: &str) {
        let descriptor = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");
        assert!(descriptor.status.success());

        let descriptor_json: Value =
            serde_json::from_slice(&descriptor.stdout).expect("Invalid descriptor JSON");
        let public_descriptors = &descriptor_json["public_descriptors"];

        let mut command = cli.build_base_cmd();
        command
            .arg("wallet")
            .arg("--wallet")
            .arg(wallet_name)
            .arg("config")
            .arg("--ext-descriptor")
            .arg(public_descriptors["external"].as_str().unwrap())
            .arg("--int-descriptor")
            .arg(public_descriptors["internal"].as_str().unwrap());

        #[cfg(feature = "rpc")]
        command
            .arg("--client-type")
            .arg("rpc")
            .arg("--url")
            .arg("http://localhost:18443");

        #[cfg(all(not(feature = "rpc"), feature = "esplora"))]
        command
            .arg("--client-type")
            .arg("esplora")
            .arg("--url")
            .arg("http://localhost:3000");

        #[cfg(all(not(feature = "rpc"), not(feature = "esplora"), feature = "electrum"))]
        command
            .arg("--client-type")
            .arg("electrum")
            .arg("--url")
            .arg("tcp://localhost:50001");

        #[cfg(all(
            not(feature = "rpc"),
            not(feature = "esplora"),
            not(feature = "electrum"),
            feature = "cbf"
        ))]
        command.arg("--client-type").arg("cbf");

        command
            .arg("--database-type")
            .arg("redb")
            .assert()
            .success();
    }

    #[test]
    fn test_delete_redb_configs_preserves_shared_database() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let persisted_wallet = "persisted_redb_wallet";
        let unused_wallet = "unused_redb_wallet";
        let config_path = temp_dir.path().join("config.toml");
        let database_path = temp_dir.path().join("wallet.redb");

        save_wallet(&cli, persisted_wallet);
        cli.wallet_cmd(&["--wallet", persisted_wallet, "new_address"])
            .assert()
            .success();
        assert!(database_path.is_file());

        save_wallet(&cli, unused_wallet);
        cli.build_base_cmd()
            .args(["wallets", "delete", unused_wallet])
            .assert()
            .success();

        assert!(config_path.is_file());
        assert!(database_path.is_file());
        cli.build_base_cmd()
            .args(["wallets", "list"])
            .assert()
            .success()
            .stdout(predicate::str::contains(persisted_wallet))
            .stdout(predicate::str::contains(unused_wallet).not());

        cli.build_base_cmd()
            .args(["wallets", "delete", persisted_wallet])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Wallet data exists for configuration 'persisted_redb_wallet'; the saved configuration was not deleted",
            ));

        assert!(config_path.is_file());
        assert!(database_path.is_file());
    }
}

// --- REDB INSPECTION ERROR TESTS ---
#[cfg(all(feature = "sqlite", feature = "redb", feature = "rpc"))]
mod test_redb_inspection_errors {
    use super::*;
    use serde_json::Value;
    use std::fs;

    #[test]
    fn test_delete_reports_shared_redb_inspection_failure() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "sqlite_wallet_with_unreadable_redb";
        let config_path = temp_dir.path().join("config.toml");
        let database_path = temp_dir.path().join("wallet.redb");

        let descriptor = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");
        let descriptor_json: Value =
            serde_json::from_slice(&descriptor.stdout).expect("Invalid descriptor JSON");
        let public_descriptors = &descriptor_json["public_descriptors"];

        cli.build_base_cmd()
            .arg("wallet")
            .arg("--wallet")
            .arg(wallet_name)
            .arg("config")
            .arg("--ext-descriptor")
            .arg(public_descriptors["external"].as_str().unwrap())
            .arg("--int-descriptor")
            .arg(public_descriptors["internal"].as_str().unwrap())
            .arg("--client-type")
            .arg("rpc")
            .arg("--database-type")
            .arg("sqlite")
            .arg("--url")
            .arg("http://localhost:18443")
            .assert()
            .success();

        fs::write(&database_path, b"not a redb database").unwrap();

        cli.build_base_cmd()
            .args(["wallets", "delete", wallet_name])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Failed to inspect shared Redb store while determining whether wallet",
            ));

        assert!(config_path.is_file());
    }
}

// --- SINGLE-BACKEND CROSS-BACKEND MARKER TESTS ---
#[cfg(all(feature = "sqlite", not(feature = "redb")))]
mod test_sqlite_only_cross_backend_marker {
    use super::*;
    use std::fs;

    #[test]
    fn test_delete_rejects_foreign_redb_file_with_sqlite_marker() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "sqlite_only_foreign_redb_data";
        let config_path = temp_dir.path().join("config.toml");
        let redb_path = temp_dir.path().join("wallet.redb");

        fs::write(
            &config_path,
            format!(
                "[wallets.{wallet_name}]\nwallet = \"{wallet_name}\"\nnetwork = \"regtest\"\next_descriptor = \"wpkh(test)\"\nint_descriptor = \"wpkh(test)\"\ndatabase_type = \"sqlite\"\n"
            ),
        )
        .unwrap();
        fs::write(&redb_path, []).unwrap();

        cli.build_base_cmd()
            .args(["wallets", "delete", wallet_name])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Wallet data exists for configuration 'sqlite_only_foreign_redb_data'; the saved configuration was not deleted",
            ));

        assert!(config_path.is_file());
        assert!(redb_path.is_file());
    }
}

#[cfg(all(feature = "redb", not(feature = "sqlite")))]
mod test_redb_only_cross_backend_marker {
    use super::*;
    use std::fs;

    #[test]
    fn test_delete_rejects_foreign_sqlite_file_with_redb_marker() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "redb_only_foreign_sqlite_data";
        let config_path = temp_dir.path().join("config.toml");
        let sqlite_path = temp_dir.path().join(wallet_name).join("wallet.sqlite");

        fs::write(
            &config_path,
            format!(
                "[wallets.{wallet_name}]\nwallet = \"{wallet_name}\"\nnetwork = \"regtest\"\next_descriptor = \"wpkh(test)\"\nint_descriptor = \"wpkh(test)\"\ndatabase_type = \"redb\"\n"
            ),
        )
        .unwrap();
        fs::create_dir_all(sqlite_path.parent().unwrap()).unwrap();
        fs::write(&sqlite_path, []).unwrap();

        cli.build_base_cmd()
            .args(["wallets", "delete", wallet_name])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Wallet data exists for configuration 'redb_only_foreign_sqlite_data'; the saved configuration was not deleted",
            ));

        assert!(config_path.is_file());
        assert!(sqlite_path.is_file());
    }
}

// --- DATABASE-DISABLED WALLET CONFIGURATION TESTS ---
#[cfg(not(any(feature = "sqlite", feature = "redb")))]
mod test_database_disabled_wallet_config {
    use super::*;
    use std::fs;

    fn write_config(datadir: &std::path::Path, wallet_name: &str, database_type: Option<&str>) {
        let database_type = database_type
            .map(|database_type| format!("\ndatabase_type = \"{database_type}\""))
            .unwrap_or_default();

        fs::write(
            datadir.join("config.toml"),
            format!(
                "[wallets.{wallet_name}]\nwallet = \"{wallet_name}\"\nnetwork = \"regtest\"\next_descriptor = \"wpkh(test)\"\nint_descriptor = \"wpkh(test)\"{database_type}\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn test_delete_wallet_config_without_database_support() {
        for (wallet_name, database_type) in [
            ("marker_wallet", Some("sqlite")),
            ("database_free_wallet", None),
        ] {
            let temp_dir = TempDir::new().unwrap();
            let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
            let config_path = temp_dir.path().join("config.toml");

            write_config(temp_dir.path(), wallet_name, database_type);

            let assertion = cli
                .build_base_cmd()
                .args(["wallets", "delete", wallet_name])
                .assert();

            if database_type.is_some() {
                assertion.failure().stderr(predicate::str::contains(
                    "Wallet data exists for configuration",
                ));
                assert!(config_path.is_file());
            } else {
                assertion.success();
                assert!(!config_path.exists());
            }
        }
    }
}

// --- DESCRIPTOR COMMAND TESTS ---
mod test_descriptor {
    use super::*;

    #[test]
    fn test_generate_new_descriptor() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        // Run `bdk-cli descriptor --type tr`
        cli.cmd("descriptor", &["--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"public_descriptors\":"))
            .stdout(predicate::str::contains("\"private_descriptors\":"))
            .stdout(predicate::str::contains("\"mnemonic\":"))
            .stdout(predicate::str::contains("\"fingerprint\":"));
    }
}

// --- COMPILE COMMAND TESTS ---
#[cfg(feature = "compiler")]
mod test_compile {
    use super::*;

    #[test]
    fn test_compile_valid_policy() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(02e5b88fdb71c696e1a473f309a47535b7190e21a22bd25e7fc8bd055db3bba12f)";

        cli.cmd("compile", &[policy, "--type", "wsh"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"descriptor\":"))
            .stdout(predicate::str::contains("wsh("));
    }

    /// A policy can be valid for tr or wsh type and still exceed the limits of the
    /// legacy context, whose 520-byte redeemScript cap does not apply to it.
    ///
    /// Uses placeholder keys (K01, K02, ...) since only the policy's shape, not its
    /// keys, matters for this test - `--placeholders` keeps that shape-only
    /// intent even though real key validation is on by default.
    #[test]
    fn test_compile_policy_beyond_legacy_limits() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let keys = (1..=20)
            .map(|i| format!("pk(K{i:02})"))
            .collect::<Vec<_>>()
            .join(",");
        let policy = format!("thresh(2,{keys})");

        // compile tr
        cli.cmd("compile", &[&policy, "--type", "tr", "--placeholders"])
            .assert()
            .success()
            .stdout(predicate::str::contains("tr("));

        // compile wsh
        cli.cmd("compile", &[&policy, "--type", "wsh", "--placeholders"])
            .assert()
            .success()
            .stdout(predicate::str::contains("wsh("));
    }

    #[test]
    fn test_compile_sh_and_sh_wsh() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(02e5b88fdb71c696e1a473f309a47535b7190e21a22bd25e7fc8bd055db3bba12f)";

        // compile sh
        cli.cmd("compile", &[policy, "--type", "sh"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"descriptor\": \"sh(pk("));

        // compile sh-wsh
        cli.cmd("compile", &[policy, "--type", "sh-wsh"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"descriptor\": \"sh(wsh(pk("));
    }

    #[test]
    fn test_compile_invalid_policy() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.cmd("compile", &["invalid_policy", "--type", "wsh"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Invalid policy"));
    }

    #[test]
    fn test_compile_rejects_placeholder_key_by_default() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.cmd("compile", &["pk(ABC)", "--type", "wsh"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Invalid policy"));
    }

    #[test]
    fn test_compile_rejects_placeholder_hash_by_default() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy =
            "and(pk(02e5b88fdb71c696e1a473f309a47535b7190e21a22bd25e7fc8bd055db3bba12f),sha256(H))";

        cli.cmd("compile", &[policy, "--type", "wsh"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Invalid policy"));
    }

    #[test]
    fn test_compile_allows_placeholder_key_with_flag() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.cmd("compile", &["pk(ABC)", "--type", "wsh", "--placeholders"])
            .assert()
            .success()
            .stdout(predicate::str::contains("wsh(pk(ABC))"));
    }

    #[test]
    fn test_compile_accepts_xpub_key() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)";

        cli.cmd("compile", &[policy, "--type", "wsh"])
            .assert()
            .success()
            .stdout(predicate::str::contains("wsh("));
    }

    /// An x-only key is only valid under `tr`. Compiling it as a real key for
    /// `sh`/`wsh`/`sh-wsh` must return an error. Without the context check,
    /// miniscript's compiler panics when `DescriptorPublicKey` reports an x-only key.
    #[test]
    fn test_compile_rejects_x_only_key_for_non_tr_types() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)";

        for script_type in ["sh", "wsh", "sh-wsh"] {
            cli.cmd("compile", &[policy, "--type", script_type])
                .assert()
                .failure()
                .stderr(predicate::str::contains("Invalid policy"));
        }
    }

    #[test]
    fn test_compile_accepts_x_only_key_for_tr() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0)";

        cli.cmd("compile", &[policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains("tr("));
    }

    /// Mirrors `test_compile_rejects_x_only_key_for_non_tr_types`, for the other
    /// direction: an uncompressed key is only valid for `sh` (Legacy); `wsh`/`sh-wsh`
    /// (Segwitv0) and `tr` (Tap) both reject it. This test covers `tr`.
    #[test]
    fn test_compile_rejects_uncompressed_key_for_tr() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = "pk(04003c3d7e58ed3a9d988b0310928df65943973996a4b2882aee1726bd6046828c4befeaef638ccec55c79ef12b069c8032fed5ccf86c4912d53759ccc2d148c8e)";

        cli.cmd("compile", &[policy, "--type", "tr"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Invalid policy"));
    }

    const KEY_A: &str = "02e5b88fdb71c696e1a473f309a47535b7190e21a22bd25e7fc8bd055db3bba12f";
    const KEY_B: &str = "03a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd";
    const KEY_C: &str = "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357";

    /// A disjunction compiled for `tr` gets one leaf per branch, so only the branch that
    /// is used gets revealed on-chain.
    #[test]
    fn test_compile_tr_splits_or_into_separate_leaves() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("or(pk({KEY_A}),pk({KEY_B}))");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                ",{{pk({KEY_B}),pk({KEY_A})}}"
            )))
            .stdout(predicate::str::contains("or_b").not());
    }

    #[test]
    fn test_compile_tr_splits_one_of_n_threshold_into_separate_leaves() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("thresh(1,pk({KEY_A}),pk({KEY_B}),pk({KEY_C}))");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("pk({KEY_A})")))
            .stdout(predicate::str::contains(format!("pk({KEY_B})")))
            .stdout(predicate::str::contains(format!("pk({KEY_C})")))
            .stdout(predicate::str::contains("multi_a").not());
    }

    /// The internal key is the randomized unspendable key and `r` is returned, never a key
    /// taken from the policy.
    #[test]
    fn test_compile_tr_uses_unspendable_internal_key() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("or(pk({KEY_A}),pk({KEY_B}))");

        let output = cli
            .cmd("compile", &[&policy, "--type", "tr"])
            .output()
            .unwrap();
        assert!(output.status.success());

        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let descriptor = json["descriptor"].as_str().unwrap();
        let internal_key = descriptor
            .strip_prefix("tr(")
            .and_then(|d| d.split(',').next())
            .unwrap();

        // The internal key is a 32-byte x-only key that is none of the policy keys.
        assert_eq!(internal_key.len(), 64);
        assert!(!KEY_A.contains(internal_key) && !KEY_B.contains(internal_key));
        assert_eq!(json["r"].as_str().unwrap().len(), 64);
    }

    /// A single key used to fail under rust-miniscript's `compile_tr`.
    #[test]
    fn test_compile_tr_single_key_policy() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("pk({KEY_A})");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("pk({KEY_A}))")));
    }

    /// A conjunction has a single spending path, so there is nothing to split.
    #[test]
    fn test_compile_tr_keeps_conjunction_in_one_leaf() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("and(pk({KEY_A}),pk({KEY_B}))");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains("and_v("))
            .stdout(predicate::str::contains(",{").not());
    }

    #[test]
    fn test_compile_tr_keeps_k_of_n_threshold_in_one_leaf() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("thresh(2,pk({KEY_A}),pk({KEY_B}),pk({KEY_C}))");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .success()
            .stdout(predicate::str::contains("multi_a(2,"))
            .stdout(predicate::str::contains(",{").not());
    }

    /// Validation runs on the whole policy, not per leaf: a key reused across two
    /// branches is rejected just as it is for the other script types.
    #[test]
    fn test_compile_tr_rejects_key_reused_across_branches() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("or(pk({KEY_A}),and(pk({KEY_A}),pk({KEY_B})))");

        for script_type in ["tr", "wsh"] {
            cli.cmd("compile", &[&policy, "--type", script_type])
                .assert()
                .failure()
                .stderr(predicate::str::contains("duplicate keys"));
        }
    }

    /// A policy that is safe but has no non-malleable compilation is rejected for `tr`
    /// just as it is for `wsh`.
    #[test]
    fn test_compile_tr_rejects_malleable_policy() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("and(pk({KEY_A}),thresh(1,older(10),older(20)))");

        for script_type in ["tr", "wsh"] {
            cli.cmd("compile", &[&policy, "--type", script_type])
                .assert()
                .failure()
                .stderr(predicate::str::contains("non-malleable compilation"));
        }
    }

    #[test]
    fn test_compile_tr_rejects_unsafe_branch() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        let policy = format!("or(pk({KEY_A}),older(10))");

        cli.cmd("compile", &[&policy, "--type", "tr"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("not safe"));
    }

    /// Uses placeholder keys, since only the number of branches matters here.
    fn one_of_n_policy(n: usize) -> String {
        let keys: Vec<String> = (1..=n).map(|i| format!("pk(K{i:04})")).collect();
        format!("thresh(1,{})", keys.join(","))
    }

    #[test]
    fn test_compile_tr_accepts_the_maximum_number_of_leaves() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.cmd(
            "compile",
            &[&one_of_n_policy(1024), "--type", "tr", "--placeholders"],
        )
        .assert()
        .success();
    }

    #[test]
    fn test_compile_tr_rejects_more_than_the_maximum_number_of_leaves() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(temp_dir.path().to_path_buf()));

        cli.cmd(
            "compile",
            &[&one_of_n_policy(1025), "--type", "tr", "--placeholders"],
        )
        .assert()
        .failure()
        .stderr(predicate::str::contains("taproot leaves"));
    }
}

// --- CONFIG COMMAND TESTS ---
#[cfg(any(feature = "rpc", feature = "sqlite"))]
mod test_config {
    use super::*;
    use serde_json::Value;
    use std::fs;

    fn save_wallet(cli: &BdkCli, wallet_name: &str) {
        let desc = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");

        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");

        let pub_desc = &desc_values["public_descriptors"];

        let mut command = cli.build_base_cmd();
        command
            .arg("wallet")
            .arg("--wallet")
            .arg(wallet_name)
            .arg("config")
            .arg("--ext-descriptor")
            .arg(pub_desc["external"].as_str().unwrap())
            .arg("--int-descriptor")
            .arg(pub_desc["internal"].as_str().unwrap());

        #[cfg(feature = "rpc")]
        command
            .arg("--client-type")
            .arg("rpc")
            .arg("--url")
            .arg("http://localhost:18443");

        command
            .arg("--database-type")
            .arg("sqlite")
            .assert()
            .success();
    }

    #[cfg(feature = "rpc")]
    #[test]
    fn test_save_and_read_wallet_config() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));

        let desc = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");

        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");

        let pub_desc = &desc_values["public_descriptors"];

        let ext_desc = pub_desc["external"].as_str().unwrap();
        let int_desc = pub_desc["internal"].as_str().unwrap();
        let wallet_name = "test_config_wallet";
        let client_type = "rpc";
        let db = "sqlite";
        let url = "http://localhost:18443";

        let mut cmd_init = cli.build_base_cmd();
        cmd_init
            .arg("wallet")
            .args(["--wallet", wallet_name])
            .arg("config")
            .args(["--ext-descriptor", ext_desc])
            .args(["--int-descriptor", int_desc])
            .args(["--client-type", client_type])
            .args(["--database-type", db])
            .args(["--url", url]);

        cmd_init.assert().success();

        // verify saved config
        let mut cmd = cli.build_base_cmd();
        cmd.arg("wallets").arg("list");

        let output = cmd.output().expect("Failed to execute wallets command");

        assert!(
            output.status.success(),
            "The wallets command failed to execute"
        );

        let json_output: Value =
            serde_json::from_slice(&output.stdout).expect("CLI did not output valid JSON");

        let config = &json_output[wallet_name];

        assert!(
            !config.is_null(),
            "The wallet {wallet_name} was not found in the root JSON object"
        );

        assert_eq!(config["network"].as_str().unwrap(), "regtest");
        assert_eq!(config["database_type"].as_str().unwrap(), db);
        assert_eq!(config["client_type"].as_str().unwrap(), client_type);
        assert_eq!(config["server_url"].as_str().unwrap(), url);
        assert_eq!(config["ext_descriptor"].as_str().unwrap(), ext_desc);
        assert_eq!(config["int_descriptor"].as_str().unwrap(), int_desc);
    }

    #[cfg(all(unix, feature = "rpc"))]
    #[test]
    fn test_config_with_private_keys_is_unreadable_by_other_users() {
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));

        let desc = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");
        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");
        let priv_desc = &desc_values["private_descriptors"];

        cli.build_base_cmd()
            .arg("wallet")
            .args(["--wallet", "secret_wallet"])
            .arg("config")
            .arg("--ext-descriptor")
            .arg(priv_desc["external"].as_str().unwrap())
            .arg("--int-descriptor")
            .arg(priv_desc["internal"].as_str().unwrap())
            .args(["--client-type", "rpc"])
            .args(["--database-type", "sqlite"])
            .args(["--url", "http://localhost:18443"])
            .assert()
            .success()
            .stderr(predicate::str::contains("PRIVATE KEYS"));

        let mode = std::fs::metadata(temp_dir.path().join("config.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "config.toml holds a private descriptor and must not be readable by other users"
        );
    }

    #[test]
    fn test_delete_wallet_config() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let remove_wallet_name = "test_delete_wallet";
        let keep_wallet_name = "test_keep_wallet";

        save_wallet(&cli, remove_wallet_name);
        save_wallet(&cli, keep_wallet_name);

        // Delete one config: the output is a confirmation message
        let output = cli
            .build_base_cmd()
            .arg("wallets")
            .arg("delete")
            .arg(remove_wallet_name)
            .output()
            .expect("Failed to execute wallets delete command");
        assert!(output.status.success(), "wallets delete failed");

        let json: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            json["message"].as_str().unwrap(),
            "Wallet configuration 'test_delete_wallet' deleted successfully"
        );

        // Re-listing no longer contains the deleted wallet
        let output = cli
            .build_base_cmd()
            .arg("wallets")
            .arg("list")
            .output()
            .expect("Failed to execute wallets list command");

        let list: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(list.get(remove_wallet_name).is_none());
        assert!(list.get(keep_wallet_name).is_some());
    }

    #[test]
    fn test_delete_unknown_wallet_config() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        save_wallet(&cli, "existing_wallet");

        cli.build_base_cmd()
            .arg("wallets")
            .arg("delete")
            .arg("ghost_wallet")
            .assert()
            .failure()
            .stderr(predicate::str::contains("not found in config"));
    }

    #[test]
    fn test_delete_last_wallet_config() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let config_path = temp_dir.path().join("config.toml");

        save_wallet(&cli, "last_wallet");
        assert!(config_path.exists());

        cli.build_base_cmd()
            .arg("wallets")
            .arg("delete")
            .arg("last_wallet")
            .assert()
            .success();

        assert!(!config_path.exists());

        cli.build_base_cmd()
            .arg("wallets")
            .arg("list")
            .assert()
            .failure()
            .stderr(predicate::str::contains("No wallets configured yet."));
    }

    #[test]
    fn test_delete_wallet_config_with_persisted_data_fails() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "persisted_wallet";

        save_wallet(&cli, wallet_name);

        let config_path = temp_dir.path().join("config.toml");
        let database_path = temp_dir.path().join(wallet_name).join("wallet.sqlite");

        assert!(config_path.is_file());
        assert!(
            !database_path.exists(),
            "saving a configuration alone should not create wallet data"
        );

        cli.wallet_cmd(&["--wallet", wallet_name, "new_address"])
            .assert()
            .success();

        assert!(
            database_path.is_file(),
            "new_address should initialize the wallet database"
        );

        cli.build_base_cmd()
            .arg("wallets")
            .arg("delete")
            .arg(wallet_name)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Wallet data exists for configuration 'persisted_wallet'",
            ));

        assert!(
            config_path.is_file(),
            "failed deletion should preserve config.toml"
        );

        assert!(
            database_path.is_file(),
            "failed deletion should preserve wallet data"
        );

        cli.build_base_cmd()
            .arg("wallets")
            .arg("list")
            .assert()
            .success()
            .stdout(predicate::str::contains(wallet_name));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn test_delete_preserves_fields_unknown_to_current_build() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let config_path = temp_dir.path().join("config.toml");

        fs::write(
            &config_path,
            r#"[wallets.remove_wallet]
wallet = "remove_wallet"
network = "regtest"
ext_descriptor = "wpkh(test)"
int_descriptor = "wpkh(test)"
database_type = "sqlite"

[wallets.preserved_wallet]
wallet = "preserved_wallet"
network = "regtest"
ext_descriptor = "wpkh(test)"
int_descriptor = "wpkh(test)"
database_type = "sqlite"
client_type = "rpc"
server_url = "http://localhost:18443"
rpc_user = "preserved-user"
rpc_password = "preserved-password"
"#,
        )
        .unwrap();

        cli.build_base_cmd()
            .args(["wallets", "delete", "remove_wallet"])
            .assert()
            .success();

        let raw_config: toml::Table =
            toml::from_str(&fs::read_to_string(&config_path).unwrap()).unwrap();
        let preserved = raw_config["wallets"]["preserved_wallet"]
            .as_table()
            .unwrap();
        assert_eq!(preserved["client_type"].as_str(), Some("rpc"));
        assert_eq!(
            preserved["server_url"].as_str(),
            Some("http://localhost:18443")
        );
        assert_eq!(preserved["rpc_user"].as_str(), Some("preserved-user"));
        assert_eq!(
            preserved["rpc_password"].as_str(),
            Some("preserved-password")
        );
    }

    #[test]
    fn test_config_force_rejects_network_change() {
        let temp_dir = TempDir::new().unwrap();
        let regtest = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let signet = BdkCli::new("signet", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "network_wallet";
        let config_path = temp_dir.path().join("config.toml");

        save_wallet(&regtest, wallet_name);
        let before = fs::read_to_string(&config_path).unwrap();

        let desc = signet
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");
        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");
        let pub_desc = &desc_values["public_descriptors"];

        let mut command = signet.build_base_cmd();
        command
            .arg("wallet")
            .args(["--wallet", wallet_name])
            .arg("config")
            .arg("--force")
            .args(["--ext-descriptor", pub_desc["external"].as_str().unwrap()])
            .args(["--int-descriptor", pub_desc["internal"].as_str().unwrap()])
            .args(["--database-type", "sqlite"]);

        #[cfg(feature = "rpc")]
        command.args(["--client-type", "rpc", "--url", "http://localhost:18443"]);

        command
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "Wallet 'network_wallet' is configured for network 'regtest', and --force cannot change it to 'signet'",
            ));

        let after = fs::read_to_string(&config_path).unwrap();
        assert_eq!(
            before, after,
            "rejected --force must not change config.toml"
        );
    }

    #[test]
    fn test_config_force_same_network_updates_settings() {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp_dir.path().to_path_buf()));
        let wallet_name = "network_wallet";
        let config_path = temp_dir.path().join("config.toml");

        save_wallet(&cli, wallet_name);
        let before = fs::read_to_string(&config_path).unwrap();

        let desc = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");
        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");
        let pub_desc = &desc_values["public_descriptors"];

        let mut command = cli.build_base_cmd();
        command
            .arg("wallet")
            .args(["--wallet", wallet_name])
            .arg("config")
            .arg("--force")
            .args(["--ext-descriptor", pub_desc["external"].as_str().unwrap()])
            .args(["--int-descriptor", pub_desc["internal"].as_str().unwrap()])
            .args(["--database-type", "sqlite"]);

        #[cfg(feature = "rpc")]
        command.args(["--client-type", "rpc", "--url", "http://localhost:18443"]);

        command.assert().success();

        let after = fs::read_to_string(&config_path).unwrap();
        assert_ne!(before, after, "--force should save the new descriptors");
        assert!(after.contains("network = \"regtest\""));
    }
}

//  SILENT PAYMENTS
#[cfg(feature = "silent-payments")]
mod test_silent_payments {
    use super::*;

    const SCAN: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const SPEND: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

    #[test]
    fn test_silent_payment_code_network_hrp() {
        BdkCli::new("regtest", None)
            .cmd(
                "silent_payment_code",
                &["--scan_key", SCAN, "--spend_key", SPEND],
            )
            .assert()
            .success()
            .stdout(predicate::str::contains("sprt1"));

        BdkCli::new("testnet", None)
            .cmd(
                "silent_payment_code",
                &["--scan_key", SCAN, "--spend_key", SPEND],
            )
            .assert()
            .success()
            .stdout(predicate::str::contains("tsp1"));
    }

    #[test]
    fn test_silent_payment_code_rejects_invalid_pubkey() {
        BdkCli::new("regtest", None)
            .cmd(
                "silent_payment_code",
                &["--scan_key", "deadbeef", "--spend_key", SPEND],
            )
            .assert()
            .failure()
            .stderr(predicate::str::contains("malformed public key"));
    }
}
