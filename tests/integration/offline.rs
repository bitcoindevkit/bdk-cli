#[cfg(feature = "rpc")]
mod test_offline {
    use crate::common::BdkCli;
    use assert_cmd::Command;
    use predicates::prelude::*;
    use serde_json::Value;
    use tempfile::TempDir;

    static WALLET_NAME: &str = "test_config_wallet";
    /// A `--to` argument, the wallet is unfunded, so nothing is spent.
    static RECIPIENT: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080:10000";

    /// Helper to spin up a sandboxed CLI with the generated descriptors
    fn setup_wallet_config() -> (BdkCli, Command) {
        setup_wallet_config_for("regtest")
    }

    fn setup_wallet_config_for(network: &str) -> (BdkCli, Command) {
        let temp_dir = TempDir::new().unwrap();
        let cli = BdkCli::new(network, Some(temp_dir.path().to_path_buf()));

        // generate descriptors
        let desc = cli
            .cmd("descriptor", &["--type", "tr"])
            .output()
            .expect("Command to generate descriptors failed");

        let desc_values: Value =
            serde_json::from_slice(&desc.stdout).expect("Invalid JSON from output descriptor");

        let priv_desc = &desc_values["private_descriptors"];

        let ext_desc = priv_desc["external"].as_str().unwrap();
        let int_desc = priv_desc["internal"].as_str().unwrap();
        let client_type = "rpc";
        let db: &str = "sqlite";
        let url = "http://localhost:18443";

        let mut cmd_init = cli.build_base_cmd();
        cmd_init
            .arg("wallet")
            .args(["--wallet", WALLET_NAME])
            .arg("config")
            .args(["--ext-descriptor", ext_desc])
            .args(["--int-descriptor", int_desc])
            .args(["--client-type", client_type])
            .args(["--database-type", db])
            .args(["--url", url]);
        (cli, cmd_init)
    }

    #[test]
    fn test_sign_rejects_invalid_base64() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        cli.wallet_cmd(&["--wallet", WALLET_NAME, "sign", "!!!"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Base64 decoding error:"));
    }

    #[test]
    fn test_sign_rejects_invalid_psbt() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Valid Base64 for "hello", which is not a serialized PSBT.
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "sign", "aGVsbG8="])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("PsbtError:"));
    }

    #[test]
    fn test_finalize_psbt_rejects_invalid_base64() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        cli.wallet_cmd(&["--wallet", WALLET_NAME, "finalize_psbt", "!!!"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Base64 decoding error:"));
    }

    #[test]
    fn test_finalize_psbt_rejects_invalid_psbt() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Valid Base64 for "hello", which is not a serialized PSBT.
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "finalize_psbt", "aGVsbG8="])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("PsbtError:"));
    }

    #[test]
    fn test_broadcast_rejects_invalid_base64() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        cli.wallet_cmd(&["--wallet", WALLET_NAME, "broadcast", "--psbt", "!!!"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("Base64 decoding error:"));
    }

    #[test]
    fn test_new_and_unused_address() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // new address
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "new_address"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"address\":"));

        // `unused-address`
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "unused_address"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"address\":"));
    }

    #[test]
    fn test_empty_wallet_balances_and_lists() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // balance
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "balance"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"total\":"))
            .stdout(predicate::str::contains("\"trusted_pending\":"))
            .stdout(predicate::str::contains("\"untrusted_pending\":"))
            .stdout(predicate::str::contains("\"immature\":"))
            .stdout(predicate::str::contains("\"confirmed\":"));

        // Unspent UTXOs
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "unspent"])
            .assert()
            .success()
            .stdout(predicate::str::contains("[]"));

        // Transactions
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "transactions"])
            .assert()
            .success()
            .stdout(predicate::str::contains("[]"));
    }

    #[test]
    fn test_policies_and_public_descriptor() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Policies
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "policies"])
            .assert()
            .success()
            .stdout(predicate::str::contains("\"external\":"))
            .stdout(predicate::str::contains("\"internal\":"));

        // Public Descriptor
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "public_descriptor"])
            .assert()
            .success()
            .stdout(predicate::str::contains("external"))
            .stdout(predicate::str::contains("internal"));
    }

    #[test]
    fn test_create_tx_insufficient_funds() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // create transaction
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "create_tx", "--to", RECIPIENT])
            .assert()
            .failure()
            .stderr(predicate::str::contains("Insufficient"));
    }

    #[test]
    fn test_combine_psbt_invalid_input() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Invalid create-tx.
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "combine_psbt",
            "invalid_psbt",
            "another_invalid_psbt",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Invalid"));
    }

    /// A malformed `create_tx` argument must be reported as an error (exit 1),
    /// never as a panic (exit 101). an unknown outpoint when building (exit 1), and
    /// malformed base64 already at argument parsing (exit 2).
    #[test]
    fn test_create_tx_rejects_malformed_input_without_panicking() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Unknown outpoint
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_tx",
            "--to",
            RECIPIENT,
            "--utxos",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("UTXO not found"));

        // Malformed base64
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_tx",
            "--to",
            RECIPIENT,
            "--add_data",
            "!!!not-base64!!!",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("Base64 decoding error"));
    }

    /// An invalid `--fee_rate` is rejected up front instead of
    /// silently becoming a zero fee or the builder default.
    #[test]
    fn test_create_tx_rejects_unusable_fee_rates() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        for (fee_rate, expected) in [
            ("0", "below the smallest usable rate"),
            ("NaN", "must be a finite number"),
            ("1e30", "too large to represent"),
            ("abc", "expected a number in sat/vB"),
        ] {
            cli.wallet_cmd(&[
                "--wallet",
                WALLET_NAME,
                "create_tx",
                "--to",
                RECIPIENT,
                "--fee_rate",
                fee_rate,
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(expected));
        }
    }

    #[cfg(feature = "message_signer")]
    #[test]
    fn test_sign_message_and_verify_message() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        let message = "bdk-cli integration test";

        // Reveal exactly one address and reuse it for both sign and verify.
        let addr_output = cli
            .wallet_cmd(&["--wallet", WALLET_NAME, "new_address"])
            .output()
            .expect("Failed to generate address");
        assert!(
            addr_output.status.success(),
            "new_address failed: {}",
            String::from_utf8_lossy(&addr_output.stderr)
        );
        let addr_json: Value = serde_json::from_slice(&addr_output.stdout).unwrap();
        let address = addr_json["address"]
            .as_str()
            .expect("missing address")
            .to_string();
        println!("DEBUG signing address: {address}");

        // Sign (default signature_type = "simple").
        let sign_output = cli
            .wallet_cmd(&[
                "--wallet",
                WALLET_NAME,
                "sign_message",
                "--message",
                message,
                "--address",
                &address,
            ])
            .output()
            .expect("Failed to sign message");
        assert!(
            sign_output.status.success(),
            "sign_message failed: {}",
            String::from_utf8_lossy(&sign_output.stderr)
        );
        let sign_json: Value = serde_json::from_slice(&sign_output.stdout).unwrap();
        let proof = sign_json["proof"].as_str().expect("missing proof");
        println!("DEBUG proof: {proof}");
        println!("DEBUG verifying same address: {address}");

        // Verify with the identical address + message.
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "verify_message",
            "--address",
            &address,
            "--message",
            message,
            "--proof",
            proof,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": true"));
    }

    #[cfg(feature = "message_signer")]
    #[test]
    fn test_verify_message_rejects_tampered_message() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        let addr_output = cli
            .wallet_cmd(&["--wallet", WALLET_NAME, "new_address"])
            .output()
            .expect("Failed to generate address");
        let addr_json: Value = serde_json::from_slice(&addr_output.stdout).unwrap();
        let address = addr_json["address"].as_str().unwrap();

        let sign_output = cli
            .wallet_cmd(&[
                "--wallet",
                WALLET_NAME,
                "sign_message",
                "--message",
                "original message",
                "--address",
                address,
            ])
            .output()
            .expect("Failed to sign message");
        let sign_json: Value = serde_json::from_slice(&sign_output.stdout).unwrap();
        let proof = sign_json["proof"].as_str().unwrap();

        // A tampered message should fail
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "verify_message",
            "--proof",
            proof,
            "--message",
            "tampered message",
            "--address",
            address,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"valid\": false"));
    }

    #[test]
    fn test_create_tx_rejects_address_from_wrong_network() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Wallet is regtest, recipient is testnet.
        let recipient = "tb1p4tp4l6glyr2gs94neqcpr5gha7344nfyznfkc8szkreflscsdkgqsdent4:1000";
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "create_tx", "--to", recipient])
            .assert()
            .failure()
            .stderr(predicate::str::contains("is not valid on regtest"));
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn test_create_sp_tx_rejects_address_from_wrong_network() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        let sp_code = cli
            .cmd(
                "silent_payment_code",
                &[
                    "--scan_key",
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    "--spend_key",
                    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                ],
            )
            .output()
            .unwrap();
        let sp_code: Value = serde_json::from_slice(&sp_code.stdout).unwrap();
        let sp_recipient = format!("{}:1000", sp_code["message"].as_str().unwrap());

        // Wallet is regtest, recipient is testnet.
        let recipient = "tb1p4tp4l6glyr2gs94neqcpr5gha7344nfyznfkc8szkreflscsdkgqsdent4:1000";
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_sp_tx",
            "--to",
            recipient,
            "--to-sp",
            &sp_recipient,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("is not valid on regtest"));
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn test_create_sp_tx_rejects_code_from_wrong_network() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Wallet is regtest, silent payment code is testnet.
        let sp_code = BdkCli::new("testnet", cli.datadir.clone())
            .cmd(
                "silent_payment_code",
                &[
                    "--scan_key",
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    "--spend_key",
                    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                ],
            )
            .output()
            .unwrap();
        let sp_code: Value = serde_json::from_slice(&sp_code.stdout).unwrap();
        let sp_recipient = format!("{}:1000", sp_code["message"].as_str().unwrap());

        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_sp_tx",
            "--to-sp",
            &sp_recipient,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("is not valid for regtest"));
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn test_create_sp_tx_accepts_testnet_code_on_signet() {
        let (cli, mut cmd_init) = setup_wallet_config_for("signet");
        cmd_init.assert().success();

        // A signet `tsp` code parses as `Network::Testnet` in bdk_sp, but it
        // must still be accepted by a signet wallet.
        let sp_code = cli
            .cmd(
                "silent_payment_code",
                &[
                    "--scan_key",
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    "--spend_key",
                    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                ],
            )
            .output()
            .unwrap();
        let sp_code: Value = serde_json::from_slice(&sp_code.stdout).unwrap();
        let message = sp_code["message"].as_str().unwrap();
        assert!(
            message.starts_with("tsp1"),
            "a signet code should use the shared tsp prefix, got {message}"
        );
        let sp_recipient = format!("{message}:1000");

        // The wallet is empty, so the command fails on funds, not on the code.
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_sp_tx",
            "--to-sp",
            &sp_recipient,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Insufficient"))
        .stderr(predicate::str::contains("is not valid").not());
    }

    #[cfg(feature = "silent-payments")]
    #[test]
    fn test_create_sp_tx_rejects_mainnet_code_on_signet() {
        let (cli, mut cmd_init) = setup_wallet_config_for("signet");
        cmd_init.assert().success();

        // A mainnet `sp` code must not be accepted by a signet wallet.
        let sp_code = BdkCli::new("bitcoin", cli.datadir.clone())
            .cmd(
                "silent_payment_code",
                &[
                    "--scan_key",
                    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                    "--spend_key",
                    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
                ],
            )
            .output()
            .unwrap();
        let sp_code: Value = serde_json::from_slice(&sp_code.stdout).unwrap();
        let message = sp_code["message"].as_str().unwrap();
        assert!(
            message.starts_with("sp1"),
            "a mainnet code should use the sp prefix, got {message}"
        );

        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_sp_tx",
            "--to-sp",
            &format!("{message}:1000"),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("is not valid for signet"));
    }

    #[cfg(feature = "dns_payment")]
    #[test]
    fn test_create_dns_tx_rejects_address_from_wrong_network() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Wallet is regtest, recipient is testnet.
        let recipient = "tb1p4tp4l6glyr2gs94neqcpr5gha7344nfyznfkc8szkreflscsdkgqsdent4:1000";
        cli.wallet_cmd(&["--wallet", WALLET_NAME, "create_dns_tx", "--to", recipient])
            .assert()
            .failure()
            .stderr(predicate::str::contains("is not valid on regtest"));
    }

    #[test]
    fn test_create_tx_send_all_rejects_address_from_wrong_network() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // `--send_all` goes through `drain_to`, which must validate the address
        // before it is turned into an output script.
        let recipient = "tb1p4tp4l6glyr2gs94neqcpr5gha7344nfyznfkc8szkreflscsdkgqsdent4:0";
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_tx",
            "--send_all",
            "--to",
            recipient,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("is not valid on regtest"));
    }

    #[test]
    fn test_create_tx_send_all_rejects_multiple_recipients() {
        let (cli, mut cmd_init) = setup_wallet_config();
        cmd_init.assert().success();

        // Same address twice => two recipients => must be rejected under --send_all.
        let recipient = "tb1p4tp4l6glyr2gs94neqcpr5gha7344nfyznfkc8szkreflscsdkgqsdent4:0";
        cli.wallet_cmd(&[
            "--wallet",
            WALLET_NAME,
            "create_tx",
            "--send_all",
            "--to",
            recipient,
            "--to",
            recipient,
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Wallet can only be drained to a single output",
        ));
    }
}

#[cfg(all(feature = "repl", feature = "electrum"))]
mod repl_tests {
    use crate::common::BdkCli;
    use serde_json::Value;
    use tempfile::TempDir;

    const WALLET_NAME: &str = "repl_test_wallet";

    fn setup_repl_wallet() -> (BdkCli, TempDir) {
        let temp = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp.path().to_path_buf()));

        let desc = cli.cmd("descriptor", &["--type", "tr"]).output().unwrap();
        let v: Value = serde_json::from_slice(&desc.stdout).unwrap();
        let ext = v["private_descriptors"]["external"].as_str().unwrap();
        let int = v["private_descriptors"]["internal"].as_str().unwrap();

        cli.build_base_cmd()
            .args(["wallet", "--wallet", WALLET_NAME, "config"])
            .args(["--ext-descriptor", ext, "--int-descriptor", int])
            .args(["--client-type", "electrum", "--database-type", "sqlite"])
            .args(["--url", "127.0.0.1:1"])
            .assert()
            .success();

        (cli, temp)
    }

    #[test]
    fn test_repl_executes_commands_and_exits() {
        let (cli, _temp) = setup_repl_wallet();

        let output = cli
            .build_base_cmd()
            .args(["repl", "--wallet", WALLET_NAME])
            .write_stdin("wallet new_address\nwallet balance\nexit\n")
            .output()
            .expect("failed to run repl");

        assert!(
            output.status.success(),
            "repl exited non-zero: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Entering REPL mode"),
            "missing banner:\n{stdout}"
        );
        assert!(
            stdout.contains("\"address\":"),
            "new_address output missing:\n{stdout}"
        );
        assert!(
            stdout.contains("\"confirmed\":"),
            "balance output missing:\n{stdout}"
        );
        assert!(
            stdout.contains("Exiting..."),
            "no exit acknowledgement:\n{stdout}"
        );
    }
}

#[cfg(all(feature = "repl", feature = "dns_payment", feature = "sqlite"))]
mod repl_dns_tests {
    use crate::common::BdkCli;
    use serde_json::Value;
    use tempfile::TempDir;

    const WALLET_NAME: &str = "repl_dns_test_wallet";
    /// A `--to` argument, the wallet is unfunded, so nothing is spent.
    const RECIPIENT: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080:1000";

    /// `wallet config` requires `--client-type` (and `--url`, except for cbf)
    /// when a backend feature is enabled. The server is never contacted.
    fn backend_args() -> &'static [&'static str] {
        if cfg!(feature = "electrum") {
            &["--client-type", "electrum", "--url", "127.0.0.1:1"]
        } else if cfg!(feature = "esplora") {
            &["--client-type", "esplora", "--url", "http://127.0.0.1:1"]
        } else if cfg!(feature = "rpc") {
            &["--client-type", "rpc", "--url", "127.0.0.1:1"]
        } else if cfg!(feature = "cbf") {
            &["--client-type", "cbf"]
        } else {
            &[]
        }
    }

    #[test]
    fn test_repl_create_dns_tx_is_dispatched_async() {
        let temp = TempDir::new().unwrap();
        let cli = BdkCli::new("regtest", Some(temp.path().to_path_buf()));

        let desc = cli.cmd("descriptor", &["--type", "tr"]).output().unwrap();
        let v: Value = serde_json::from_slice(&desc.stdout).unwrap();
        let ext = v["private_descriptors"]["external"].as_str().unwrap();
        let int = v["private_descriptors"]["internal"].as_str().unwrap();

        cli.build_base_cmd()
            .args(["wallet", "--wallet", WALLET_NAME, "config"])
            .args(["--ext-descriptor", ext, "--int-descriptor", int])
            .args(["--database-type", "sqlite"])
            .args(backend_args())
            .assert()
            .success();

        let output = cli
            .build_base_cmd()
            .args(["repl", "--wallet", WALLET_NAME])
            .write_stdin(format!("wallet create_dns_tx --to {RECIPIENT}\nexit\n"))
            .output()
            .expect("failed to run repl");

        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(
            combined.contains("Entering REPL mode"),
            "REPL did not start:\n{combined}"
        );
        // The command must reach the async handler, not the sync stub.
        assert!(
            !combined.contains("dispatched asynchronously"),
            "create_dns_tx hit the sync stub in REPL mode:\n{combined}"
        );
    }
}

#[cfg(all(
    feature = "sqlite",
    not(any(
        feature = "electrum",
        feature = "esplora",
        feature = "rpc",
        feature = "cbf"
    ))
))]
mod multipath_tests {
    use crate::common::BdkCli;
    use assert_cmd::Command;
    use predicates::prelude::*;
    use tempfile::TempDir;

    // A public BIP-389 two-path (multipath) descriptor
    const MULTIPATH_DESC: &str = "wpkh([9a6a2580/84'/1'/0']tpubDDnGNapGEY6AZAdQbfRJgMg9fvz8pUBrLwvyvUqEgcUfgzM6zc2eVK4vY9x9L5FJWdX8WumXuLEDV5zDZnTfbn87vLe9XceCFwTu9so9Kks/<0;1>/*)";
    const INT_DESC: &str = "wpkh([07234a14/84'/1'/0']tpubDCSgT6PaVLQH9h2TAxKryhvkEurUBcYRJc9dhTcMDyahhWiMWfEWvQQX89yaw7w7XU8bcVujoALfxq59VkFATri3Cxm5mkp9kfHfRFDckEh/1/*)";

    fn save_config(cli: &BdkCli, wallet: &str, ext: &str, int: Option<&str>) -> Command {
        let mut cmd = cli.build_base_cmd();
        cmd.arg("wallet")
            .args(["--wallet", wallet])
            .arg("config")
            .args(["--ext-descriptor", ext])
            .args(["--database-type", "sqlite"]);
        if let Some(int) = int {
            cmd.arg("--int-descriptor").arg(int);
        }
        cmd
    }

    #[test]
    fn multipath_descriptor_creates_split_keychains() {
        let tmp = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(tmp.path().to_path_buf()));
        save_config(&cli, "multipath_wallet", MULTIPATH_DESC, None)
            .assert()
            .success();

        cli.wallet_cmd(&["--wallet", "multipath_wallet", "public_descriptor"])
            .assert()
            .success()
            .stdout(predicate::str::contains("/0/*"))
            .stdout(predicate::str::contains("/1/*"));
    }

    #[test]
    fn multipath_wallet_reloads() {
        let tmp = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(tmp.path().to_path_buf()));
        save_config(&cli, "multipath_wallet", MULTIPATH_DESC, None)
            .assert()
            .success();

        cli.wallet_cmd(&["--wallet", "multipath_wallet", "new_address"])
            .assert()
            .success();
        cli.wallet_cmd(&["--wallet", "multipath_wallet", "new_address"])
            .assert()
            .success();
    }

    #[test]
    fn multipath_with_internal_is_rejected_at_config_time() {
        let tmp = TempDir::new().unwrap();
        let cli = BdkCli::new("testnet", Some(tmp.path().to_path_buf()));
        save_config(&cli, "multipath_wallet", MULTIPATH_DESC, Some(INT_DESC))
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "multipath descriptor and a separate internal descriptor",
            ));

        // Nothing was written, so the wallet does not exist.
        cli.wallet_cmd(&["--wallet", "multipath_wallet", "new_address"])
            .assert()
            .failure();
    }
}
