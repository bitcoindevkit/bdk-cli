use crate::common::BdkCli;
use predicates::prelude::*;
use tempfile::TempDir;

const WARNING: &str = "not currently recommended for use on Bitcoin mainnet";

fn configure_wallet(cli: &BdkCli) {
    let output = cli.cmd("descriptor", &["--type", "tr"]).output().unwrap();
    assert!(output.status.success());
    let descriptors: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let public = &descriptors["public_descriptors"];
    let mut cmd = cli.wallet_cmd(&["--wallet", "warning_test", "config"]);
    cmd.arg("--ext-descriptor")
        .arg(public["external"].as_str().unwrap());
    cmd.arg("--int-descriptor")
        .arg(public["internal"].as_str().unwrap());
    #[cfg(feature = "rpc")]
    cmd.args(["--client-type", "rpc", "--url", "http://localhost:18443"]);
    #[cfg(feature = "sqlite")]
    cmd.args(["--database-type", "sqlite"]);
    #[cfg(all(feature = "redb", not(feature = "sqlite")))]
    cmd.args(["--database-type", "redb"]);
    cmd.assert().success();
}

#[test]
fn network_independent_commands_do_not_warn() {
    let dir = TempDir::new().unwrap();
    let cli = BdkCli::new("bitcoin", Some(dir.path().to_path_buf()));
    for (command, args) in [("wallets", vec!["list"]), ("completions", vec!["bash"])] {
        cli.cmd(command, &args)
            .env_remove("RUST_LOG")
            .assert()
            .stderr(predicate::str::contains(WARNING).not());
    }
}

#[test]
fn key_command_warns_for_mainnet_and_honors_log_filter() {
    let dir = TempDir::new().unwrap();
    let cli = BdkCli::new("bitcoin", Some(dir.path().to_path_buf()));
    cli.key_cmd(&["generate"])
        .env_remove("RUST_LOG")
        .assert()
        .success()
        .stderr(predicate::str::contains(WARNING));
    cli.key_cmd(&["generate"])
        .env("RUST_LOG", "error")
        .assert()
        .success()
        .stderr(predicate::str::contains(WARNING).not());
}

#[test]
fn saved_wallet_network_overrides_global_warning_network() {
    for (saved, global, should_warn) in
        [("bitcoin", "testnet", true), ("testnet", "bitcoin", false)]
    {
        let dir = TempDir::new().unwrap();
        configure_wallet(&BdkCli::new(saved, Some(dir.path().to_path_buf())));
        let cli = BdkCli::new(global, Some(dir.path().to_path_buf()));
        let result = cli
            .wallet_cmd(&["--wallet", "warning_test", "new_address"])
            .env_remove("RUST_LOG")
            .assert()
            .success();
        if should_warn {
            result.stderr(predicate::str::contains(WARNING));
        } else {
            result.stderr(predicate::str::contains(WARNING).not());
        }
        cli.wallet_cmd(&["--wallet", "warning_test", "new_address"])
            .env("RUST_LOG", "error")
            .assert()
            .success()
            .stderr(predicate::str::contains(WARNING).not());
    }
}

#[cfg(feature = "repl")]
#[test]
fn repl_warns_using_saved_wallet_network() {
    for (saved, global, should_warn) in
        [("bitcoin", "testnet", true), ("testnet", "bitcoin", false)]
    {
        let dir = TempDir::new().unwrap();
        configure_wallet(&BdkCli::new(saved, Some(dir.path().to_path_buf())));
        let cli = BdkCli::new(global, Some(dir.path().to_path_buf()));
        let result = cli
            .cmd("repl", &["--wallet", "warning_test"])
            .write_stdin("exit\n")
            .env_remove("RUST_LOG")
            .assert()
            .success();
        if should_warn {
            result.stderr(predicate::str::contains(WARNING));
        } else {
            result.stderr(predicate::str::contains(WARNING).not());
        }
        cli.cmd("repl", &["--wallet", "warning_test"])
            .write_stdin("exit\n")
            .env("RUST_LOG", "error")
            .assert()
            .success()
            .stderr(predicate::str::contains(WARNING).not());
    }
}

#[test]
fn wallet_configuration_warns_using_global_network() {
    for (network, should_warn) in [("bitcoin", true), ("testnet", false)] {
        let dir = TempDir::new().unwrap();
        let cli = BdkCli::new(network, Some(dir.path().to_path_buf()));
        let output = cli
            .cmd("descriptor", &["--type", "tr"])
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains(WARNING),
            should_warn
        );
        let descriptors: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let mut cmd = cli.wallet_cmd(&["--wallet", "config_warning", "config"]);
        cmd.arg("--ext-descriptor").arg(
            descriptors["public_descriptors"]["external"]
                .as_str()
                .unwrap(),
        );
        #[cfg(feature = "rpc")]
        cmd.args(["--client-type", "rpc", "--url", "http://localhost:18443"]);
        #[cfg(feature = "sqlite")]
        cmd.args(["--database-type", "sqlite"]);
        #[cfg(all(feature = "redb", not(feature = "sqlite")))]
        cmd.args(["--database-type", "redb"]);
        let output = cmd.env_remove("RUST_LOG").output().unwrap();
        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains(WARNING),
            should_warn
        );
    }
}
