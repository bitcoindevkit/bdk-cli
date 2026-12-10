# Changelog
Changelog information can be found in each release's git tag and can be viewed with `git tag -ln100 "v*"`.
Changelog info is also documented on the [GitHub releases](https://github.com/bitcoindevkit/bdk-cli/releases)
page. See [DEVELOPMENT_CYCLE.md](DEVELOPMENT_CYCLE.md) for more details.

## [Unreleased]

## [4.1.0](https://github.com/bitcoindevkit/bdk-cli/compare/v4.0.0...v4.1.0) - 2026-10-27

### Added

- *(wallet)* add saved config list and delete commands
- *(hwi)* Add fingerprint to "hwi xpub"
- *(hwi)* Add merging ext and int desc into policy
- *(hwi)* Move register, address & sign to wallet
- *(hwi)* Reuse saved wallet config for hwi
- *(hwi)* Add hwi documentation
- *(hwi)* Add hidapi to workflows
- *(hwi)* Add hwi feature to dispatch and routing
- *(hwi)* Add hwi subcommand handler
- *(hwi)* Add utility fns to detect & list device
- *(multipath)* Add checks for desc pair
- *(multipath)* Add tests for multipath desc
- *(multipath)* limit multipath desc to two paths
- *(multipath)* add multipath desc support

### Fixed

- *(log)* show warnings by default
- *(compile)* compile only for the requested script context
- *(cli)* use valid envt variable names for env fallbacks
- *(client)* Route cbf traffic via configured SOCKS5 proxy
- *(client)* route electrum & esplora traffic through config proxy
- *(deps)* bump rustls to 0.23.45
- *(deps)* bump chacha20 to 0.10.2
- *(fee_rate)* parse fee_rate at clap and keep sub-sat/vB precision
- *(create_tx,bump_fee)* return errors instead of panicking
- harden datadir and config file permissions
- *(combine_psbt)* Propagate Psbt::combine errors

### Other

- Merge bitcoindevkit/bdk-cli#364: docs: list supported network values in CLI help
- *(config)* remove redundant wallet field from WalletConfigInner
- test redb without default features
- document saved wallet config commands
- *(hwi)* add more tests to helper fns
- list supported network values in CLI help
- *(hwi)* move descriptor utils into descriptor utils
- *(changelog)* note warnings shown by default
- *(compile)* cover sh and sh-wsh script types
- *(compile)* use ValueEnum for script type
- removed changelog section from pr template
- bump workflow action versions
- add release-plz workflow and update release docs
- remove unused tap dependency

- Added support for Multipath (two-paths) descriptors.
- Fixed the data directory and config.toml permission being world-readable (0755/0644) to 0700/0600 on Unix.
- Fixed `create_tx` and `bump_fee` panicking on malformed `--utxos` and `--add_data` values instead of returning an error
- Fixed `--fee_rate` silently truncating to a whole sat/vB, falling back to a default, or producing a zero-fee transaction, unusable values are now rejected
- Fixed routing electrum and esplora traffic through configured socks5 proxy
- Routed compact filter (cbf) traffic through the configured SOCKS5 proxy
- Rejected `--proxy` on the `rpc` backend, and unsupported proxy options (`--proxy_auth`, `--timeout`) on the `rpc` and `cbf` backends, instead of silently ignoring them
- Fixed `compile` rejecting policies that are valid for the requested script type
- Fixed `warn!` messages, including the mainnet notice, being hidden unless `RUST_LOG` was set; warnings are now shown by default
- Added `hwi` feature with a hardware wallet `hwi` command to list connected devices, register a wallet policy, display a receive address, and sign PSBTs. Supports Ledger, Coldcard, BitBox02, Jade and Specter.
- Replaced plain `wallets` with `wallets list`, and added `wallets delete <wallet_name>` for unused saved wallet configurations.
- Removed the redundant `wallet` field from `wallets list` output; the wallet name is still available as the top-level key
- Fixed `compile` silently accepting placeholder keys/hashes instead of validating them; added `--placeholders` to opt back into the old permissive behavior
- Fixed `compile` panicking instead of returning an error when a key is valid on its own but the wrong shape for the requested script type (e.g. an x-only key under `sh`/`wsh`/`sh-wsh`, or an uncompressed key under `tr`)
- Updated dependencies to resolve RUSTSEC advisories in rustls, rustls-webpki, webpki-roots, quinn-proto, h2 and zstd-sys; bumped async-hwi to 0.0.35.
- Fixed `create_tx`, `create_dns_tx`, `create_sp_tx` and `bump_fee` building transactions over Bitcoin Core's 400,000 wu (100,000 vB) standard weight limit, which no default node relays
- Fixed `key restore` ignoring `--password` (now `--passphrase`), which restored passphrase-protected mnemonics to the wrong key
- Fixed `key generate` silently producing a 24-word mnemonic for any `--entropy` (now `--word_count`) value other than 12; values other than 12 and 24 are now rejected
- BREAKING: renamed `key generate --entropy` to `--word_count` (`-e` to `-w`), and `--password` to `--passphrase` (env `PASSWORD` to `PASSPHRASE`) in `key generate` and `key restore`
- Gated `full_scan`'s `--scan-stop-gap` to the Electrum and Esplora backends that use it; RPC and CBF wallets now reject the flag instead of silently ignoring it, while a `STOP_GAP` environment variable keeps working for supported backends and no longer breaks unsupported ones
- Changed `payjoin history` to return JSON instead of a rendered table
- Fixed `wallet config --force` silently changing an existing wallet's network, which left the wallet unable to load; it is now rejected
- Fixed transaction creation to reject addresses and silent payment codes from a different network instead of silently using them
- Changed `receive_payjoin`, `send_payjoin`, `resume_payjoin`, `payjoin_history` and `resolve_dns_recipient` to print their JSON directly instead of as a string inside a `message` field; `resolve_dns_recipient` now leaves out `description`, `min_amount` and `max_amount` when they are not set

## [4.0.0]

- Added persistance to existing async payjoin integration
- Added experimental silent payment transaction creation support 
- Added BIP353 DNS payment instruction support and also `resolve_dns_recipient` which receives a Human Readable Name (HRN) and returns the associated address
- Added wallet `lock_utxo`, `unlock_utxo`, `locked_utxos` commands 
- Refactored project structure 
- Added randomization of the unspendable internal key for taproot descriptors  
- Added WalletEvent to `sync` and `full_scan` for all backends  
- Added integration tests
- Renamed `bip322` feature to `message_signer` 
- Fixed `create_tx --send_all` to reject multiple recipients instead of silently using only the first one
- Updated `bdk_wallet` to v3.1.0, `bdk_redb` to v0.2.0, `bdk_kyoto` to v0.17.0` 
- Updated `bdk_bitcoind_rpc` to v0.22.0, `bdk_electrum` to v0.24.0 
- Dropped wallet `verbose` flag 
- Fixed saving and reusing `proxy_opts` in wallet config 
- Limit `test-threads` for running tests in parallel to 2 
- Replaced `Network` enum with `NetworkKind` 
- Replaced `broadcast_random` with `submit_package` for broadcasting transactions in KyotoClient 
- Dropped `include_output_redeem_witness_script` and added `add_global_xpubs` to TxBuilder in `create_tx` command 
- Dropped `pretty` flag 

## [3.0.0]

- Added `descriptor` command for generating descriptors
- Added wallet subcommand `config` for saving and reusing wallet configuration 
- Added non-persisted async payjoin support 
- Added `completions` command to generate shell completions
- Added `wallets` command to list all saved wallets configs 
- Refactor sync kyoto client to be borrowed/referenced 
- Updated `cont_integration` and `audit` workflows 
- Updated `--pretty` to be used in any position 
- Updated documentation to include installation prerequisite 
- Updated dependencies `bdk_electrum` to v0.23.2, `bdk_kyoto` to v0.15.4, `bdk_redb` to v0.1.1, `clap` to v4.6, `clap_complete` to v4.6, `env_logger` to v0.11.10, `thiserror` to v2.0.18, `tracing` to v0.1.44, `toml` to v1.1.0, `reqwest` to v0.13.2, `url` to v2.5.8 and other transitive dependencies
- Replaced `coveralls` with `codecov` for coverage reporting 
- Fixed config test to use any client
- Locked payjoin version to 1.0.0-rc.1
- Fix duplicate wallet creation in non-persistent path 
- Removed remaining MSRV mentions in documentation

## [2.0.0]

- Removed MSRV and bumped Rust Edition to 2024
- Added `--pretty` flag for formatting outputs in human-readable form
- Updated `bdk_wallet ` to  `2.1.0`,  `bdk_bitcoind_rpc` to `0.21.0`, `bdk_esplora` to `0.22.1`, `bdk_kyoto` to `0.13.1` 
- Updated `tracing-subscriber` to 0.3.20
- Added `tr` script type to `compile` command to support creating taproot descriptors
- Added `redb` as an alternative persistence to `sqlite`
- Removed connection requirement for sending transactions in `bdk_kyoto`
- Added `just` command runner for common commands and `regtest` bitcoind
- Renamed `BuilderError` to `KyotoBuilderError` and added `KyotoUpdateError`
- Updated `bdk_electrum` to 0.23.0
- Added `just` example for starting, connecting and funding a wallet in regtest

## [1.0.0]

- Changed the MSRV to 1.75.0 and bumped the rust edition to 2021
- Changed `electrum` client to use `bdk_electrum`, `sqlite` feature to use `bdk_wallet/rusqlite` 
- Updated `repl` to use shlex instead of `regex`, `rustyline` and `fd-lock` 
- Updated `bdk_wallet` to 1.0.0 
- Updated `bdk_bitcoind_rpc` to `0.18.0`, `bdk_electrum` to `0.21.0`, `bdk_esplora` to `0.20.1`, `bdk-reserves` to `0.29.0` 
- Updated `electrsd` to v31.0 
- Updated `clap` to v4.5 
- Added `cbf` (compact block filter) feature using `bdk-kyoto` 
- Replaced `regtest-bitcoin` feature with `rpc` 
- Added custom error enum 
- Set `repl` and `sqlite` as the default features 
- Set default fee rate to `FeeRate::BROADCAST_MIN` 
- Enabled replace-by-fee by default 
- Replaced `ExtendedPrivateKey` with `Xpriv` 
- Replaced `list_transactions` with `transactions` 
- Replaced `allow_shringking` with `drain_to` methods 
- Replaced `Wallet<D>` with `PersistedWallet<D>` 
- Replaced `descriptor` CLI parameter with `ext-descriptor` and `change` with `int-descriptor`
- Dropped support for `sled`
- Dropped `key-value-db` feature 
- Dropped `esplora-ureq`, `esplora-reqwest`, `regtest-bitcoin`, `regtest-electrum`, `regtest-node` and `reserves` features 

## [0.27.1]

- Added hardware signers through the use of HWI.
- Bumped rustc stable to 1.65.
- Bumped electrsd version to v0.22.*.

## [0.26.0]

 - Check that a `PSBT` is signed before broadcast, else throw a useful error message to user.
 - Miniscript Translation capability to an `AliasMap` in wasm, to enhance the paly ground interface.
 - cli-app framework from `structop` to `clap`.
 - Temporarily disable `compact_filters` until `bdk v1.0.0` launch.

## [0.6.0]

- Add distinct `key-value-db` and `sqlite-db` features, keep default as `key-value-db`
- Reorganize existing codes in separate modules. Change crate type from lib to bin.
- Rewrite relevant doc comments as `structopt` help document.
- Update `bdk` and `bdk-reserves` to v0.22.0.
- Change default database to `sqlite`.
- Change the `esplora-reqwest` feature to always use async mode
- Change rpc `--skip-blocks` option to `--start-time` which specifies time initial sync will start scanning from.
- Add new `bdk-cli node <command> [<args>]` to control the backend node deployed by `regtest-*` features.
- Add an integration testing framework in `src/tests/integration.rs`. This framework uses the `regtest-*` feature to run automated testing with bdk-cli.
- Add possible values for `network` option to improve help message, and fix typo in doc.
- Add a module `wasm` containing objects to use bdk-cli from web assembly

## [0.5.0]

- Re-license to dual MIT and Apache 2.0 and update project name to "Bitcoin Dev Kit"
- Update to bdk and bdk-reserves to `0.18.0`
- Add 'verify' feature flag which enables transaction verification against consensus rules during sync.
- Add experimental `regtest-*` features to automatically deploy local regtest nodes
(bitcoind, and electrs) while running cli commands.
- Put cached wallet data in separate directories: ~/.bdk-bitcoin/<wallet_name>
- New MSRV set to `1.56`

## [0.4.0]

- Replace `wallet bump_fee` command `--send_all` with new `--shrink` option
- Add 'reserve' feature to enable proof of reserve
- If no wallet name is provided, derive one from the descriptor instead of using "main"
- Add optional cookie authentication for rpc backend

## [0.3.0]

- Add RPC backend support, after bdk v0.12.0 release
- Update default feature to not include electrum
- Upgrade to `bdk` v0.12.x
- Add top level command "Compile" which compiles a miniscript policy to an output descriptor
- Add `CompactFilterOpts` to `WalletOpts` to enable compact-filter blockchain configuration
- Add `verbose` option to `WalletOpts` to display PSBTs and transaction details also in JSON format
- Require at most one blockchain client feature be enabled at a time
- Change default esplora server URL to https://blockstream.info/testnet/api/ to match default testnet network

## [0.2.0]

- Add support for `wasm`
- Upgrade `bdk` to `0.4.0` and `bdk-macros` to `0.3.0`
- A wallet without a `Blockchain` is used when handling offline wallet sub-commands
- Add top level commands "wallet", "key", and "repl"
- Add "key" sub-commands to "generate" and "restore" a master private key
- Add "key" sub-command to "derive" an extended public key from a master private key
- "repl" command now has an "exit" sub-command
- "wallet" sub-commands and options must be proceeded by "wallet" command
- "repl" command loop now includes both "wallet" and "key" sub-commands

## [0.1.0]

- Add CONTRIBUTING.md
- Add CI and code coverage Discord badges to the README
- Add CI and code coverage github actions workflows
- Add scheduled audit check in CI
- Add CHANGELOG.md
- If an invalid network name return an error instead of defaulting to `testnet`

## [0.1.0-beta.1]

[Unreleased]: https://github.com/bitcoindevkit/bdk-cli/compare/v4.0.0...HEAD
[4.0.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v3.0.0...v4.0.0
[3.0.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.27.1...v1.0.0
[0.27.1]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.26.0...v0.27.1
[0.26.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.6.0...v0.26.0
[0.6.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/bitcoindevkit/bdk-cli/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/bitcoindevkit/bdk-cli/compare/0.1.0-beta.1...v0.1.0
[0.1.0-beta.1]: https://github.com/bitcoindevkit/bdk-cli/compare/84a02e35...0.1.0-beta.1
