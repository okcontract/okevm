# okevm

okevm is the Zig execution engine for `oksolc test`. The compiler deploys Solidity test contracts into an in-memory EVM and uses the engine's test host for calls, state snapshots, and rollbacks. Tests can also start from a pinned RPC block and make local changes to its state.

## Build oksolc with the engine

Use Zig 0.17.1. Place [okevm](https://github.com/okcontract/okevm) and [oksolc](https://github.com/okcontract/oksolc) in sibling directories named `okevm` and `oksolc`. Run these commands from `oksolc`.

```sh
zig build build-cli -Dokevm=true -Doptimize=fast
./zig-out/bin/oksolc test --base-path /path/to/solidity-project
```

The Zig package is named `okevm` and exports the module `evm`. Its cryptographic precompiles, KZG trusted setup, and Arbitrum fee encoder are vendored.

## Fork a chain in a Solidity test

Give an RPC endpoint an alias in the Solidity project's `foundry.toml`.

```toml
[rpc_endpoints]
mainnet = "${MAINNET_RPC_URL}"
```

A fixture can then call `vm.createSelectFork("mainnet", blockNumber)`. Supply the endpoint to the runner when invoking the suite.

```sh
./zig-out/bin/oksolc test --base-path /path/to/solidity-project \
  --test-env "MAINNET_RPC_URL=$MAINNET_RPC_URL"
```

Use an archive endpoint that serves the chosen block. By default the fork reader checks the block header hash, account and storage proofs from `eth_getProof`, and downloaded contract code against its hash. If the provider omits proofs, `--trust-fork-rpc` accepts its ordinary balance, nonce, code, and storage responses at the pinned block hash.

For projects that use public RPC discovery, run `RUN_FORK_TESTS=true oksolc test`. The runner can discover endpoints for Ethereum mainnet, Optimism, Base, and Arbitrum One.

The runner supports Ethereum rules from Shanghai through BPO2. On forks with chain IDs 10, 8453, and 42161, it selects the Optimism Karst, Base Denim, and Arbitrum One Elara profiles respectively. A pinned block supplies the initial state. The selected execution rules govern calls made during the test.

## Run the tests

From this repository, run the engine tests with Zig. To exercise the installed compiler as well, use Python 3 and put Foundry's `anvil` on `PATH` for the fork suite.

```sh
zig build test -Doptimize=fast
zig build oksolc-test test-forks -Doptimize=fast \
  "-Doksolc-bin=$PWD/../oksolc/zig-out/bin/oksolc"
```

The Solidity integration suite checks deployment, host calls, fuzzing, invariants, and diagnostics. The fork suite starts a local chain on an ephemeral loopback port and checks fork switching, snapshot restoration, historical headers, and storage reads in both RPC modes.

## License

Apache-2.0. Vendored components retain their upstream licenses. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
