# mnemonic-kit

BIP-39 / SLIP-39 mnemonic primitives and multi-scheme HD address derivation in
plain, synchronous Rust.

## What is in the box

- **BIP-39** — all ten official wordlists, checksum validation, missing-word
  enumeration, and seed derivation (including a direct-derivation fallback for
  custom wordlists).
- **SLIP-39** — parsing and decryption of **single 1-of-1** shares (20 or 33
  words, extendable and non-extendable). Multi-share reconstruction is not
  implemented; see the module docs.
- **Derivation** — BIP-44 / BIP-49 / BIP-84 receive and change addresses,
  legacy Multibit HD (`m/0'/chain/i`) and Bitcoin Core HD (`m/0'/chain'/i'`)
  paths with compressed and uncompressed keys, Electrum 2.x/3.x standard and
  segwit seeds, generic BIP-44 coins, and Bitcoin minikeys (30-char base58 and
  11-char hex).
- **Ethereum** — `m/44'/60'/0'/0/i` address derivation, and an optional
  batched JSON-RPC balance/nonce checker behind the `rpc` feature.
- **CLI** — `mnemonic-kit` with `validate`, `seed`, `missing-word` and
  `derive` subcommands.

All addresses are Bitcoin mainnet. Nothing here scans chains; the crate
performs no network access unless the `rpc` feature is explicitly used.

## Library

```rust
use mnemonic_kit::bip39::{mnemonic_valid, seed_from_mnemonic, Language};
use mnemonic_kit::derive::derive_scheme;

fn main() -> Result<(), mnemonic_kit::Error> {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(mnemonic_valid(phrase, Language::English));

    let seed = seed_from_mnemonic(phrase, "")?;
    let addrs = derive_scheme(&seed, 84, 0, 0, 1, false)?; // m/84'/0'/0'/0/0
    println!("{}", addrs[0].address); // bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
    Ok(())
}
```

## CLI

```bash
# validate a mnemonic
mnemonic-kit validate "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# print the BIP-39 seed as hex
mnemonic-kit seed "abandon ... about" --passphrase ""

# list words that complete a phrase with one missing word
mnemonic-kit missing-word "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon" --full

# derive addresses (TSV: source, scheme, path, address, wif)
mnemonic-kit derive "abandon ... about" --depth 3 --legacy --electrum --eth --coin 2
```

## Build and test

```bash
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
```

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
