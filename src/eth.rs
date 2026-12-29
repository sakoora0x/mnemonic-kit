//! Ethereum address derivation and (optional) batched JSON-RPC checks.
//!
//! Addresses are derived on the standard BIP-44 Ethereum path
//! `m/44'/60'/0'/0/i`; an address is the last 20 bytes of
//! `keccak256(uncompressed_pubkey[1..])`.

use crate::derive::DerivedAddress;
use crate::{Error, Result};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::{All, PublicKey, Secp256k1, SecretKey};
use bitcoin::Network;
use tiny_keccak::{Hasher, Keccak};

fn derr(e: impl std::fmt::Display) -> Error {
    Error::Derivation(e.to_string())
}

/// Keccak-256 (the pre-standardization hash used by Ethereum, not SHA3-256).
#[must_use]
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// Raw 20-byte Ethereum address for a secp256k1 public key.
#[must_use]
pub fn address_bytes(pk: &PublicKey) -> [u8; 20] {
    let h = keccak256(&pk.serialize_uncompressed()[1..]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

/// Ethereum address (`0x` + 40 lowercase hex characters) for a public key.
#[must_use]
pub fn address(pk: &PublicKey) -> String {
    format!("0x{}", hex::encode(address_bytes(pk)))
}

/// Derive Ethereum addresses on `m/44'/60'/0'/0/i` for `i in 0..depth`.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_eth(seed: &[u8], depth: u32) -> Result<Vec<DerivedAddress>> {
    let secp = Secp256k1::new();
    derive_eth_ctx(&secp, seed, depth)
}

/// Like [`derive_eth`], but reuses a caller-provided secp256k1 context.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_eth_ctx(
    secp: &Secp256k1<All>,
    seed: &[u8],
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let hard = |i: u32| ChildNumber::from_hardened_idx(i).map_err(derr);
    let normal = |i: u32| ChildNumber::from_normal_idx(i).map_err(derr);
    let account = master
        .derive_priv(secp, &[hard(44)?, hard(60)?, hard(0)?, normal(0)?])
        .map_err(derr)?;
    let mut out = Vec::with_capacity(depth as usize);
    for i in 0..depth {
        let child = account.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
        let bytes = child.private_key.secret_bytes();
        let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
        let pk = PublicKey::from_secret_key(secp, &sk);
        let address_bytes = address_bytes(&pk);
        out.push(DerivedAddress {
            scheme: "eth-bip44",
            path: format!("m/44'/60'/0'/0/{i}"),
            address: address(&pk),
            // The script slot holds the raw 20-byte ETH address (not a BTC script).
            script: address_bytes.to_vec(),
            wif: Some(
                bitcoin::PrivateKey {
                    compressed: true,
                    network: Network::Bitcoin.into(),
                    inner: sk,
                }
                .to_wif(),
            ),
        });
    }
    Ok(out)
}

#[cfg(feature = "rpc")]
mod rpc {
    use serde_json::{json, Value};
    use std::collections::HashMap;
    use std::time::Duration;

    const BATCH: usize = 100;

    /// Balance and nonce of an Ethereum address.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct EthResult {
        /// Balance in wei (`eth_getBalance` at `latest`).
        pub balance_wei: u128,
        /// Transaction count / nonce (`eth_getTransactionCount` at `latest`).
        pub nonce: u64,
    }

    impl EthResult {
        /// True when the address holds a non-zero balance.
        #[must_use]
        pub fn funded(&self) -> bool {
            self.balance_wei > 0
        }

        /// True when the address has sent a transaction or holds funds.
        #[must_use]
        pub fn used(&self) -> bool {
            self.nonce > 0 || self.funded()
        }
    }

    /// Minimal batched Ethereum JSON-RPC client (balance + nonce at `latest`).
    pub struct EthRpc {
        url: String,
    }

    impl EthRpc {
        /// Create a client for an HTTP(S) JSON-RPC endpoint.
        #[must_use]
        pub fn new(url: &str) -> Self {
            Self {
                url: url.trim_end_matches('/').to_string(),
            }
        }

        /// Batch-check balance + nonce for a list of `0x` addresses.
        ///
        /// Addresses whose RPC calls fail map to zero balance and nonce; the
        /// method never returns an error so callers can process large lists.
        #[must_use]
        pub fn check(&self, addrs: &[String]) -> HashMap<String, EthResult> {
            let mut out: HashMap<String, EthResult> = HashMap::new();
            let mut start = 0usize;
            while start < addrs.len() {
                let end = (start + BATCH).min(addrs.len());
                let chunk = &addrs[start..end];
                let mut calls = Vec::with_capacity(chunk.len() * 2);
                for (i, a) in chunk.iter().enumerate() {
                    calls.push(json!({
                        "jsonrpc": "2.0", "id": i * 2,
                        "method": "eth_getBalance", "params": [a, "latest"]
                    }));
                    calls.push(json!({
                        "jsonrpc": "2.0", "id": i * 2 + 1,
                        "method": "eth_getTransactionCount", "params": [a, "latest"]
                    }));
                }
                let body = serde_json::to_string(&calls).unwrap_or_default();
                let mut resp = ureq::post(&self.url)
                    .set("Content-Type", "application/json")
                    .timeout(Duration::from_secs(60))
                    .send_string(&body);
                if let Err(e) = &resp {
                    eprintln!("[eth-rpc] batch error ({e}); retrying chunk once");
                    std::thread::sleep(Duration::from_secs(2));
                    resp = ureq::post(&self.url)
                        .set("Content-Type", "application/json")
                        .timeout(Duration::from_secs(60))
                        .send_string(&body);
                }
                if let Ok(response) = resp {
                    if let Ok(value) = response.into_json::<Value>() {
                        let items: Vec<&Value> = match value.as_array() {
                            Some(arr) => arr.iter().collect(),
                            None => vec![&value],
                        };
                        let mut results: Vec<Option<(u128, u64)>> = vec![None; chunk.len()];
                        for item in items {
                            let Some(id) = item.get("id").and_then(Value::as_u64) else {
                                continue;
                            };
                            let Some(result) = item.get("result") else {
                                continue;
                            };
                            let raw = result.as_str().and_then(hex_to_u128).unwrap_or(0);
                            let slot = (id / 2) as usize;
                            let Some(entry) = results.get_mut(slot) else {
                                continue;
                            };
                            let (b, n) = entry.unwrap_or((0, 0));
                            *entry = Some(if id % 2 == 0 {
                                (raw, n)
                            } else {
                                (b, u64::try_from(raw).unwrap_or(u64::MAX))
                            });
                        }
                        for (i, r) in results.into_iter().enumerate() {
                            let (balance_wei, nonce) = r.unwrap_or((0, 0));
                            out.insert(chunk[i].clone(), EthResult { balance_wei, nonce });
                        }
                    }
                }
                start = end;
            }
            out
        }
    }

    fn hex_to_u128(s: &str) -> Option<u128> {
        let s = s.strip_prefix("0x")?.trim_start_matches('0');
        if s.is_empty() {
            return Some(0);
        }
        u128::from_str_radix(s, 16).ok()
    }
}

#[cfg(feature = "rpc")]
pub use rpc::{EthResult, EthRpc};
