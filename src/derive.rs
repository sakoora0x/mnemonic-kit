//! Bitcoin address derivation across wallet standards.
//!
//! * BIP-44 (`m/44'/0'/account'/chain/i`, P2PKH),
//! * BIP-49 (`m/49'/0'/account'/chain/i`, P2SH-P2WPKH),
//! * BIP-84 (`m/84'/0'/account'/chain/i`, P2WPKH),
//! * legacy BIP-32 schemes: Multibit HD (`m/0'/chain/i`) and Bitcoin Core HD
//!   (`m/0'/chain'/i'`), with optional uncompressed public keys,
//! * Electrum 2.x/3.x standard and segwit seeds,
//! * generic BIP-44 coins (raw `hash160` keyed by SLIP-44 coin id),
//! * Bitcoin minikeys (30-character base58 and 11-character hex variants).
//!
//! All addresses are Bitcoin mainnet. Each [`DerivedAddress`] also carries the
//! output script and the WIF private key for that derivation.

use crate::{Error, Result};
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::hashes::{hash160, sha256, Hash};
use bitcoin::secp256k1::{All, PublicKey, Secp256k1, SecretKey};
use bitcoin::{Address, Network, PrivateKey};
use std::fmt::Display;

/// BIP-44, BIP-49 and BIP-84 as `(scheme name, purpose)`.
pub const SCHEMES: &[(&str, u32)] = &[("bip44", 44), ("bip49", 49), ("bip84", 84)];

/// One derived address and its private key.
#[derive(Debug, Clone)]
pub struct DerivedAddress {
    /// Scheme tag (`bip44`, `bip49`, `bip84`, `multibit-hd`, `core-hd`,
    /// `electrum`, `electrum-sw`, `coin-bip44`, ...).
    pub scheme: &'static str,
    /// Full derivation path, e.g. `m/84'/0'/0'/0/0`.
    pub path: String,
    /// Encoded address (bech32/base58 for Bitcoin; `<coin>:<h160 hex>` for
    /// [`derive_coin`]).
    pub address: String,
    /// Output script (`scriptPubKey`) bytes. For Ethereum derivations in
    /// [`crate::eth`] this holds the raw 20-byte address instead.
    pub script: Vec<u8>,
    /// WIF-encoded private key (Bitcoin mainnet).
    pub wif: Option<String>,
}

fn derr(e: impl Display) -> Error {
    Error::Derivation(e.to_string())
}

fn hard(i: u32) -> Result<ChildNumber> {
    ChildNumber::from_hardened_idx(i).map_err(derr)
}

fn normal(i: u32) -> Result<ChildNumber> {
    ChildNumber::from_normal_idx(i).map_err(derr)
}

fn h160(bytes: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(bytes).to_byte_array()
}

fn pubkey_pkh(pk: &PublicKey) -> [u8; 20] {
    h160(&pk.serialize())
}

fn pubkey_pkh_uncompressed(pk: &PublicKey) -> [u8; 20] {
    h160(&pk.serialize_uncompressed())
}

fn p2pkh_script(pkh: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(pkh);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn p2sh_script(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0xa9, 0x14];
    s.extend_from_slice(hash);
    s.push(0x87);
    s
}

fn p2wpkh_script(pkh: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(pkh);
    s
}

fn p2sh_p2wpkh_script(pk: &PublicKey) -> Vec<u8> {
    let inner = h160(&p2wpkh_script(&pubkey_pkh(pk)));
    p2sh_script(&inner)
}

fn addr_from_script(script: &[u8]) -> Result<String> {
    use bitcoin::script::ScriptBuf;
    let s = ScriptBuf::from(script.to_vec());
    Address::from_script(&s, Network::Bitcoin)
        .map(|a| a.to_string())
        .map_err(derr)
}

fn wif_string(secret: &[u8], compressed: bool) -> Option<String> {
    SecretKey::from_slice(secret).ok().map(|sk| {
        PrivateKey {
            compressed,
            network: Network::Bitcoin.into(),
            inner: sk,
        }
        .to_wif()
    })
}

/// Derive addresses on `m/purpose'/0'/account'/chain/i` for `i in 0..count`.
///
/// `purpose` 44 selects P2PKH, 49 selects P2SH-P2WPKH and 84 selects P2WPKH;
/// any other value falls back to P2WPKH and is tagged `custom`. With
/// `uncompressed = true` every derivation uses uncompressed P2PKH scripts
/// instead (pre-2012 wallet style).
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_scheme(
    seed: &[u8],
    purpose: u32,
    account: u32,
    chain: u32,
    count: u32,
    uncompressed: bool,
) -> Result<Vec<DerivedAddress>> {
    let secp = Secp256k1::new();
    derive_scheme_ctx(&secp, seed, purpose, account, chain, count, uncompressed)
}

/// Like [`derive_scheme`], but reuses a caller-provided secp256k1 context.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_scheme_ctx(
    secp: &Secp256k1<All>,
    seed: &[u8],
    purpose: u32,
    account: u32,
    chain: u32,
    count: u32,
    uncompressed: bool,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let account_node = master
        .derive_priv(
            secp,
            &[hard(purpose)?, hard(0)?, hard(account)?, normal(chain)?],
        )
        .map_err(derr)?;
    let scheme = match purpose {
        44 => "bip44",
        49 => "bip49",
        84 => "bip84",
        _ => "custom",
    };
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count {
        let child = account_node
            .derive_priv(secp, &[normal(i)?])
            .map_err(derr)?;
        let bytes = child.private_key.secret_bytes();
        let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
        let pk = PublicKey::from_secret_key(secp, &sk);
        let script = if uncompressed {
            p2pkh_script(&pubkey_pkh_uncompressed(&pk))
        } else {
            match purpose {
                44 => p2pkh_script(&pubkey_pkh(&pk)),
                49 => p2sh_p2wpkh_script(&pk),
                _ => p2wpkh_script(&pubkey_pkh(&pk)),
            }
        };
        let address = addr_from_script(&script)?;
        out.push(DerivedAddress {
            scheme,
            path: format!("m/{purpose}'/0'/{account}'/{chain}/{i}"),
            address,
            script,
            wif: wif_string(&bytes, !uncompressed),
        });
    }
    Ok(out)
}

/// Legacy BIP-32 schemes: Multibit HD (`hardened = false`: `m/0'/chain/i`) and
/// Bitcoin Core HD (`hardened = true`: `m/0'/chain'/i'`), P2PKH only.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_legacy(
    seed: &[u8],
    depth: u32,
    hardened: bool,
    uncompressed: bool,
) -> Result<Vec<DerivedAddress>> {
    let secp = Secp256k1::new();
    derive_legacy_ctx(&secp, seed, depth, hardened, uncompressed)
}

/// Like [`derive_legacy`], but reuses a caller-provided secp256k1 context.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_legacy_ctx(
    secp: &Secp256k1<All>,
    seed: &[u8],
    depth: u32,
    hardened: bool,
    uncompressed: bool,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let scheme = if hardened { "core-hd" } else { "multibit-hd" };
    let mut out = Vec::with_capacity(2 * depth as usize);
    for chain in 0..2u32 {
        for i in 0..depth {
            let (path_nums, path) = if hardened {
                (
                    vec![hard(0)?, hard(chain)?, hard(i)?],
                    format!("m/0'/{chain}'/{i}'"),
                )
            } else {
                (
                    vec![hard(0)?, normal(chain)?, normal(i)?],
                    format!("m/0'/{chain}/{i}"),
                )
            };
            let child = master.derive_priv(secp, &path_nums).map_err(derr)?;
            let bytes = child.private_key.secret_bytes();
            let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
            let pk = PublicKey::from_secret_key(secp, &sk);
            let script = if uncompressed {
                p2pkh_script(&pubkey_pkh_uncompressed(&pk))
            } else {
                p2pkh_script(&pubkey_pkh(&pk))
            };
            out.push(DerivedAddress {
                scheme,
                path,
                address: addr_from_script(&script)?,
                script,
                wif: wif_string(&bytes, !uncompressed),
            });
        }
    }
    Ok(out)
}

/// BIP-44, BIP-49 and BIP-84 external *and* change addresses from a single
/// master, reusing the secp256k1 context.
///
/// Returns `6 * depth` addresses: `bip44`, `bip49`, `bip84` × receive/change ×
/// index `0..depth`.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_std_all(
    secp: &Secp256k1<All>,
    seed: &[u8],
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let mut out = Vec::with_capacity((6 * depth) as usize);
    for &(name, purpose) in SCHEMES {
        let account = master
            .derive_priv(secp, &[hard(purpose)?, hard(0)?, hard(0)?])
            .map_err(derr)?;
        for chain in 0..2u32 {
            let node = account.derive_priv(secp, &[normal(chain)?]).map_err(derr)?;
            for i in 0..depth {
                let child = node.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
                let bytes = child.private_key.secret_bytes();
                let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
                let pk = PublicKey::from_secret_key(secp, &sk);
                let script = match purpose {
                    44 => p2pkh_script(&pubkey_pkh(&pk)),
                    49 => p2sh_p2wpkh_script(&pk),
                    _ => p2wpkh_script(&pubkey_pkh(&pk)),
                };
                out.push(DerivedAddress {
                    scheme: name,
                    path: format!("m/{purpose}'/0'/0'/{chain}/{i}"),
                    address: addr_from_script(&script)?,
                    script,
                    wif: wif_string(&bytes, true),
                });
            }
        }
    }
    Ok(out)
}

/// Both legacy schemes (Multibit HD and Core HD) with compressed **and**
/// uncompressed keys from a single master and a single `m/0'` node.
///
/// Returns `8 * depth` addresses.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_legacy_all(
    secp: &Secp256k1<All>,
    seed: &[u8],
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let base = master.derive_priv(secp, &[hard(0)?]).map_err(derr)?;
    let mut out = Vec::with_capacity((8 * depth) as usize);
    // Multibit HD: m/0'/chain/i (normal path).
    for chain in 0..2u32 {
        let node = base.derive_priv(secp, &[normal(chain)?]).map_err(derr)?;
        for i in 0..depth {
            let child = node.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
            push_legacy_pair(
                &mut out,
                secp,
                &child,
                "multibit-hd",
                &format!("m/0'/{chain}/{i}"),
            )?;
        }
    }
    // Core HD: m/0'/chain'/i' (hardened path).
    for chain in 0..2u32 {
        let node = base.derive_priv(secp, &[hard(chain)?]).map_err(derr)?;
        for i in 0..depth {
            let child = node.derive_priv(secp, &[hard(i)?]).map_err(derr)?;
            push_legacy_pair(
                &mut out,
                secp,
                &child,
                "core-hd",
                &format!("m/0'/{chain}'/{i}'"),
            )?;
        }
    }
    Ok(out)
}

fn push_legacy_pair(
    out: &mut Vec<DerivedAddress>,
    secp: &Secp256k1<All>,
    child: &Xpriv,
    scheme: &'static str,
    path: &str,
) -> Result<()> {
    let bytes = child.private_key.secret_bytes();
    let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
    let pk = PublicKey::from_secret_key(secp, &sk);
    let comp = p2pkh_script(&pubkey_pkh(&pk));
    let unc = p2pkh_script(&pubkey_pkh_uncompressed(&pk));
    out.push(DerivedAddress {
        scheme,
        path: path.to_string(),
        address: addr_from_script(&comp)?,
        script: comp,
        wif: wif_string(&bytes, true),
    });
    out.push(DerivedAddress {
        scheme,
        path: path.to_string(),
        address: addr_from_script(&unc)?,
        script: unc,
        wif: wif_string(&bytes, false),
    });
    Ok(())
}

/// Electrum 2.x+ seed: `PBKDF2-HMAC-SHA512(mnemonic, "electrum" + passphrase,
/// 2048)`.
#[must_use]
pub fn electrum_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let salt = format!("electrum{passphrase}");
    let v = crate::kdf::pbkdf2_hmac_sha512(mnemonic.as_bytes(), salt.as_bytes(), 2048, 64);
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&v);
    seed
}

/// Electrum 2.x/3.x addresses:
///
/// * standard seed (P2PKH): receive `m/0/i`, change `m/1/i`,
/// * segwit seed (P2WPKH): receive `m/0'/0/i`, change `m/0'/1/i`.
///
/// Returns `4 * depth` addresses.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_electrum(
    mnemonic: &str,
    passphrase: &str,
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let secp = Secp256k1::new();
    derive_electrum_ctx(&secp, mnemonic, passphrase, depth)
}

/// Like [`derive_electrum`], but reuses a caller-provided secp256k1 context.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_electrum_ctx(
    secp: &Secp256k1<All>,
    mnemonic: &str,
    passphrase: &str,
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let seed = electrum_seed(mnemonic, passphrase);
    let master = Xpriv::new_master(Network::Bitcoin, &seed).map_err(derr)?;
    let mut out = Vec::with_capacity((4 * depth) as usize);

    // Standard (P2PKH) from the master: m/0/i and m/1/i.
    for for_change in 0..2u32 {
        let node = master
            .derive_priv(secp, &[normal(for_change)?])
            .map_err(derr)?;
        for i in 0..depth {
            let child = node.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
            let bytes = child.private_key.secret_bytes();
            let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
            let pk = PublicKey::from_secret_key(secp, &sk);
            let script = p2pkh_script(&pubkey_pkh(&pk));
            out.push(DerivedAddress {
                scheme: "electrum",
                path: format!("m/{for_change}/{i}"),
                address: addr_from_script(&script)?,
                script,
                wif: wif_string(&bytes, true),
            });
        }
    }
    // Segwit (P2WPKH) from m/0': m/0'/0/i and m/0'/1/i.
    let account = master.derive_priv(secp, &[hard(0)?]).map_err(derr)?;
    for for_change in 0..2u32 {
        let node = account
            .derive_priv(secp, &[normal(for_change)?])
            .map_err(derr)?;
        for i in 0..depth {
            let child = node.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
            let bytes = child.private_key.secret_bytes();
            let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
            let pk = PublicKey::from_secret_key(secp, &sk);
            let script = p2wpkh_script(&pubkey_pkh(&pk));
            out.push(DerivedAddress {
                scheme: "electrum-sw",
                path: format!("m/0'/{for_change}/{i}"),
                address: addr_from_script(&script)?,
                script,
                wif: wif_string(&bytes, true),
            });
        }
    }
    Ok(out)
}

/// Generic BIP-44 coin derivation: `m/44'/coin'/0'/0/i`, compressed P2PKH.
///
/// The address string is reported as `<coin>:<hash160 hex>` because base58 and
/// bech32 prefixes are coin-specific; lookups key on the `hash160`.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_coin(seed: &[u8], coin: u32, depth: u32) -> Result<Vec<DerivedAddress>> {
    let secp = Secp256k1::new();
    derive_coin_ctx(&secp, seed, coin, depth)
}

/// Like [`derive_coin`], but reuses a caller-provided secp256k1 context.
///
/// # Errors
///
/// Returns [`Error::Derivation`] if the seed or derivation path is invalid.
pub fn derive_coin_ctx(
    secp: &Secp256k1<All>,
    seed: &[u8],
    coin: u32,
    depth: u32,
) -> Result<Vec<DerivedAddress>> {
    let master = Xpriv::new_master(Network::Bitcoin, seed).map_err(derr)?;
    let account = master
        .derive_priv(secp, &[hard(44)?, hard(coin)?, hard(0)?, normal(0)?])
        .map_err(derr)?;
    let mut out = Vec::with_capacity(depth as usize);
    for i in 0..depth {
        let child = account.derive_priv(secp, &[normal(i)?]).map_err(derr)?;
        let bytes = child.private_key.secret_bytes();
        let sk = SecretKey::from_slice(&bytes).map_err(derr)?;
        let pk = PublicKey::from_secret_key(secp, &sk);
        let h = pubkey_pkh(&pk);
        out.push(DerivedAddress {
            scheme: "coin-bip44",
            path: format!("m/44'/{coin}'/0'/0/{i}"),
            address: format!("{coin}:{}", hex::encode(h)),
            script: p2pkh_script(&h),
            wif: wif_string(&bytes, true),
        });
    }
    Ok(out)
}

/// All seeds a single candidate line can produce: a BIP-39 mnemonic (in the
/// requested language) and/or a 1-of-1 SLIP-39 share (whose 20/33-word length
/// cannot collide with BIP-39 word counts).
///
/// Returns `(source tag, seed bytes)` pairs; tags are `bip39`, `slip39-128`
/// and `slip39-256`.
#[must_use]
pub fn seeds_from_input(line: &str, passphrase: &str, lang: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let seed = if lang.eq_ignore_ascii_case("en") || lang.eq_ignore_ascii_case("english") {
        crate::bip39::seed_from_mnemonic(line, passphrase)
            .ok()
            .map(|s| s.to_vec())
    } else {
        crate::bip39::seed_from_mnemonic_lang(line, passphrase, lang)
            .ok()
            .map(|s| s.to_vec())
    };
    if let Some(s) = seed {
        out.push(("bip39".to_string(), s));
    }
    if crate::slip39::looks_like_share(line) {
        if let Ok(ms) = crate::slip39::share_to_master_secret(line, passphrase) {
            let tag = if ms.len() == 16 {
                "slip39-128"
            } else {
                "slip39-256"
            };
            out.push((tag.to_string(), ms));
        }
    }
    out
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Decode a Bitcoin minikey into its private key.
///
/// Two variants are recognised, both yielding compressed keys:
///
/// * 30-character base58 (Casascius / Electrum / Bitcoin wiki): starts with
///   `S`; valid iff `SHA256(minikey || "?")[0] == 0x00`; key =
///   `SHA256(minikey)`.
/// * 11-character hex (Pieter Wuille original): `S` + 10 hex digits; the last
///   hex digit is the first 4 bits of `SHA256(first 10 digits)`; key =
///   `value << 8 | 1`.
#[must_use]
pub fn minikey_to_secret(line: &str) -> Option<SecretKey> {
    let m = line.trim();
    if m.len() == 30 && m.bytes().next() == Some(b'S') && m.bytes().all(|c| B58.contains(&c)) {
        let h = sha256::Hash::hash(format!("{m}?").as_bytes()).to_byte_array();
        if h[0] != 0 {
            return None;
        }
        let k = sha256::Hash::hash(m.as_bytes()).to_byte_array();
        return SecretKey::from_slice(&k).ok();
    }
    if m.len() == 11 && m.bytes().next() == Some(b'S') {
        let hex10 = &m[1..];
        if !hex10.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let d = sha256::Hash::hash(hex10.as_bytes()).to_byte_array();
        let check = format!("{:x}", d[0] >> 4).to_uppercase();
        if check != hex10[9..10].to_uppercase() {
            return None;
        }
        // key = value * 256 + 1 where value is the 40-bit value of all 10 hex
        // digits, so value occupies bytes[26..31] and the final byte is 0x01.
        let mut bytes = [0u8; 32];
        for i in 0..5 {
            bytes[26 + i] = u8::from_str_radix(&hex10[i * 2..i * 2 + 2], 16).ok()?;
        }
        bytes[31] = 0x01;
        return SecretKey::from_slice(&bytes).ok();
    }
    None
}

/// Decode a 30-character base58 minikey into its private key bytes.
#[must_use]
pub fn minikey30_bytes(minikey: &str) -> Option<[u8; 32]> {
    let m = minikey.trim();
    if m.len() != 30 || m.bytes().next()? != b'S' || !m.bytes().all(|c| B58.contains(&c)) {
        return None;
    }
    let h = sha256::Hash::hash(format!("{m}?").as_bytes()).to_byte_array();
    if h[0] != 0 {
        return None;
    }
    let k = sha256::Hash::hash(m.as_bytes()).to_byte_array();
    Some(k)
}
