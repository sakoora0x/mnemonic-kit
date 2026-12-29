//! Known-answer tests: BIP-44/49/84 vectors, checksum behaviour, missing-word
//! enumeration, SLIP-39 vectors, Ethereum derivation, minikeys and
//! multi-language BIP-39 support.

use bitcoin::hashes::{hash160, Hash};
use mnemonic_kit::bip39::{
    indices_to_mnemonic, language_of, missing_word_candidates, mnemonic_to_indices, mnemonic_valid,
    order_valid, seed_from_mnemonic, word_to_index, wordlist_lang, words_valid, Language,
};
use mnemonic_kit::derive::{
    derive_coin, derive_legacy, derive_scheme, derive_std_all, minikey_to_secret, SCHEMES,
};
use mnemonic_kit::eth::{address, derive_eth, keccak256};
use mnemonic_kit::slip39::{share_to_master_secret, word_index};
use mnemonic_kit::Error;

const ABANDON: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex_str(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn abandon_mnemonic_is_checksum_valid() {
    assert!(mnemonic_valid(ABANDON, Language::English));
    let idx = mnemonic_to_indices(ABANDON, Language::English).unwrap();
    assert!(order_valid(&idx));
    assert_eq!(
        indices_to_mnemonic(&idx, Language::English).unwrap(),
        ABANDON
    );
}

#[test]
fn bip44_49_84_test_vectors() {
    let seed = seed_from_mnemonic(ABANDON, "").unwrap();
    let mut got = Vec::new();
    for &(_, purpose) in SCHEMES {
        for d in derive_scheme(&seed, purpose, 0, 0, 1, false).unwrap() {
            got.push((purpose, d.address));
        }
    }
    let expected = [
        (44u32, "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"),
        (49, "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"),
        (84, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
    ];
    for (purpose, want) in expected {
        assert!(
            got.contains(&(purpose, want.to_string())),
            "missing {want} for purpose {purpose}: {got:?}"
        );
    }
}

#[test]
fn legacy_vectors_and_uncompressed() {
    let seed = seed_from_mnemonic(ABANDON, "").unwrap();
    let comp = derive_scheme(&seed, 44, 0, 0, 1, false).unwrap();
    let uncomp = derive_scheme(&seed, 44, 0, 0, 1, true).unwrap();
    assert_ne!(comp[0].address, uncomp[0].address);
    for hardened in [false, true] {
        let rows = derive_legacy(&seed, 3, hardened, false).unwrap();
        assert_eq!(rows.len(), 6);
        assert!(rows[0].address.starts_with('1'));
        assert!(rows[1].path.contains("'/") || rows[1].path.contains('/'));
    }
}

#[test]
fn derive_std_all_counts_and_paths() {
    let seed = seed_from_mnemonic(ABANDON, "").unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let rows = derive_std_all(&secp, &seed, 2).unwrap();
    assert_eq!(rows.len(), 12);
    assert!(rows.iter().any(|d| d.path == "m/84'/0'/0'/1/1"));
}

#[test]
fn missing_last_word_gives_exactly_128() {
    let idx = mnemonic_to_indices(ABANDON, Language::English).unwrap();
    let cands = missing_word_candidates(&idx[..11], 11).unwrap();
    assert_eq!(cands.len(), 128);
    assert!(
        cands.contains(&idx[11]),
        "true last word must be a candidate"
    );
    for &c in &cands {
        let mut order = idx[..11].to_vec();
        order.push(c);
        assert!(order_valid(&order));
    }
}

#[test]
fn missing_word_24_gives_exactly_8() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
    let idx = mnemonic_to_indices(mnemonic, Language::English).unwrap();
    assert_eq!(idx.len(), 24);
    let cands = missing_word_candidates(&idx[..23], 23).unwrap();
    assert_eq!(cands.len(), 8);
    assert!(cands.contains(&idx[23]));
}

#[test]
fn missing_word_rejects_bad_position() {
    let idx = mnemonic_to_indices(ABANDON, Language::English).unwrap();
    assert!(matches!(
        missing_word_candidates(&idx[..11], 12),
        Err(Error::InvalidPosition { .. })
    ));
}

#[test]
fn shuffled_order_mostly_invalid() {
    let mnemonic =
        "sport dismiss amount diary fashion spirit slide breeze cradle cloth board erosion";
    let idx = mnemonic_to_indices(mnemonic, Language::English).unwrap();
    assert!(order_valid(&idx));
    let mut shuffled = idx.clone();
    shuffled.swap(0, 5);
    shuffled.swap(3, 9);
    assert!(!order_valid(&shuffled));
}

// --- SLIP-39 ---------------------------------------------------------------

// Vectors generated with the reference python-shamir-mnemonic implementation
// (master secret 0102...10 / 0102...20, passphrase "TREZOR", 1-of-1 groups).

#[test]
fn slip39_128bit_1of1_vector() {
    let m = "invasion steady academic academic bolt pickup charity lily sidewalk birthday pickup flame boring work writing bike manager phantom antenna database";
    assert_eq!(
        share_to_master_secret(m, "TREZOR").unwrap(),
        hex("0102030405060708090a0b0c0d0e0f10")
    );
    assert_ne!(
        share_to_master_secret(m, "").unwrap(),
        hex("0102030405060708090a0b0c0d0e0f10")
    );
}

#[test]
fn slip39_256bit_1of1_vector() {
    let m = "taxi upstairs academic academic ajar space grumpy formal sharp season home merit crystal solution scholar legend webcam leaf overall apart axle payroll deny broken emperor frozen python plot thumb excuse yoga genuine perfect";
    assert_eq!(
        share_to_master_secret(m, "TREZOR").unwrap(),
        hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
    );
}

#[test]
fn slip39_extendable_vectors() {
    let m128 = "bundle email academic academic crystal fragment disease away join petition ruin spine gather metric wine usual prize fantasy exceed best";
    assert_eq!(
        share_to_master_secret(m128, "TREZOR").unwrap(),
        hex("0102030405060708090a0b0c0d0e0f10")
    );
    let m256 = "reunion email academic academic arena rumor glad deadline overall epidemic fantasy entrance focus steady domestic payroll rainbow strike kernel mama guilt afraid pistol machine clock leader away scout best username merit away august";
    assert_eq!(
        share_to_master_secret(m256, "TREZOR").unwrap(),
        hex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20")
    );
}

#[test]
fn slip39_bad_checksum_rejected() {
    let m = "invasion steady academic academic bolt pickup charity lily sidewalk birthday pickup flame boring work writing bike manager phantom antenna keyboard";
    assert!(share_to_master_secret(m, "TREZOR").is_err());
}

#[test]
fn slip39_master_secret_derives_bip44() {
    let m = "invasion steady academic academic bolt pickup charity lily sidewalk birthday pickup flame boring work writing bike manager phantom antenna database";
    let ms = share_to_master_secret(m, "TREZOR").unwrap();
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let addrs = derive_std_all(&secp, &ms, 1).unwrap();
    assert!(!addrs.is_empty());
}

#[test]
fn slip39_wordlist_complete() {
    assert_eq!(word_index("academic"), Some(0));
    assert_eq!(word_index("zero"), Some(1023));
    assert!(word_index("abandon").is_none());
}

// --- Ethereum --------------------------------------------------------------

#[test]
fn eth_bip44_vector_bip32_seed() {
    let seed = hex("000102030405060708090a0b0c0d0e0f");
    let addrs = derive_eth(&seed, 1).unwrap();
    assert_eq!(
        addrs[0].address,
        "0x022b971dff0c43305e691ded7a14367af19d6407"
    );
    assert_eq!(addrs[0].path, "m/44'/60'/0'/0/0");
}

#[test]
fn eth_bip44_abandon_about() {
    let seed = seed_from_mnemonic(ABANDON, "").unwrap();
    let addrs = derive_eth(&seed, 1).unwrap();
    assert_eq!(
        addrs[0].address,
        "0x9858effd232b4033e47d90003d41ec34ecaeda94"
    );
}

#[test]
fn keccak_known_vector() {
    let h = keccak256(b"");
    assert_eq!(
        hex_str(&h),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let sk = bitcoin::secp256k1::SecretKey::from_slice(&hex(
        "0000000000000000000000000000000000000000000000000000000000000001",
    ))
    .unwrap();
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
    let a = address(&pk);
    assert!(a.starts_with("0x") && a.len() == 42);
}

// --- Minikeys --------------------------------------------------------------

#[test]
fn minikey30_vector() {
    let mk = "S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy";
    let sk = minikey_to_secret(mk).expect("valid 30-char minikey");
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
    assert_eq!(
        btc_p2pkh(&pk.serialize()),
        "1PZuicD1ACRfBuKEgp2XaJhVvnwpeETDyn"
    );
    assert_eq!(
        btc_p2pkh(&pk.serialize_uncompressed()),
        "1CciesT23BNionJeXrbxmjc7ywfiyM4oLW"
    );
}

#[test]
fn minikey11_vector() {
    let mk = "Sbd06671ad1";
    let sk = minikey_to_secret(mk).expect("valid 11-char minikey");
    let bytes = sk.secret_bytes();
    assert_eq!(bytes[31], 0x01, "11-char minikey keys end in 0x01");
    assert_eq!(hex_str(&bytes[26..31]), "bd06671ad1");
    assert!(minikey_to_secret("Sbd06671ad2").is_none());
}

// --- Coins and languages ---------------------------------------------------

#[test]
fn coin_derivation_smoke() {
    let seed = seed_from_mnemonic(ABANDON, "").unwrap();
    let addrs = derive_coin(&seed, 2, 3).unwrap(); // Litecoin coin id 2
    assert_eq!(addrs.len(), 3);
    assert!(addrs[0].address.starts_with("2:"));
    assert_eq!(addrs[0].path, "m/44'/2'/0'/0/0");
}

#[test]
fn multi_language_wordlists() {
    for lang in ["en", "ja", "fr", "it", "cs", "es", "pt", "ko", "zhs", "zht"] {
        assert!(language_of(lang).is_some(), "language {lang}");
        assert_eq!(wordlist_lang(lang).unwrap().len(), 2048, "language {lang}");
    }
    let ja = "あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん あいこくしん";
    assert!(words_valid(ja, Language::Japanese));
    assert!(!words_valid(ja, Language::English));
    assert_eq!(word_to_index("あいこくしん", Language::Japanese), Some(0));
    assert!(word_to_index("あいこくしん", Language::English).is_none());
    assert!(mnemonic_valid(ABANDON, Language::English));
}

// --- helpers ---------------------------------------------------------------

fn btc_p2pkh(pk_ser: &[u8]) -> String {
    let h = hash160::Hash::hash(pk_ser).to_byte_array();
    let mut payload = vec![0x00u8];
    payload.extend_from_slice(&h);
    base58check(&payload)
}

fn base58check(payload: &[u8]) -> String {
    use bitcoin::hashes::sha256;
    let mut data = payload.to_vec();
    let h1 = sha256::Hash::hash(data.as_slice()).to_byte_array();
    let h2 = sha256::Hash::hash(&h1).to_byte_array();
    data.extend_from_slice(&h2[..4]);
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    let mut num = data.clone();
    while num.iter().any(|&x| x != 0) {
        let mut rem: u32 = 0;
        let mut next: Vec<u8> = Vec::with_capacity(num.len());
        for &x in &num {
            let cur = rem * 256 + u32::from(x);
            next.push((cur / 58) as u8);
            rem = cur % 58;
        }
        while next.first() == Some(&0) {
            next.remove(0);
        }
        digits.push(A[rem as usize]);
        num = next;
    }
    for &b in payload {
        if b == 0 {
            digits.push(A[0]);
        } else {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap()
}
