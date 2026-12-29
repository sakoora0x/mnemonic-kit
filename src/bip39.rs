//! BIP-39 word handling: wordlists, checksum validation, missing-word
//! enumeration and seed derivation.
//!
//! All ten official BIP-39 languages are supported through the [`bip39`]
//! crate's wordlists. For wordlists outside the specification (e.g. custom
//! Russian lists) [`seed_from_mnemonic_lang`] falls back to direct
//! `PBKDF2-HMAC-SHA512(sentence, "mnemonic" + passphrase, 2048)` derivation,
//! which is language-independent.

use crate::kdf::pbkdf2_hmac_sha512;
use crate::{Error, Result};
use sha2::{Digest, Sha256};

pub use ::bip39::Language;

/// Map a language tag (case-insensitive) to a [`Language`].
///
/// Accepted tags: `en`, `zhs`/`zh_cn`, `zht`/`zh_tw`, `fr`, `it`, `ja`, `ko`,
/// `cs`, `es`, `pt`, plus the full English names and `chinese_simplified` /
/// `chinese_traditional`.
#[must_use]
pub fn language_of(tag: &str) -> Option<Language> {
    let t = tag.trim().to_ascii_lowercase();
    Some(match t.as_str() {
        "en" | "english" => Language::English,
        "zhs" | "zh_cn" | "chinese_simplified" => Language::SimplifiedChinese,
        "zht" | "zh_tw" | "chinese_traditional" => Language::TraditionalChinese,
        "fr" | "french" => Language::French,
        "it" | "italian" => Language::Italian,
        "ja" | "japanese" => Language::Japanese,
        "ko" | "korean" => Language::Korean,
        "cs" | "czech" => Language::Czech,
        "es" | "spanish" => Language::Spanish,
        "pt" | "portuguese" => Language::Portuguese,
        _ => return None,
    })
}

/// The 2048-word BIP-39 list for a language.
#[must_use]
pub fn wordlist(language: Language) -> &'static [&'static str] {
    language.word_list()
}

/// The 2048-word list for a language tag, if it is an official BIP-39
/// language.
#[must_use]
pub fn wordlist_lang(tag: &str) -> Option<&'static [&'static str]> {
    Some(wordlist(language_of(tag)?))
}

/// True for the five valid BIP-39 phrase lengths: 12, 15, 18, 21 or 24.
#[must_use]
pub fn is_valid_word_count(n: usize) -> bool {
    matches!(n, 12 | 15 | 18 | 21 | 24)
}

/// Position of `word` in a language's wordlist (`0..2048`).
#[must_use]
pub fn word_to_index(word: &str, language: Language) -> Option<u16> {
    wordlist(language)
        .iter()
        .position(|w| *w == word)
        .and_then(|i| u16::try_from(i).ok())
}

/// Cheap validation: valid word count and every word in the language's list
/// (does not check the checksum).
#[must_use]
pub fn words_valid(mnemonic: &str, language: Language) -> bool {
    let list = wordlist(language);
    let mut n = 0usize;
    for word in mnemonic.split_whitespace() {
        if !list.contains(&word) {
            return false;
        }
        n += 1;
    }
    is_valid_word_count(n)
}

/// Full BIP-39 validation: word membership, length and checksum.
#[must_use]
pub fn mnemonic_valid(mnemonic: &str, language: Language) -> bool {
    ::bip39::Mnemonic::parse_in_normalized(language, mnemonic).is_ok()
}

/// Map a mnemonic to its word indices (validates word membership and count,
/// not the checksum).
pub fn mnemonic_to_indices(mnemonic: &str, language: Language) -> Result<Vec<u16>> {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if !is_valid_word_count(words.len()) {
        return Err(Error::InvalidWordCount(words.len()));
    }
    let list = wordlist(language);
    let mut out = Vec::with_capacity(words.len());
    for word in words {
        let idx = list
            .iter()
            .position(|w| *w == word)
            .ok_or_else(|| Error::UnknownWord(word.to_string()))?;
        out.push(u16::try_from(idx).map_err(|_| Error::UnknownWord(word.to_string()))?);
    }
    Ok(out)
}

/// Render word indices back to a space-separated mnemonic.
pub fn indices_to_mnemonic(indices: &[u16], language: Language) -> Result<String> {
    let list = wordlist(language);
    let mut words = Vec::with_capacity(indices.len());
    for &idx in indices {
        let word = list.get(idx as usize).ok_or(Error::WordIndexOutOfRange {
            index: idx as usize,
        })?;
        words.push(*word);
    }
    Ok(words.join(" "))
}

/// True if `indices` (a complete 12/15/18/21/24-word phrase) satisfies the
/// BIP-39 checksum.
///
/// The checksum construction is language-independent: it operates on the
/// 11-bit word indices only.
#[must_use]
pub fn order_valid(indices: &[u16]) -> bool {
    let w = indices.len();
    if !is_valid_word_count(w) {
        return false;
    }
    let cs = w / 3;
    let ent_len = (w * 11 - cs) / 8;
    let mut ent = vec![0u8; ent_len];
    for (i, &idx) in indices.iter().enumerate().take(w - 1) {
        for b in 0..11usize {
            if (idx >> (10 - b)) & 1 == 1 {
                let pos = i * 11 + b;
                ent[pos / 8] |= 1 << (7 - (pos % 8));
            }
        }
    }
    let last = indices[w - 1];
    for b in 0..(11 - cs) {
        if (last >> (10 - b)) & 1 == 1 {
            let pos = (w - 1) * 11 + b;
            ent[pos / 8] |= 1 << (7 - (pos % 8));
        }
    }
    let digest = Sha256::digest(&ent);
    u16::from(digest[0] >> (8 - cs)) == last & ((1 << cs) - 1)
}

/// All words (`0..2048`) that keep the BIP-39 checksum valid when inserted at
/// zero-based `position` into a phrase whose remaining words are `known`.
///
/// A 12-word phrase usually yields 128 candidates for one missing word (8 for
/// a 24-word phrase).
pub fn missing_word_candidates(known: &[u16], position: usize) -> Result<Vec<u16>> {
    let total = known.len() + 1;
    if !is_valid_word_count(total) {
        return Err(Error::InvalidWordCount(total));
    }
    if position > known.len() {
        return Err(Error::InvalidPosition {
            position,
            inserted: total,
        });
    }
    let mut out = Vec::new();
    let mut order = Vec::with_capacity(total);
    for candidate in 0..2048u16 {
        order.clear();
        order.extend_from_slice(&known[..position]);
        order.push(candidate);
        order.extend_from_slice(&known[position..]);
        if order_valid(&order) {
            out.push(candidate);
        }
    }
    Ok(out)
}

/// BIP-39 seed for an English mnemonic (validates the checksum).
pub fn seed_from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<[u8; 64]> {
    let parsed = ::bip39::Mnemonic::parse_in_normalized(Language::English, mnemonic)
        .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;
    Ok(parsed.to_seed(passphrase))
}

/// Language-aware BIP-39 seed.
///
/// Official language tags are validated and parsed with the `bip39` crate. Any
/// other tag (custom wordlists) falls back to direct PBKDF2 derivation, which
/// is language-independent.
pub fn seed_from_mnemonic_lang(mnemonic: &str, passphrase: &str, lang: &str) -> Result<[u8; 64]> {
    if let Some(language) = language_of(lang) {
        let parsed = ::bip39::Mnemonic::parse_in_normalized(language, mnemonic)
            .map_err(|e| Error::InvalidMnemonic(e.to_string()))?;
        return Ok(parsed.to_seed(passphrase));
    }
    Ok(seed_from_sentence(mnemonic, passphrase))
}

/// Direct BIP-39 seed derivation from a whitespace-normalized sentence
/// (`PBKDF2-HMAC-SHA512(sentence, "mnemonic" + passphrase, 2048)`), without
/// checksum validation. Used for custom wordlists and fast paths.
#[must_use]
pub fn seed_from_sentence(sentence: &str, passphrase: &str) -> [u8; 64] {
    let norm: String = sentence.split_whitespace().collect::<Vec<_>>().join(" ");
    let salt = format!("mnemonic{passphrase}");
    let v = pbkdf2_hmac_sha512(norm.as_bytes(), salt.as_bytes(), 2048, 64);
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&v);
    seed
}
