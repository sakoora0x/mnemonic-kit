//! # mnemonic-kit
//!
//! BIP-39 / SLIP-39 mnemonic primitives and multi-scheme HD address
//! derivation for Bitcoin and Ethereum.
//!
//! The crate is a plain library (plus a small CLI) containing only reusable
//! cryptographic building blocks:
//!
//! * [`bip39`] — wordlists, checksum validation, missing-word enumeration and
//!   seed derivation in every official BIP-39 language;
//! * [`slip39`] — parsing and decryption of single 1-of-1 SLIP-39 shares;
//! * `derive` — BIP-44/49/84, legacy Multibit/Core HD, Electrum 2.x, generic
//!   BIP-44 coin and minikey derivation;
//! * [`eth`] — Ethereum address derivation (and an optional batched JSON-RPC
//!   balance/nonce checker behind the `rpc` feature);
//! * [`kdf`] — the PBKDF2 helpers used by the mnemonic schemes.

pub mod bip39;
pub mod derive;
pub mod eth;
pub mod kdf;
pub mod slip39;

use thiserror::Error;

/// Errors returned by this crate.
#[derive(Debug, Error)]
pub enum Error {
    /// A word is not part of the requested BIP-39 wordlist.
    #[error("unknown BIP-39 word: {0}")]
    UnknownWord(String),
    /// The mnemonic failed checksum/length validation.
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),
    /// A BIP-39 phrase must have 12, 15, 18, 21 or 24 words.
    #[error("invalid BIP-39 word count: {0}")]
    InvalidWordCount(usize),
    /// A BIP-39 word index must be in `0..2048`.
    #[error("word index {index} out of range (0..2048)")]
    WordIndexOutOfRange {
        /// The offending index.
        index: usize,
    },
    /// The missing-word position is outside the phrase.
    #[error("position {position} is out of range for a phrase with {inserted} word(s)")]
    InvalidPosition {
        /// The requested zero-based position.
        position: usize,
        /// The total phrase length (known words + 1).
        inserted: usize,
    },
    /// A SLIP-39 share failed format/checksum validation.
    #[error("invalid SLIP-39 share: {0}")]
    InvalidSlip39(String),
    /// A BIP-32 key derivation step failed.
    #[error("key derivation failed: {0}")]
    Derivation(String),
    /// An input could not be interpreted.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Convenience result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
