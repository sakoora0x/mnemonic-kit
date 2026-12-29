//! `mnemonic-kit` command-line interface.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use mnemonic_kit::bip39::{
    indices_to_mnemonic, language_of, missing_word_candidates, mnemonic_to_indices, mnemonic_valid,
    seed_from_mnemonic_lang, Language,
};
use mnemonic_kit::derive::{
    derive_coin_ctx, derive_electrum_ctx, derive_legacy_all, derive_std_all, seeds_from_input,
};
use mnemonic_kit::eth::derive_eth_ctx;
use std::io::Write;

#[derive(Parser)]
#[command(
    name = "mnemonic-kit",
    version,
    about = "BIP-39 / SLIP-39 mnemonic and HD derivation tool"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate a BIP-39 mnemonic (wordlist + checksum)
    Validate {
        /// mnemonic words (quoted string or separate args)
        words: Vec<String>,
        /// language tag (en, zhs, zht, fr, it, ja, ko, cs, es, pt)
        #[arg(long, default_value = "en")]
        language: String,
    },
    /// Print the BIP-39 seed as hex
    Seed {
        /// mnemonic words
        words: Vec<String>,
        /// BIP-39 passphrase
        #[arg(long, default_value = "")]
        passphrase: String,
        /// language tag
        #[arg(long, default_value = "en")]
        language: String,
    },
    /// List words that complete a phrase with one missing word
    MissingWord {
        /// the known words, in order
        words: Vec<String>,
        /// 1-based position of the missing word (default: last)
        #[arg(long)]
        position: Option<usize>,
        /// print complete candidate mnemonics instead of the single word
        #[arg(long)]
        full: bool,
        /// language tag
        #[arg(long, default_value = "en")]
        language: String,
    },
    /// Derive addresses from a BIP-39 mnemonic or 1-of-1 SLIP-39 share
    Derive {
        /// mnemonic or SLIP-39 share words
        words: Vec<String>,
        /// BIP-39 / SLIP-39 passphrase
        #[arg(long, default_value = "")]
        passphrase: String,
        /// addresses per chain 0..depth
        #[arg(long, default_value_t = 5)]
        depth: u32,
        /// language tag
        #[arg(long, default_value = "en")]
        language: String,
        /// skip standard BIP-44/49/84 receive+change addresses
        #[arg(long)]
        no_std: bool,
        /// also derive Multibit HD / Core HD (compressed + uncompressed)
        #[arg(long)]
        legacy: bool,
        /// also derive Electrum 2.x/3.x standard + segwit addresses
        #[arg(long)]
        electrum: bool,
        /// also derive m/44'/60'/0'/0/i Ethereum addresses
        #[arg(long)]
        eth: bool,
        /// also derive BIP-44 addresses for this SLIP-44 coin id (repeatable)
        #[arg(long)]
        coin: Vec<u32>,
    },
}

fn split_words(args: &[String]) -> Vec<String> {
    if args.len() == 1 && args[0].contains(' ') {
        args[0]
            .split_whitespace()
            .map(ToString::to_string)
            .collect()
    } else {
        args.to_vec()
    }
}

fn lang_or_err(tag: &str) -> Result<Language> {
    language_of(tag).with_context(|| format!("unknown official BIP-39 language '{tag}'"))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Validate { words, language } => {
            let mnemonic = split_words(&words).join(" ");
            let lang = lang_or_err(&language)?;
            if mnemonic_valid(&mnemonic, lang) {
                println!("valid");
                Ok(())
            } else {
                bail!("invalid {language} BIP-39 mnemonic")
            }
        }
        Cmd::Seed {
            words,
            passphrase,
            language,
        } => {
            let mnemonic = split_words(&words).join(" ");
            let seed = seed_from_mnemonic_lang(&mnemonic, &passphrase, &language)?;
            println!("{}", hex::encode(seed));
            Ok(())
        }
        Cmd::MissingWord {
            words,
            position,
            full,
            language,
        } => {
            let lang = lang_or_err(&language)?;
            let known = mnemonic_to_indices(&split_words(&words).join(" "), lang)?;
            let pos = position.map_or(known.len(), |p| p.saturating_sub(1));
            let cands = missing_word_candidates(&known, pos)?;
            if full {
                let mut order = Vec::with_capacity(known.len() + 1);
                for &c in &cands {
                    order.clear();
                    order.extend_from_slice(&known[..pos]);
                    order.push(c);
                    order.extend_from_slice(&known[pos..]);
                    println!("{}", indices_to_mnemonic(&order, lang)?);
                }
            } else {
                println!("{}", cands.len());
                let list = mnemonic_kit::bip39::wordlist(lang);
                for &c in &cands {
                    println!("{}", list[c as usize]);
                }
            }
            Ok(())
        }
        Cmd::Derive {
            words,
            passphrase,
            depth,
            language,
            no_std,
            legacy,
            electrum,
            eth,
            coin,
        } => {
            let line = split_words(&words).join(" ");
            let seeds = seeds_from_input(&line, &passphrase, &language);
            if seeds.is_empty() {
                bail!("input is not a valid BIP-39 mnemonic or 1-of-1 SLIP-39 share");
            }
            let secp = bitcoin::secp256k1::Secp256k1::new();
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            for (tag, seed) in &seeds {
                if !no_std {
                    for d in derive_std_all(&secp, seed, depth)? {
                        writeln!(
                            out,
                            "{tag}\t{}\t{}\t{}\t{}",
                            d.scheme,
                            d.path,
                            d.address,
                            d.wif.as_deref().unwrap_or("-")
                        )?;
                    }
                }
                if legacy {
                    for d in derive_legacy_all(&secp, seed, depth)? {
                        writeln!(
                            out,
                            "{tag}\t{}\t{}\t{}\t{}",
                            d.scheme,
                            d.path,
                            d.address,
                            d.wif.as_deref().unwrap_or("-")
                        )?;
                    }
                }
                if electrum && tag == "bip39" {
                    for d in derive_electrum_ctx(&secp, &line, &passphrase, depth)? {
                        writeln!(
                            out,
                            "{tag}\t{}\t{}\t{}\t{}",
                            d.scheme,
                            d.path,
                            d.address,
                            d.wif.as_deref().unwrap_or("-")
                        )?;
                    }
                }
                if eth {
                    for d in derive_eth_ctx(&secp, seed, depth)? {
                        writeln!(
                            out,
                            "{tag}\t{}\t{}\t{}\t{}",
                            d.scheme,
                            d.path,
                            d.address,
                            d.wif.as_deref().unwrap_or("-")
                        )?;
                    }
                }
                for &coin_id in &coin {
                    for d in derive_coin_ctx(&secp, seed, coin_id, depth)? {
                        writeln!(
                            out,
                            "{tag}\t{}\t{}\t{}\t{}",
                            d.scheme,
                            d.path,
                            d.address,
                            d.wif.as_deref().unwrap_or("-")
                        )?;
                    }
                }
            }
            out.flush()?;
            Ok(())
        }
    }
}
