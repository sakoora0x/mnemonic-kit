//! SLIP-39 Shamir secret sharing: parse a single 1-of-1 share mnemonic and
//! decrypt its master secret.
//!
//! Supported: 128-bit shares (20 words) and 256-bit shares (33 words), both
//! extendable (`ext=1`) and non-extendable (`ext=0`) identifiers, and any
//! passphrase.
//!
//! Not supported: multi-share reconstruction (Lagrange interpolation over
//! GF(256)). Only threshold-1 shares (`group threshold = member threshold = 0`)
//! resolve directly, which covers the common single-backup case.
//!
//! Format (big-endian bit order, 10-bit words from the 1024-word list):
//! `id(15) ext(1) e(4) GI(4) Gt(4) g(4) I(4) t(4) ps(padding+8n bits) C(30)`.
//! Checksum: RS1024 polymod over `"shamir"`/`"shamir_extendable"` + all 10-bit
//! word values must equal 1. Master secret: EMS is Feistel-decrypted with
//! PBKDF2-HMAC-SHA256 rounds.

use crate::kdf::pbkdf2_hmac_sha256;
use crate::{Error, Result};
use std::collections::HashMap;
use std::sync::OnceLock;

const GEN: [u32; 10] = [
    0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009, 0x1c0c2412, 0x38086c24, 0x3090fc48,
    0x21b1f890, 0x3f3f120,
];

/// The 1024-word SLIP-39 wordlist.
pub const SLIP39_WORDS: &[&str] = &[
    "academic", "acid", "acne", "acquire", "acrobat", "activity", "actress", "adapt", "adequate",
    "adjust", "admit", "adorn", "adult", "advance", "advocate", "afraid", "again", "agency",
    "agree", "aide", "aircraft", "airline", "airport", "ajar", "alarm", "album", "alcohol",
    "alien", "alive", "alpha", "already", "alto", "aluminum", "always", "amazing", "ambition",
    "amount", "amuse", "analysis", "anatomy", "ancestor", "ancient", "angel", "angry", "animal",
    "answer", "antenna", "anxiety", "apart", "aquatic", "arcade", "arena", "argue", "armed",
    "artist", "artwork", "aspect", "auction", "august", "aunt", "average", "aviation", "avoid",
    "award", "away", "axis", "axle", "beam", "beard", "beaver", "become", "bedroom", "behavior",
    "being", "believe", "belong", "benefit", "best", "beyond", "bike", "biology", "birthday",
    "bishop", "black", "blanket", "blessing", "blimp", "blind", "blue", "body", "bolt", "boring",
    "born", "both", "boundary", "bracelet", "branch", "brave", "breathe", "briefing", "broken",
    "brother", "browser", "bucket", "budget", "building", "bulb", "bulge", "bumpy", "bundle",
    "burden", "burning", "busy", "buyer", "cage", "calcium", "camera", "campus", "canyon",
    "capacity", "capital", "capture", "carbon", "cards", "careful", "cargo", "carpet", "carve",
    "category", "cause", "ceiling", "center", "ceramic", "champion", "change", "charity", "check",
    "chemical", "chest", "chew", "chubby", "cinema", "civil", "class", "clay", "cleanup", "client",
    "climate", "clinic", "clock", "clogs", "closet", "clothes", "club", "cluster", "coal",
    "coastal", "coding", "column", "company", "corner", "costume", "counter", "course", "cover",
    "cowboy", "cradle", "craft", "crazy", "credit", "cricket", "criminal", "crisis", "critical",
    "crowd", "crucial", "crunch", "crush", "crystal", "cubic", "cultural", "curious", "curly",
    "custody", "cylinder", "daisy", "damage", "dance", "darkness", "database", "daughter",
    "deadline", "deal", "debris", "debut", "decent", "decision", "declare", "decorate", "decrease",
    "deliver", "demand", "density", "deny", "depart", "depend", "depict", "deploy", "describe",
    "desert", "desire", "desktop", "destroy", "detailed", "detect", "device", "devote", "diagnose",
    "dictate", "diet", "dilemma", "diminish", "dining", "diploma", "disaster", "discuss",
    "disease", "dish", "dismiss", "display", "distance", "dive", "divorce", "document", "domain",
    "domestic", "dominant", "dough", "downtown", "dragon", "dramatic", "dream", "dress", "drift",
    "drink", "drove", "drug", "dryer", "duckling", "duke", "duration", "dwarf", "dynamic", "early",
    "earth", "easel", "easy", "echo", "eclipse", "ecology", "edge", "editor", "educate", "either",
    "elbow", "elder", "election", "elegant", "element", "elephant", "elevator", "elite", "else",
    "email", "emerald", "emission", "emperor", "emphasis", "employer", "empty", "ending",
    "endless", "endorse", "enemy", "energy", "enforce", "engage", "enjoy", "enlarge", "entrance",
    "envelope", "envy", "epidemic", "episode", "equation", "equip", "eraser", "erode", "escape",
    "estate", "estimate", "evaluate", "evening", "evidence", "evil", "evoke", "exact", "example",
    "exceed", "exchange", "exclude", "excuse", "execute", "exercise", "exhaust", "exotic",
    "expand", "expect", "explain", "express", "extend", "extra", "eyebrow", "facility", "fact",
    "failure", "faint", "fake", "false", "family", "famous", "fancy", "fangs", "fantasy", "fatal",
    "fatigue", "favorite", "fawn", "fiber", "fiction", "filter", "finance", "findings", "finger",
    "firefly", "firm", "fiscal", "fishing", "fitness", "flame", "flash", "flavor", "flea",
    "flexible", "flip", "float", "floral", "fluff", "focus", "forbid", "force", "forecast",
    "forget", "formal", "fortune", "forward", "founder", "fraction", "fragment", "frequent",
    "freshman", "friar", "fridge", "friendly", "frost", "froth", "frozen", "fumes", "funding",
    "furl", "fused", "galaxy", "game", "garbage", "garden", "garlic", "gasoline", "gather",
    "general", "genius", "genre", "genuine", "geology", "gesture", "glad", "glance", "glasses",
    "glen", "glimpse", "goat", "golden", "graduate", "grant", "grasp", "gravity", "gray",
    "greatest", "grief", "grill", "grin", "grocery", "gross", "group", "grownup", "grumpy",
    "guard", "guest", "guilt", "guitar", "gums", "hairy", "hamster", "hand", "hanger", "harvest",
    "have", "havoc", "hawk", "hazard", "headset", "health", "hearing", "heat", "helpful", "herald",
    "herd", "hesitate", "hobo", "holiday", "holy", "home", "hormone", "hospital", "hour", "huge",
    "human", "humidity", "hunting", "husband", "hush", "husky", "hybrid", "idea", "identify",
    "idle", "image", "impact", "imply", "improve", "impulse", "include", "income", "increase",
    "index", "indicate", "industry", "infant", "inform", "inherit", "injury", "inmate", "insect",
    "inside", "install", "intend", "intimate", "invasion", "involve", "iris", "island", "isolate",
    "item", "ivory", "jacket", "jerky", "jewelry", "join", "judicial", "juice", "jump", "junction",
    "junior", "junk", "jury", "justice", "kernel", "keyboard", "kidney", "kind", "kitchen",
    "knife", "knit", "laden", "ladle", "ladybug", "lair", "lamp", "language", "large", "laser",
    "laundry", "lawsuit", "leader", "leaf", "learn", "leaves", "lecture", "legal", "legend",
    "legs", "lend", "length", "level", "liberty", "library", "license", "lift", "likely", "lilac",
    "lily", "lips", "liquid", "listen", "literary", "living", "lizard", "loan", "lobe", "location",
    "losing", "loud", "loyalty", "luck", "lunar", "lunch", "lungs", "luxury", "lying", "lyrics",
    "machine", "magazine", "maiden", "mailman", "main", "makeup", "making", "mama", "manager",
    "mandate", "mansion", "manual", "marathon", "march", "market", "marvel", "mason", "material",
    "math", "maximum", "mayor", "meaning", "medal", "medical", "member", "memory", "mental",
    "merchant", "merit", "method", "metric", "midst", "mild", "military", "mineral", "minister",
    "miracle", "mixed", "mixture", "mobile", "modern", "modify", "moisture", "moment", "morning",
    "mortgage", "mother", "mountain", "mouse", "move", "much", "mule", "multiple", "muscle",
    "museum", "music", "mustang", "nail", "national", "necklace", "negative", "nervous", "network",
    "news", "nuclear", "numb", "numerous", "nylon", "oasis", "obesity", "object", "observe",
    "obtain", "ocean", "often", "olympic", "omit", "oral", "orange", "orbit", "order", "ordinary",
    "organize", "ounce", "oven", "overall", "owner", "paces", "pacific", "package", "paid",
    "painting", "pajamas", "pancake", "pants", "papa", "paper", "parcel", "parking", "party",
    "patent", "patrol", "payment", "payroll", "peaceful", "peanut", "peasant", "pecan", "penalty",
    "pencil", "percent", "perfect", "permit", "petition", "phantom", "pharmacy", "photo", "phrase",
    "physics", "pickup", "picture", "piece", "pile", "pink", "pipeline", "pistol", "pitch",
    "plains", "plan", "plastic", "platform", "playoff", "pleasure", "plot", "plunge", "practice",
    "prayer", "preach", "predator", "pregnant", "premium", "prepare", "presence", "prevent",
    "priest", "primary", "priority", "prisoner", "privacy", "prize", "problem", "process",
    "profile", "program", "promise", "prospect", "provide", "prune", "public", "pulse", "pumps",
    "punish", "puny", "pupal", "purchase", "purple", "python", "quantity", "quarter", "quick",
    "quiet", "race", "racism", "radar", "railroad", "rainbow", "raisin", "random", "ranked",
    "rapids", "raspy", "reaction", "realize", "rebound", "rebuild", "recall", "receiver",
    "recover", "regret", "regular", "reject", "relate", "remember", "remind", "remove", "render",
    "repair", "repeat", "replace", "require", "rescue", "research", "resident", "response",
    "result", "retailer", "retreat", "reunion", "revenue", "review", "reward", "rhyme", "rhythm",
    "rich", "rival", "river", "robin", "rocky", "romantic", "romp", "roster", "round", "royal",
    "ruin", "ruler", "rumor", "sack", "safari", "salary", "salon", "salt", "satisfy", "satoshi",
    "saver", "says", "scandal", "scared", "scatter", "scene", "scholar", "science", "scout",
    "scramble", "screw", "script", "scroll", "seafood", "season", "secret", "security", "segment",
    "senior", "shadow", "shaft", "shame", "shaped", "sharp", "shelter", "sheriff", "short",
    "should", "shrimp", "sidewalk", "silent", "silver", "similar", "simple", "single", "sister",
    "skin", "skunk", "slap", "slavery", "sled", "slice", "slim", "slow", "slush", "smart", "smear",
    "smell", "smirk", "smith", "smoking", "smug", "snake", "snapshot", "sniff", "society",
    "software", "soldier", "solution", "soul", "source", "space", "spark", "speak", "species",
    "spelling", "spend", "spew", "spider", "spill", "spine", "spirit", "spit", "spray", "sprinkle",
    "square", "squeeze", "stadium", "staff", "standard", "starting", "station", "stay", "steady",
    "step", "stick", "stilt", "story", "strategy", "strike", "style", "subject", "submit", "sugar",
    "suitable", "sunlight", "superior", "surface", "surprise", "survive", "sweater", "swimming",
    "swing", "switch", "symbolic", "sympathy", "syndrome", "system", "tackle", "tactics",
    "tadpole", "talent", "task", "taste", "taught", "taxi", "teacher", "teammate", "teaspoon",
    "temple", "tenant", "tendency", "tension", "terminal", "testify", "texture", "thank", "that",
    "theater", "theory", "therapy", "thorn", "threaten", "thumb", "thunder", "ticket", "tidy",
    "timber", "timely", "ting", "tofu", "together", "tolerate", "total", "toxic", "tracks",
    "traffic", "training", "transfer", "trash", "traveler", "treat", "trend", "trial", "tricycle",
    "trip", "triumph", "trouble", "true", "trust", "twice", "twin", "type", "typical", "ugly",
    "ultimate", "umbrella", "uncover", "undergo", "unfair", "unfold", "unhappy", "union",
    "universe", "unkind", "unknown", "unusual", "unwrap", "upgrade", "upstairs", "username",
    "usher", "usual", "valid", "valuable", "vampire", "vanish", "various", "vegan", "velvet",
    "venture", "verdict", "verify", "very", "veteran", "vexed", "victim", "video", "view",
    "vintage", "violence", "viral", "visitor", "visual", "vitamins", "vocal", "voice", "volume",
    "voter", "voting", "walnut", "warmth", "warn", "watch", "wavy", "wealthy", "weapon", "webcam",
    "welcome", "welfare", "western", "width", "wildlife", "window", "wine", "wireless", "wisdom",
    "withdraw", "wits", "wolf", "woman", "work", "worthy", "wrap", "wrist", "writing", "wrote",
    "year", "yelp", "yield", "yoga", "zero",
];

fn slip39_index_map() -> &'static HashMap<&'static str, u16> {
    static MAP: OnceLock<HashMap<&'static str, u16>> = OnceLock::new();
    MAP.get_or_init(|| {
        SLIP39_WORDS
            .iter()
            .enumerate()
            .map(|(i, w)| (*w, u16::try_from(i).unwrap_or(u16::MAX)))
            .collect()
    })
}

/// Position of a SLIP-39 word in the 1024-word list.
#[must_use]
pub fn word_index(word: &str) -> Option<u16> {
    slip39_index_map().get(word.trim()).copied()
}

fn rs1024_polymod(values: &[u32]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 20;
        chk = (chk & 0x000f_ffff) << 10 ^ v;
        for (i, gen) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= gen;
            }
        }
    }
    chk
}

fn checksum_ok(cs: &str, words: &[u16]) -> bool {
    let mut values: Vec<u32> = cs.bytes().map(u32::from).collect();
    values.extend(words.iter().map(|w| u32::from(*w)));
    rs1024_polymod(&values) == 1
}

fn words_to_bits(words: &[u16]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(words.len() * 10);
    for w in words {
        for i in (0..10).rev() {
            bits.push(((w >> i) & 1) == 1);
        }
    }
    bits
}

fn bits_take(bits: &[bool], pos: usize, n: usize) -> u32 {
    let mut v = 0u32;
    for i in 0..n {
        v = (v << 1) | u32::from(bits.get(pos + i).copied().unwrap_or(false));
    }
    v
}

/// A parsed single-share SLIP-39 mnemonic.
#[derive(Debug, Clone)]
pub struct Slip39Share {
    /// Identifier shared by all shares of the same secret (15 bits).
    pub id: u16,
    /// Extendable backup flag.
    pub ext: bool,
    /// Exponent used for the PBKDF2 iteration count (`2500 << iter_exp`).
    pub iter_exp: u32,
    /// Encrypted master secret (16 or 32 bytes).
    pub ems: Vec<u8>,
}

/// Parse a 1-of-1 SLIP-39 share (space-separated words) into its encrypted
/// master secret and metadata.
///
/// # Errors
///
/// Returns [`Error::InvalidSlip39`] for wrong word counts, unknown words, a
/// bad checksum, non-zero padding, or multi-member shares.
pub fn parse_share(sentence: &str) -> Result<Slip39Share> {
    let ws: Vec<&str> = sentence.split_whitespace().collect();
    let nwords = ws.len();
    let (ms_bits, total_bits) = match nwords {
        20 => (128usize, 200usize),
        33 => (256usize, 330usize),
        _ => {
            return Err(Error::InvalidSlip39(format!(
                "share must be 20 words (128-bit) or 33 words (256-bit), got {nwords}"
            )))
        }
    };
    let words: Vec<u16> = ws
        .iter()
        .map(|w| word_index(w).ok_or_else(|| Error::InvalidSlip39(format!("unknown word: {w}"))))
        .collect::<Result<_>>()?;

    let bits = words_to_bits(&words);
    let id = bits_take(&bits, 0, 15) as u16;
    let ext = bits[15];
    let cs: &str = if ext { "shamir_extendable" } else { "shamir" };
    if !checksum_ok(cs, &words) {
        return Err(Error::InvalidSlip39("invalid checksum".to_string()));
    }
    let iter_exp = bits_take(&bits, 16, 4);
    // GI, Gt, g, I, t (4 bits each). A 1-of-1 share has Gt = 0 and t = 0.
    let gt = bits_take(&bits, 24, 4);
    let t = bits_take(&bits, 36, 4);
    if gt != 0 || t != 0 {
        return Err(Error::InvalidSlip39(format!(
            "multi-share scheme (group threshold {gt}+1, member threshold {t}+1) is not supported"
        )));
    }

    // Padded share value: zero padding (MSB side, nearest multiple of 10),
    // 8*ms_bytes data bits, then the 30-bit checksum.
    let n_bytes = ms_bits / 8;
    let ps_start = 40usize;
    let pad_len = total_bits - 40 - 30 - n_bytes * 8;
    for p in 0..pad_len {
        if bits[ps_start + p] {
            return Err(Error::InvalidSlip39(
                "invalid padding (non-zero pad bits)".to_string(),
            ));
        }
    }
    let mut ems = vec![0u8; n_bytes];
    for b in 0..n_bytes {
        for i in 0..8 {
            if bits[ps_start + pad_len + b * 8 + i] {
                ems[b] |= 1 << (7 - i);
            }
        }
    }
    Ok(Slip39Share {
        id,
        ext,
        iter_exp,
        ems,
    })
}

/// Decrypt the encrypted master secret of a parsed share (Feistel network with
/// PBKDF2-HMAC-SHA256 round functions).
#[must_use]
pub fn decrypt_master(share: &Slip39Share, passphrase: &str) -> Vec<u8> {
    let n = share.ems.len();
    let half = n / 2;
    let mut salt_prefix = Vec::new();
    if !share.ext {
        salt_prefix.extend_from_slice(b"shamir");
        salt_prefix.extend_from_slice(&share.id.to_be_bytes());
    }
    let iterations = 2500u32 << share.iter_exp;
    let mut left = share.ems[..half].to_vec();
    let mut right = share.ems[half..].to_vec();
    for i in (0..4u8).rev() {
        let mut pw = vec![i];
        pw.extend_from_slice(passphrase.as_bytes());
        let mut salt = salt_prefix.clone();
        salt.extend_from_slice(&right);
        let f = pbkdf2_hmac_sha256(&pw, &salt, iterations, half);
        let next_left = right.clone();
        let next_right: Vec<u8> = (0..half).map(|j| left[j] ^ f[j]).collect();
        (left, right) = (next_left, next_right);
    }
    let mut ms = right;
    ms.extend_from_slice(&left);
    ms
}

/// Full path: share sentence + passphrase -> master secret bytes (16 or 32).
///
/// # Errors
///
/// Returns [`Error::InvalidSlip39`] when the share cannot be parsed.
pub fn share_to_master_secret(sentence: &str, passphrase: &str) -> Result<Vec<u8>> {
    let share = parse_share(sentence)?;
    Ok(decrypt_master(&share, passphrase))
}

/// True when the line has a SLIP-39 1-of-1 share word count (20 or 33),
/// before wordlist/checksum validation.
#[must_use]
pub fn looks_like_share(line: &str) -> bool {
    matches!(line.split_whitespace().count(), 20 | 33)
}
