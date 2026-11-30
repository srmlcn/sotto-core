use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::root::RootKey;

/// Words in a Sotto recovery phrase (256 bits of entropy plus an 8-bit checksum).
pub const PHRASE_WORDS: usize = 24;

/// A 24-word BIP-39 recovery phrase (English word list). Wiped on drop; `Debug` is
/// redacted.
#[derive(Clone)]
pub struct RecoveryPhrase(Mnemonic);

impl RecoveryPhrase {
    /// A fresh phrase from the operating system's CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        crate::random(entropy.as_mut())?;
        let m = Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
            .map_err(|e| Error::InvalidPhrase(e.to_string()))?;
        Ok(Self(m))
    }

    /// Parses words the user typed. Case and extra whitespace are ignored. Error messages
    /// point at the problem by position and never echo the words.
    pub fn from_words<S: AsRef<str>>(words: &[S]) -> Result<Self> {
        let words: Vec<Zeroizing<String>> = words
            .iter()
            .flat_map(|w| {
                w.as_ref()
                    .split_whitespace()
                    .map(|p| Zeroizing::new(p.to_lowercase()))
                    .collect::<Vec<_>>()
            })
            .collect();
        if words.len() != PHRASE_WORDS {
            return Err(Error::InvalidPhrase(format!(
                "a recovery phrase has {PHRASE_WORDS} words, got {}",
                words.len()
            )));
        }
        let mut joined = Zeroizing::new(String::with_capacity(words.len() * 9));
        for (i, w) in words.iter().enumerate() {
            if i > 0 {
                joined.push(' ');
            }
            joined.push_str(w);
        }
        Mnemonic::parse_in_normalized(Language::English, &joined)
            .map(Self)
            .map_err(|e| {
                Error::InvalidPhrase(match e {
                    bip39::Error::UnknownWord(i) => {
                        format!("word {} isn't in the recovery word list", i + 1)
                    }
                    bip39::Error::InvalidChecksum => "these words don't form a valid recovery \
                        phrase. Check for a typo or two words in the wrong order."
                        .to_owned(),
                    other => other.to_string(),
                })
            })
    }

    /// The words, in order. Callers own the copy and must not log or persist it.
    pub fn words(&self) -> Vec<String> {
        self.0.words().map(str::to_owned).collect()
    }

    /// The word at a 1-based position, for the confirmation quiz.
    pub fn word(&self, position: usize) -> Option<&'static str> {
        position.checked_sub(1).and_then(|i| self.0.words().nth(i))
    }

    /// Derives the root identity key. Deterministic: the same words always give the same
    /// identity, on any device.
    pub fn root_key(&self) -> RootKey {
        let seed = Zeroizing::new(self.0.to_seed_normalized(""));
        RootKey::from_bip39_seed(&seed)
    }
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_24_distinct_phrases_that_round_trip() {
        let a = RecoveryPhrase::generate().unwrap();
        let b = RecoveryPhrase::generate().unwrap();
        assert_eq!(a.words().len(), PHRASE_WORDS);
        assert_ne!(a.words(), b.words());
        let back = RecoveryPhrase::from_words(&a.words()).unwrap();
        assert_eq!(back.words(), a.words());
    }

    #[test]
    fn accepts_one_string_mixed_case_and_extra_spaces() {
        let a = RecoveryPhrase::generate().unwrap();
        let typed = format!("  {}  ", a.words().join("   ").to_uppercase());
        let back = RecoveryPhrase::from_words(&[typed]).unwrap();
        assert_eq!(back.words(), a.words());
    }

    #[test]
    fn explains_bad_input_without_echoing_words() {
        let mut w = RecoveryPhrase::generate().unwrap().words();
        let err = RecoveryPhrase::from_words(&w[..12]).unwrap_err();
        assert!(err.to_string().contains("got 12"));

        w[4] = "notaword".into();
        let err = RecoveryPhrase::from_words(&w).unwrap_err().to_string();
        assert!(err.contains("word 5"), "{err}");
        assert!(!err.contains("notaword"));

        let mut w = RecoveryPhrase::generate().unwrap().words();
        w.swap(0, 23);
        if let Err(e) = RecoveryPhrase::from_words(&w) {
            assert!(e.to_string().contains("typo"));
        } // A swap keeps the checksum valid 1 time in 256; that's fine.
    }

    #[test]
    fn quiz_positions_are_one_based() {
        let p = RecoveryPhrase::generate().unwrap();
        let w = p.words();
        assert_eq!(p.word(1), Some(w[0].as_str()));
        assert_eq!(p.word(24), Some(w[23].as_str()));
        assert_eq!(p.word(0), None);
        assert_eq!(p.word(25), None);
    }

    #[test]
    fn debug_is_redacted() {
        let p = RecoveryPhrase::generate().unwrap();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains(&p.words()[0]) || dbg == "RecoveryPhrase(<redacted>)");
        assert_eq!(dbg, "RecoveryPhrase(<redacted>)");
    }
}
