/// Everything that can go wrong with identity keys or the vault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The words the user typed aren't a valid recovery phrase. The message is safe to
    /// show and never repeats the words themselves.
    #[error("{0}")]
    InvalidPhrase(String),
    /// The passphrase didn't open the vault.
    #[error("wrong passphrase")]
    WrongPassphrase,
    /// The vault file exists but can't be read as a Sotto vault.
    #[error("the identity file on this device is damaged or from a newer version: {0}")]
    CorruptVault(String),
    /// A device certificate failed to verify.
    #[error("device certificate does not verify: {0}")]
    BadCertificate(String),
    #[error("the system random number generator failed: {0}")]
    Random(String),
    /// A vault already exists where a new one was about to be written.
    #[error("this device already has an identity")]
    VaultExists,
    #[error("could not read or write the identity file: {0}")]
    Io(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
