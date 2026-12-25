use quinn_proto::crypto;
use std::result::Result as StdResult;
use std::sync::LazyLock;

/// Assemble a fixed-size public protocol constant from big-endian 32-bit words.
fn words_to_bytes<const W: usize, const N: usize>(words: [u32; W]) -> [u8; N] {
    assert_eq!(W * 4, N);
    let mut out = [0u8; N];
    for (i, word) in words.into_iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// Public QUIC protocol constants defined in draft-ietf-quic-tls-32 and RFC 9001.
static DRAFT32_INITIAL_SALT: LazyLock<[u8; 20]> = LazyLock::new(|| {
    words_to_bytes([
        0xafbf_ec28,
        0x9993_d24c,
        0x9e97_86f1,
        0x9c61_11e0,
        0x4390_a899,
    ])
});
static V1_INITIAL_SALT: LazyLock<[u8; 20]> = LazyLock::new(|| {
    words_to_bytes([
        0x3876_2cf7,
        0xf559_34b3,
        0x4d17_9ae6,
        0xa4c8_0cad,
        0xccbb_7f0a,
    ])
});
static DRAFT32_RETRY_KEY: LazyLock<[u8; 16]> =
    LazyLock::new(|| words_to_bytes([0xccce_187e, 0xd09a_09d0, 0x5728_155a, 0x6cb9_6be1]));
static V1_RETRY_KEY: LazyLock<[u8; 16]> =
    LazyLock::new(|| words_to_bytes([0xbe0c_690b, 0x9f66_575a, 0x1d76_6b54, 0xe368_c84e]));
static DRAFT32_RETRY_NONCE: LazyLock<[u8; 12]> =
    LazyLock::new(|| words_to_bytes([0xe549_30f9, 0x7f21_36f0, 0x530a_8c1c]));
static V1_RETRY_NONCE: LazyLock<[u8; 12]> =
    LazyLock::new(|| words_to_bytes([0x4615_99d3, 0x5d63_2bf2, 0x2398_25bb]));

/// QUIC protocol version
///
/// Governs version-specific behavior in the TLS layer
// TODO: add support for draft version 2.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum QuicVersion {
    V1Draft29,
    V1Draft30,
    V1Draft31,
    V1Draft32,
    V1Draft33,
    V1Draft34,

    /// First stable RFC version.
    #[default]
    V1,
}

impl QuicVersion {
    const DRAFT_INDICATOR: u32 = 0xff00_0000;
    const VERSION_1_DRAFT_29: u32 = Self::DRAFT_INDICATOR | 29;
    const VERSION_1_DRAFT_30: u32 = Self::DRAFT_INDICATOR | 30;
    const VERSION_1_DRAFT_31: u32 = Self::DRAFT_INDICATOR | 31;
    const VERSION_1_DRAFT_32: u32 = Self::DRAFT_INDICATOR | 32;
    const VERSION_1_DRAFT_33: u32 = Self::DRAFT_INDICATOR | 33;
    const VERSION_1_DRAFT_34: u32 = Self::DRAFT_INDICATOR | 34;
    const VERSION_1: u32 = 1;

    /// Returns the default list of supported quic versions.
    pub fn default_supported_versions() -> Vec<u32> {
        let mut out = Vec::new();
        for v in [
            Self::V1,
            Self::V1Draft34,
            Self::V1Draft33,
            Self::V1Draft32,
            Self::V1Draft31,
            Self::V1Draft30,
            Self::V1Draft29,
        ] {
            out.push(v.label());
        }
        out
    }

    pub(crate) fn parse(version: u32) -> StdResult<Self, crypto::UnsupportedVersion> {
        match version {
            Self::VERSION_1_DRAFT_29 => Ok(Self::V1Draft29),
            Self::VERSION_1_DRAFT_30 => Ok(Self::V1Draft30),
            Self::VERSION_1_DRAFT_31 => Ok(Self::V1Draft31),
            Self::VERSION_1_DRAFT_32 => Ok(Self::V1Draft32),
            Self::VERSION_1_DRAFT_33 => Ok(Self::V1Draft33),
            Self::VERSION_1_DRAFT_34 => Ok(Self::V1Draft34),
            Self::VERSION_1 => Ok(Self::V1),
            _ => Err(crypto::UnsupportedVersion),
        }
    }

    pub(crate) fn label(&self) -> u32 {
        match self {
            Self::V1Draft29 => Self::VERSION_1_DRAFT_29,
            Self::V1Draft30 => Self::VERSION_1_DRAFT_30,
            Self::V1Draft31 => Self::VERSION_1_DRAFT_31,
            Self::V1Draft32 => Self::VERSION_1_DRAFT_32,
            Self::V1Draft33 => Self::VERSION_1_DRAFT_33,
            Self::V1Draft34 => Self::VERSION_1_DRAFT_34,
            Self::V1 => Self::VERSION_1,
        }
    }

    pub(crate) fn initial_salt(&self) -> &'static [u8] {
        match self {
            // https://datatracker.ietf.org/doc/html/draft-ietf-quic-tls-32#section-5.2
            Self::V1Draft29 | Self::V1Draft30 | Self::V1Draft31 | Self::V1Draft32 => {
                DRAFT32_INITIAL_SALT.as_slice()
            }
            // https://www.rfc-editor.org/rfc/rfc9001.html#name-initial-secrets
            Self::V1Draft33 | Self::V1Draft34 | Self::V1 => V1_INITIAL_SALT.as_slice(),
        }
    }

    pub(crate) fn retry_integrity_key(&self) -> &'static [u8] {
        match self {
            // https://datatracker.ietf.org/doc/html/draft-ietf-quic-tls-32#section-5.8
            Self::V1Draft29 | Self::V1Draft30 | Self::V1Draft31 | Self::V1Draft32 => {
                DRAFT32_RETRY_KEY.as_slice()
            }
            // https://datatracker.ietf.org/doc/html/rfc9001#name-retry-packet-integrity
            Self::V1Draft33 | Self::V1Draft34 | Self::V1 => V1_RETRY_KEY.as_slice(),
        }
    }

    pub(crate) fn retry_integrity_nonce(&self) -> &'static [u8] {
        match self {
            // https://datatracker.ietf.org/doc/html/draft-ietf-quic-tls-32#section-5.8
            Self::V1Draft29 | Self::V1Draft30 | Self::V1Draft31 | Self::V1Draft32 => {
                DRAFT32_RETRY_NONCE.as_slice()
            }
            // https://datatracker.ietf.org/doc/html/rfc9001#name-retry-packet-integrity
            Self::V1Draft33 | Self::V1Draft34 | Self::V1 => V1_RETRY_NONCE.as_slice(),
        }
    }

    /// Indicates whether this version uses the legacy TLS extension codepoint.
    pub(crate) fn uses_legacy_extension(&self) -> bool {
        match self {
            Self::V1Draft29
            | Self::V1Draft30
            | Self::V1Draft31
            | Self::V1Draft32
            | Self::V1Draft33
            | Self::V1Draft34 => true,
            Self::V1 => false,
        }
    }

    pub(crate) fn key_label(&self) -> &'static [u8] {
        b"quic key"
    }

    pub(crate) fn iv_label(&self) -> &'static [u8] {
        b"quic iv"
    }

    pub(crate) fn header_key_label(&self) -> &'static [u8] {
        b"quic hp"
    }

    pub(crate) fn key_update_label(&self) -> &'static [u8] {
        b"quic ku"
    }
}

#[cfg(test)]
mod tests {
    use super::QuicVersion;

    #[test]
    fn rfc9001_public_constants_match_spec() {
        assert_eq!(
            hex::encode(QuicVersion::V1Draft32.initial_salt()),
            "afbfec289993d24c9e9786f19c6111e04390a899"
        );
        assert_eq!(
            hex::encode(QuicVersion::V1.initial_salt()),
            "38762cf7f55934b34d179ae6a4c80cadccbb7f0a"
        );
        assert_eq!(
            hex::encode(QuicVersion::V1Draft32.retry_integrity_key()),
            "ccce187ed09a09d05728155a6cb96be1"
        );
        assert_eq!(
            hex::encode(QuicVersion::V1.retry_integrity_key()),
            "be0c690b9f66575a1d766b54e368c84e"
        );
        assert_eq!(
            hex::encode(QuicVersion::V1Draft32.retry_integrity_nonce()),
            "e54930f97f2136f0530a8c1c"
        );
        assert_eq!(
            hex::encode(QuicVersion::V1.retry_integrity_nonce()),
            "461599d35d632bf2239825bb"
        );
    }
}
