//! The sealed passkey blob, and what the passkey checks take and return
//! (docs/passkey-sign-in.md).
//!
//! Blob layout: `[version: u8 = 'P'][algorithm: u8][public key]
//! [credential ID length: u16 little-endian][credential ID]`. The public key
//! is 65 bytes for ES256 (1) and 32 for EdDSA (2). The version differs from
//! the verifier's, so neither blob decodes as the other.

use tuna_auth_passkey::{Assertion, Credential, MAX_CREDENTIAL_ID_LEN, PublicKey};

use crate::{CheckOutcome, MAX_BLOB, MAX_STORED_BLOB};

const VERSION: u8 = b'P';
const ES256: u8 = 1;
const EDDSA: u8 = 2;
const MAX_PASSKEY_BLOB: usize = 1 + 1 + 65 + 2 + MAX_CREDENTIAL_ID_LEN;

// The longest blob fits both sealers: their plaintext limit, and the TPM's
// stored limit, which leaves `MAX_STORED_BLOB - MAX_BLOB` for its overhead.
const _: () = assert!(MAX_PASSKEY_BLOB <= MAX_BLOB && MAX_BLOB < MAX_STORED_BLOB);

/// What the person did with the security key.
#[derive(Debug, Clone, Copy)]
pub enum PasskeyAttempt<'a> {
    /// The key rejected the PIN.
    WrongPin,
    /// The key signed.
    Assertion {
        /// The fresh random challenge drawn for this attempt.
        challenge: &'a [u8; 32],
        /// What the key returned for it.
        assertion: Assertion<'a>,
    },
}

/// Result of a passkey check. Only `Checked(CheckOutcome::Success)`
/// authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum PasskeyOutcome {
    /// As for the password and PIN. A wrong PIN or bad assertion is
    /// [`CheckOutcome::WrongSecret`].
    Checked(CheckOutcome),
    /// The signature counter did not increase: the key may have been cloned.
    /// Counted as a failure; log it.
    PossibleClone,
}

/// The blob for a credential, without its counter, or `None` if the
/// credential ID is empty or too long.
pub(crate) fn encode(credential: &Credential) -> Option<Vec<u8>> {
    let len = credential.id.len();
    if len == 0 || len > MAX_CREDENTIAL_ID_LEN {
        return None;
    }
    let (algorithm, key): (u8, &[u8]) = match &credential.public_key {
        PublicKey::Es256(key) => (ES256, key),
        PublicKey::EdDsa(key) => (EDDSA, key),
    };
    let mut out = vec![VERSION, algorithm];
    out.extend_from_slice(key);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&credential.id);
    Some(out)
}

/// Parses a blob that fills `blob` exactly. Strict, and never panics.
pub(crate) fn decode(blob: &[u8], counter: u32) -> Option<Credential> {
    if blob.len() > MAX_PASSKEY_BLOB {
        return None;
    }
    let (&[version, algorithm], rest) = blob.split_first_chunk()?;
    if version != VERSION {
        return None;
    }
    let (public_key, rest) = match algorithm {
        ES256 => {
            let (key, rest) = rest.split_first_chunk::<65>()?;
            (key[0] == 0x04).then_some((PublicKey::Es256(*key), rest))?
        }
        EDDSA => {
            let (key, rest) = rest.split_first_chunk::<32>()?;
            (PublicKey::EdDsa(*key), rest)
        }
        _ => return None,
    };
    let (len, id) = rest.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(*len));
    if len == 0 || len > MAX_CREDENTIAL_ID_LEN || id.len() != len {
        return None;
    }
    Some(Credential {
        id: id.to_vec(),
        public_key,
        counter,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn credentials() -> [Credential; 2] {
        let mut point = [7; 65];
        point[0] = 0x04;
        [PublicKey::Es256(point), PublicKey::EdDsa([8; 32])].map(|public_key| Credential {
            id: vec![5; 20],
            public_key,
            counter: 9,
        })
    }

    #[test]
    fn blob_round_trips() {
        for credential in credentials() {
            let blob = encode(&credential).unwrap();
            assert_eq!(decode(&blob, 9), Some(credential));
        }
    }

    #[test]
    fn truncated_trailing_and_oversized_blobs_are_rejected() {
        for credential in credentials() {
            let good = encode(&credential).unwrap();
            for n in 0..good.len() {
                assert_eq!(decode(&good[..n], 0), None, "truncated at {n}");
            }
            let mut long = good.clone();
            long.push(0);
            assert_eq!(decode(&long, 0), None);
            long.resize(MAX_PASSKEY_BLOB + 1, 0);
            assert_eq!(decode(&long, 0), None);
            for i in [0, 1] {
                let mut bad = good.clone();
                bad[i] = 0;
                assert_eq!(decode(&bad, 0), None);
            }
        }
        let mut compressed = encode(&credentials()[0]).unwrap();
        compressed[2] = 0x02;
        assert_eq!(decode(&compressed, 0), None);
    }
}
