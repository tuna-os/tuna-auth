use std::str::FromStr;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Digest, KeyedHashScheme, PcrSelectionList, PcrSlot, Private, PublicBuilder,
    PublicKeyedHashParameters, SensitiveData,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use zeroize::Zeroizing;

use crate::{MAX_BLOB, SealError, Sealer};

const TPM_SEAL_VERSION: u8 = 1;
const TPM_SEAL_AAD: &[u8] = b"tuna-auth-offline TPM sealer v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 1 + 2 + 2;
const MAX_TPM_BLOB: usize = MAX_BLOB + 2048;

/// TPM-backed sealer using the SHA-256 PCR bank's PCR 7 policy.
///
/// The object leaves `noDA` unset but is accessed through a PCR policy without
/// an authorization value. Failed PCR policy checks do not trigger TPM
/// dictionary-attack protection, so this sealer does not allow PIN
/// authentication.
#[derive(Debug)]
pub struct TpmSealer {
    tcti: String,
}

impl TpmSealer {
    /// TCTI used by [`TpmSealer::with_default_tcti`].
    pub const DEFAULT_TCTI: &'static str = "device:/dev/tpmrm0";

    /// Connect to a TPM using `tcti`, returning an error if it is unavailable.
    pub fn new(tcti: impl Into<String>) -> Result<Self, SealError> {
        let tcti = tcti.into();
        let config = TctiNameConf::from_str(&tcti).map_err(|_| SealError::Tpm)?;
        Context::new(config).map_err(|_| SealError::Tpm)?;
        Ok(Self { tcti })
    }

    /// Connect to the default device TCTI (`device:/dev/tpmrm0`).
    pub fn with_default_tcti() -> Result<Self, SealError> {
        Self::new(Self::DEFAULT_TCTI)
    }

    fn context(&self) -> Result<Context, SealError> {
        let config = TctiNameConf::from_str(&self.tcti).map_err(|_| SealError::Tpm)?;
        Context::new(config).map_err(|_| SealError::Tpm)
    }

    fn pcr7_selection() -> Result<PcrSelectionList, SealError> {
        PcrSelectionList::builder()
            .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot7])
            .build()
            .map_err(|_| SealError::Tpm)
    }

    fn policy_digest(
        context: &mut Context,
        session_type: SessionType,
    ) -> Result<Digest, SealError> {
        let session = context
            .start_auth_session(
                None,
                None,
                None,
                session_type,
                tss_esapi::structures::SymmetricDefinition::Null,
                HashingAlgorithm::Sha256,
            )
            .map_err(|_| SealError::Tpm)?
            .ok_or(SealError::Tpm)?;
        let policy = PolicySession::try_from(session).map_err(|_| SealError::Tpm)?;
        context
            .policy_pcr(policy, Digest::default(), Self::pcr7_selection()?)
            .map_err(|_| SealError::Tpm)?;
        context
            .policy_get_digest(policy)
            .map_err(|_| SealError::Tpm)
    }

    fn primary(context: &mut Context) -> Result<tss_esapi::handles::KeyHandle, SealError> {
        let public = tss_esapi::utils::create_restricted_decryption_rsa_public(
            tss_esapi::structures::SymmetricDefinitionObject::AES_128_CFB,
            tss_esapi::interface_types::key_bits::RsaKeyBits::Rsa2048,
            tss_esapi::structures::RsaExponent::ZERO_EXPONENT,
        )
        .map_err(|_| SealError::Tpm)?;
        context
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })
            .map(|primary| primary.key_handle)
            .map_err(|_| SealError::Tpm)
    }

    fn seal_key(context: &mut Context, key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SealError> {
        let auth_policy = Self::policy_digest(context, SessionType::Trial)?;
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(false)
            .with_no_da(false)
            .build()
            .map_err(|_| SealError::Tpm)?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_auth_policy(auth_policy)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(|_| SealError::Tpm)?;
        let sensitive = SensitiveData::try_from(key).map_err(|_| SealError::TooLarge)?;
        let primary = Self::primary(context)?;
        let created = context
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.create(primary, public, None, Some(sensitive), None, None)
            })
            .map_err(|_| SealError::Tpm)?;
        let public = created.out_public.marshall().map_err(|_| SealError::Tpm)?;
        Ok((public, created.out_private.value().to_vec()))
    }

    fn unseal_key(
        context: &mut Context,
        public: &[u8],
        private: &[u8],
    ) -> Result<SensitiveData, SealError> {
        let public = tss_esapi::structures::Public::unmarshall(public)
            .map_err(|_| SealError::InvalidBlob)?;
        let private = Private::try_from(private).map_err(|_| SealError::InvalidBlob)?;
        let primary = Self::primary(context)?;
        let object = context
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.load(primary, private, public)
            })
            .map_err(|_| SealError::InvalidBlob)?;
        let session = context
            .start_auth_session(
                None,
                None,
                None,
                SessionType::Policy,
                tss_esapi::structures::SymmetricDefinition::Null,
                HashingAlgorithm::Sha256,
            )
            .map_err(|_| SealError::InvalidBlob)?
            .ok_or(SealError::InvalidBlob)?;
        let session = PolicySession::try_from(session).map_err(|_| SealError::InvalidBlob)?;
        context
            .policy_pcr(
                session,
                Digest::default(),
                Self::pcr7_selection().map_err(|_| SealError::InvalidBlob)?,
            )
            .map_err(|_| SealError::InvalidBlob)?;
        context.set_sessions((Some(session.into()), None, None));
        context
            .unseal(object.into())
            .map_err(|_| SealError::InvalidBlob)
    }
}

impl Sealer for TpmSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        if plaintext.len() > MAX_BLOB {
            return Err(SealError::TooLarge);
        }

        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(&mut key[..]).map_err(|_| SealError::Random)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: TPM_SEAL_AAD,
                },
            )
            .map_err(|_| SealError::InvalidBlob)?;

        let (public, private) = Self::seal_key(&mut self.context()?, &key[..])?;

        let public_len = u16::try_from(public.len()).map_err(|_| SealError::TooLarge)?;
        let private_len = u16::try_from(private.len()).map_err(|_| SealError::TooLarge)?;
        let total_len = HEADER_LEN + public.len() + private.len() + NONCE_LEN + ciphertext.len();
        if total_len > MAX_TPM_BLOB {
            return Err(SealError::TooLarge);
        }
        let mut blob = Vec::with_capacity(total_len);
        blob.push(TPM_SEAL_VERSION);
        blob.extend_from_slice(&public_len.to_le_bytes());
        blob.extend_from_slice(&private_len.to_le_bytes());
        blob.extend_from_slice(&public);
        blob.extend_from_slice(&private);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        if sealed.len() > MAX_TPM_BLOB {
            return Err(SealError::TooLarge);
        }
        if sealed.len() < HEADER_LEN + NONCE_LEN + 16 || sealed[0] != TPM_SEAL_VERSION {
            return Err(SealError::InvalidBlob);
        }
        let public_len = usize::from(u16::from_le_bytes([sealed[1], sealed[2]]));
        let private_len = usize::from(u16::from_le_bytes([sealed[3], sealed[4]]));
        let public_start = HEADER_LEN;
        let private_start = public_start
            .checked_add(public_len)
            .ok_or(SealError::InvalidBlob)?;
        let nonce_start = private_start
            .checked_add(private_len)
            .ok_or(SealError::InvalidBlob)?;
        let ciphertext_start = nonce_start
            .checked_add(NONCE_LEN)
            .ok_or(SealError::InvalidBlob)?;
        if ciphertext_start > sealed.len() || sealed.len() - ciphertext_start < 16 {
            return Err(SealError::InvalidBlob);
        }
        let key = Self::unseal_key(
            &mut self.context()?,
            &sealed[public_start..private_start],
            &sealed[private_start..nonce_start],
        )?;
        if key.value().len() != KEY_LEN {
            return Err(SealError::InvalidBlob);
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key.value()));
        cipher
            .decrypt(
                Nonce::from_slice(&sealed[nonce_start..ciphertext_start]),
                Payload {
                    msg: &sealed[ciphertext_start..],
                    aad: TPM_SEAL_AAD,
                },
            )
            .map_err(|_| SealError::InvalidBlob)
    }

    fn hardware_lockout(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tss_esapi::handles::PcrHandle;
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::structures::{Digest, DigestValues};

    #[test]
    fn tpm_sealer_does_not_report_hardware_lockout() {
        let sealer = TpmSealer {
            tcti: TpmSealer::DEFAULT_TCTI.to_owned(),
        };
        assert!(!sealer.hardware_lockout());
        assert!(!crate::pin_allowed(&sealer));
    }

    #[test]
    #[ignore = "requires swtpm; set TUNA_AUTH_TPM_TCTI and run with --ignored"]
    fn tpm_sealer_round_trip_rejects_tampering_and_enforces_pcr7() {
        let tcti = std::env::var("TUNA_AUTH_TPM_TCTI")
            .expect("set TUNA_AUTH_TPM_TCTI to an available TPM TCTI");
        assert!(
            tcti.starts_with("swtpm:"),
            "this test extends PCR 7 and must only run against swtpm"
        );
        let sealer = TpmSealer::new(tcti.clone()).unwrap();
        let sealed = sealer.seal(b"offline verifier").unwrap();

        assert_eq!(sealer.unseal(&sealed).unwrap(), b"offline verifier");
        assert!(!sealer.hardware_lockout());
        assert!(!crate::pin_allowed(&sealer));

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(sealer.unseal(&tampered), Err(SealError::InvalidBlob));

        let mut context = Context::new(TctiNameConf::from_str(&tcti).unwrap()).unwrap();
        let mut digests = DigestValues::new();
        digests.set(
            HashingAlgorithm::Sha256,
            Digest::try_from(vec![0xa5; 32]).unwrap(),
        );
        context.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.pcr_extend(PcrHandle::Pcr7, digests).unwrap()
        });
        assert_eq!(sealer.unseal(&sealed), Err(SealError::InvalidBlob));
    }
}
