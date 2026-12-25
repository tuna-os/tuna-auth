use std::str::FromStr;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use tss_esapi::Context;
use tss_esapi::attributes::ObjectAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, Digest, KeyedHashScheme, PcrSelectionList, PcrSlot, Private, PublicBuilder, PublicKeyRsa,
    PublicKeyedHashParameters, PublicRsaParametersBuilder, RsaExponent, SensitiveData,
    SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use zeroize::Zeroizing;

use crate::{MAX_BLOB, MAX_STORED_BLOB, SealError, Sealer};

const TPM_SEAL_VERSION: u8 = 1;
const TPM_SEAL_AAD: &[u8] = b"tuna-auth-offline TPM sealer v1";
const TPM_PIN_SEAL_VERSION: u8 = 2;
const TPM_PIN_SEAL_AAD: &[u8] = b"tuna-auth-offline TPM PIN sealer v1";
/// Longest PIN: the size of the sealed object's SHA-256 name hash, which is
/// the TPM's limit for an authorization value.
const MAX_PIN: usize = 32;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 1 + 2 + 2;

/// TPM-backed sealer using the SHA-256 PCR bank's PCR 7 policy.
///
/// [`Sealer::seal`] uses a PCR policy without an authorization value, for the
/// local password. Failed PCR policy checks do not trigger TPM
/// dictionary-attack protection, so [`Sealer::hardware_lockout`] is false.
///
/// [`TpmSealer::seal_with_pin`] also makes the PIN the sealed object's
/// authorization value (`PolicyPCR` plus `PolicyAuthValue`). The TPM then
/// counts wrong PINs and refuses every PIN while it is locked out.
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
        with_pin: bool,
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
        if with_pin {
            context
                .policy_auth_value(policy)
                .map_err(|_| SealError::Tpm)?;
        }
        context
            .policy_get_digest(policy)
            .map_err(|_| SealError::Tpm)
    }

    fn primary(context: &mut Context) -> Result<tss_esapi::handles::KeyHandle, SealError> {
        // `noDA`: this key has no authorization value to guess. Without the
        // attribute a PIN lockout would also block loading objects under it,
        // and so the local password.
        let attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_no_da(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build()
            .map_err(|_| SealError::Tpm)?;
        let parameters = PublicRsaParametersBuilder::new_restricted_decryption_key(
            SymmetricDefinitionObject::AES_128_CFB,
            RsaKeyBits::Rsa2048,
            RsaExponent::ZERO_EXPONENT,
        )
        .build()
        .map_err(|_| SealError::Tpm)?;
        let public = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Rsa)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attributes)
            .with_rsa_parameters(parameters)
            .with_rsa_unique_identifier(PublicKeyRsa::default())
            .build()
            .map_err(|_| SealError::Tpm)?;
        context
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
            })
            .map(|primary| primary.key_handle)
            .map_err(|_| SealError::Tpm)
    }

    fn seal_key(
        context: &mut Context,
        key: &[u8],
        pin: Option<Auth>,
    ) -> Result<(Vec<u8>, Vec<u8>), SealError> {
        let auth_policy = Self::policy_digest(context, SessionType::Trial, pin.is_some())?;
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
                ctx.create(primary, public, pin, Some(sensitive), None, None)
            })
            .map_err(|_| SealError::Tpm)?;
        let public = created.out_public.marshall().map_err(|_| SealError::Tpm)?;
        Ok((public, created.out_private.value().to_vec()))
    }

    fn unseal_key(
        context: &mut Context,
        public: &[u8],
        private: &[u8],
        pin: Option<Auth>,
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
        let with_pin = pin.is_some();
        if let Some(pin) = pin {
            context
                .policy_auth_value(session)
                .map_err(|_| SealError::InvalidBlob)?;
            context
                .tr_set_auth(object.into(), pin)
                .map_err(|_| SealError::InvalidBlob)?;
        }
        context.set_sessions((Some(session.into()), None, None));
        context.unseal(object.into()).map_err(|error| {
            let tss_esapi::Error::Tss2Error(code) = error else {
                return SealError::InvalidBlob;
            };
            match code.kind() {
                Some(Tss2ResponseCodeKind::AuthFail) if with_pin => SealError::WrongPin,
                Some(Tss2ResponseCodeKind::Lockout) if with_pin => SealError::LockedOut,
                _ => SealError::InvalidBlob,
            }
        })
    }

    /// Seal `plaintext` so that only `pin` opens it, and only while PCR 7 is
    /// unchanged.
    ///
    /// `pin` must be 1 to 32 bytes without NUL (the TPM drops trailing zero
    /// bytes from an authorization value). A minimum length is the caller's
    /// policy.
    pub fn seal_with_pin(&self, plaintext: &[u8], pin: &[u8]) -> Result<Vec<u8>, SealError> {
        self.seal_blob(plaintext, Some(Self::pin_auth(pin)?))
    }

    /// Open a blob from [`TpmSealer::seal_with_pin`].
    ///
    /// A wrong PIN is [`SealError::WrongPin`] and counts towards the TPM's
    /// dictionary-attack lockout; during it every PIN is
    /// [`SealError::LockedOut`]. The TPM's own settings decide how many
    /// failures it allows and how fast it forgets them; a correct PIN does not
    /// reset the count.
    pub fn unseal_with_pin(&self, sealed: &[u8], pin: &[u8]) -> Result<Vec<u8>, SealError> {
        self.unseal_blob(sealed, Some(Self::pin_auth(pin)?))
    }

    fn pin_auth(pin: &[u8]) -> Result<Auth, SealError> {
        if pin.is_empty() || pin.len() > MAX_PIN || pin.contains(&0) {
            return Err(SealError::UnusablePin);
        }
        Auth::try_from(pin).map_err(|_| SealError::UnusablePin)
    }

    /// Blob version and AAD, distinct so that neither kind opens as the other.
    fn blob_kind(pin: Option<&Auth>) -> (u8, &'static [u8]) {
        match pin {
            None => (TPM_SEAL_VERSION, TPM_SEAL_AAD),
            Some(_) => (TPM_PIN_SEAL_VERSION, TPM_PIN_SEAL_AAD),
        }
    }

    fn seal_blob(&self, plaintext: &[u8], pin: Option<Auth>) -> Result<Vec<u8>, SealError> {
        let (version, aad) = Self::blob_kind(pin.as_ref());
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
                    aad,
                },
            )
            .map_err(|_| SealError::InvalidBlob)?;

        let (public, private) = Self::seal_key(&mut self.context()?, &key[..], pin)?;

        let public_len = u16::try_from(public.len()).map_err(|_| SealError::TooLarge)?;
        let private_len = u16::try_from(private.len()).map_err(|_| SealError::TooLarge)?;
        let total_len = HEADER_LEN + public.len() + private.len() + NONCE_LEN + ciphertext.len();
        if total_len > MAX_STORED_BLOB {
            return Err(SealError::TooLarge);
        }
        let mut blob = Vec::with_capacity(total_len);
        blob.push(version);
        blob.extend_from_slice(&public_len.to_le_bytes());
        blob.extend_from_slice(&private_len.to_le_bytes());
        blob.extend_from_slice(&public);
        blob.extend_from_slice(&private);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }

    fn unseal_blob(&self, sealed: &[u8], pin: Option<Auth>) -> Result<Vec<u8>, SealError> {
        let (version, aad) = Self::blob_kind(pin.as_ref());
        if sealed.len() > MAX_STORED_BLOB {
            return Err(SealError::TooLarge);
        }
        if sealed.len() < HEADER_LEN + NONCE_LEN + 16 || sealed[0] != version {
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
            pin,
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
                    aad,
                },
            )
            .map_err(|_| SealError::InvalidBlob)
    }
}

impl Sealer for TpmSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        self.seal_blob(plaintext, None)
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        self.unseal_blob(sealed, None)
    }

    fn hardware_lockout(&self) -> bool {
        false
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;
    use tss_esapi::handles::{AuthHandle, PcrHandle};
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

    pub(crate) fn swtpm_tcti() -> String {
        let tcti = std::env::var("TUNA_AUTH_TPM_TCTI")
            .expect("set TUNA_AUTH_TPM_TCTI to an available TPM TCTI");
        assert!(
            tcti.starts_with("swtpm:"),
            "these tests change TPM state and must only run against swtpm"
        );
        tcti
    }

    fn extend_pcr7(tcti: &str) {
        let mut context = Context::new(TctiNameConf::from_str(tcti).unwrap()).unwrap();
        let mut digests = DigestValues::new();
        digests.set(
            HashingAlgorithm::Sha256,
            Digest::try_from(vec![0xa5; 32]).unwrap(),
        );
        context.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.pcr_extend(PcrHandle::Pcr7, digests).unwrap()
        });
    }

    fn flip_last_byte(blob: &[u8]) -> Vec<u8> {
        let mut tampered = blob.to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        tampered
    }

    #[test]
    #[ignore = "requires swtpm; set TUNA_AUTH_TPM_TCTI and run with --ignored"]
    fn tpm_sealer_round_trip_rejects_tampering_and_enforces_pcr7() {
        let tcti = swtpm_tcti();
        let sealer = TpmSealer::new(tcti.clone()).unwrap();
        let sealed = sealer.seal(b"offline verifier").unwrap();

        assert_eq!(sealer.unseal(&sealed).unwrap(), b"offline verifier");
        assert!(!sealer.hardware_lockout());
        assert!(!crate::pin_allowed(&sealer));

        assert_eq!(
            sealer.unseal(&flip_last_byte(&sealed)),
            Err(SealError::InvalidBlob)
        );

        extend_pcr7(&tcti);
        assert_eq!(sealer.unseal(&sealed), Err(SealError::InvalidBlob));
    }

    #[test]
    fn unusable_pins_never_reach_the_tpm() {
        // No TPM behind this sealer: any TPM call would be `SealError::Tpm`.
        let sealer = TpmSealer {
            tcti: "device:/nonexistent".to_owned(),
        };
        for pin in [&b""[..], b"12\x0034", b"1234\0", &[b'1'; 33]] {
            assert_eq!(sealer.seal_with_pin(b"v", pin), Err(SealError::UnusablePin));
            assert_eq!(
                sealer.unseal_with_pin(&[TPM_PIN_SEAL_VERSION; 64], pin),
                Err(SealError::UnusablePin)
            );
        }
    }

    /// `TPM2_Clear`, which also forgets the failed tries. The later tests of
    /// the CI job, the broker's PIN tests among them, use the same swtpm.
    fn end_lockout(tcti: &str) {
        let mut context = Context::new(TctiNameConf::from_str(tcti).unwrap()).unwrap();
        context.execute_with_session(Some(AuthSession::Password), |ctx| {
            ctx.clear(AuthHandle::Lockout).unwrap()
        });
    }

    // One test, because it locks the TPM out.
    #[test]
    #[ignore = "requires a fresh swtpm; set TUNA_AUTH_TPM_TCTI and run with --ignored"]
    fn tpm_pin_round_trip_rejects_tampering_and_locks_out() {
        let tcti = swtpm_tcti();
        let sealer = TpmSealer::new(tcti.clone()).unwrap();
        let sealed = sealer.seal_with_pin(b"pin verifier", b"2580").unwrap();
        assert_eq!(
            sealer.unseal_with_pin(&sealed, b"2580").unwrap(),
            b"pin verifier"
        );

        assert_eq!(
            sealer.unseal_with_pin(&flip_last_byte(&sealed), b"2580"),
            Err(SealError::InvalidBlob)
        );
        // Neither kind of blob opens through the other path.
        let password = sealer.seal(b"password verifier").unwrap();
        assert_eq!(sealer.unseal(&sealed), Err(SealError::InvalidBlob));
        assert_eq!(
            sealer.unseal_with_pin(&password, b"2580"),
            Err(SealError::InvalidBlob)
        );

        // The right PIN does not help once PCR 7 has changed.
        extend_pcr7(&tcti);
        assert_eq!(
            sealer.unseal_with_pin(&sealed, b"2580"),
            Err(SealError::InvalidBlob)
        );

        let sealed = sealer.seal_with_pin(b"pin verifier", b"2580").unwrap();
        let password = sealer.seal(b"password verifier").unwrap();
        let mut wrong = 0;
        loop {
            match sealer.unseal_with_pin(&sealed, b"0000") {
                Err(SealError::WrongPin) => wrong += 1,
                Err(SealError::LockedOut) => break,
                other => panic!("wrong PIN gave {other:?}"),
            }
            assert!(wrong < 64, "the TPM never locked out");
        }
        assert!(wrong > 0, "locked out before any wrong PIN");
        // Locked out: the TPM refuses the right PIN too.
        assert_eq!(
            sealer.unseal_with_pin(&sealed, b"2580"),
            Err(SealError::LockedOut)
        );
        // The local password has no TPM authorization value, so wrong PINs
        // must not take it away.
        assert_eq!(sealer.unseal(&password).unwrap(), b"password verifier");
        assert!(sealer.seal(b"password verifier").is_ok());

        end_lockout(&tcti);
        let sealed = sealer.seal_with_pin(b"pin verifier", b"2580").unwrap();
        assert_eq!(
            sealer.unseal_with_pin(&sealed, b"2580").unwrap(),
            b"pin verifier"
        );
    }
}
