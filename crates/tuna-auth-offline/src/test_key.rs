//! A software security key for tests.

use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use tuna_auth_passkey::{Assertion, Credential, PublicKey, RP_ID};

pub(crate) const CHALLENGE: [u8; 32] = [3; 32];

pub(crate) struct TestKey {
    pair: Ed25519KeyPair,
    pub(crate) id: Vec<u8>,
}

/// One signed answer to a challenge.
pub(crate) struct Signed {
    id: Vec<u8>,
    data: Vec<u8>,
    signature: Vec<u8>,
}

impl TestKey {
    pub(crate) fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            pair: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            id: vec![0xc1; 64],
        }
    }

    pub(crate) fn credential(&self, counter: u32) -> Credential {
        Credential {
            id: self.id.clone(),
            public_key: PublicKey::EdDsa(self.pair.public_key().as_ref().try_into().unwrap()),
            counter,
        }
    }

    pub(crate) fn sign(&self, challenge: &[u8; 32], counter: u32) -> Signed {
        let mut data = digest(&SHA256, RP_ID.as_bytes()).as_ref().to_vec();
        data.push(0x05); // UP and UV.
        data.extend_from_slice(&counter.to_be_bytes());
        let mut message = data.clone();
        message.extend_from_slice(digest(&SHA256, challenge).as_ref());
        Signed {
            id: self.id.clone(),
            signature: self.pair.sign(&message).as_ref().to_vec(),
            data,
        }
    }
}

impl Signed {
    pub(crate) fn assertion(&self) -> Assertion<'_> {
        Assertion {
            credential_id: &self.id,
            authenticator_data: &self.data,
            signature: &self.signature,
        }
    }
}
