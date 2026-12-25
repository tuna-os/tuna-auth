//! RFC 8628 §3.1 and §3.4 request building. No I/O; the broker performs the
//! HTTP calls and `tuna-auth-deviceflow` parses the replies.

use crate::oauth::{ClientAuth, form_encode};
use std::fmt;
use zeroize::Zeroizing;

/// The device authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationRequest {
    pub scope: String,
    pub client: ClientAuth,
}

impl DeviceAuthorizationRequest {
    /// The `application/x-www-form-urlencoded` body.
    pub fn form_body(&self) -> String {
        let mut body = format!("scope={}", form_encode(&self.scope));
        self.client.append_public_client_id(&mut body);
        body
    }

    pub fn authorization_header(&self) -> Option<Zeroizing<String>> {
        self.client.authorization_header()
    }
}

/// The token request that polls for the person's approval.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTokenRequest {
    pub device_code: Zeroizing<String>,
    pub client: ClientAuth,
}

impl fmt::Debug for DeviceTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokenRequest")
            .field("device_code", &"<redacted>")
            .field("client", &self.client)
            .finish()
    }
}

impl DeviceTokenRequest {
    /// The `application/x-www-form-urlencoded` body.
    pub fn form_body(&self) -> Zeroizing<String> {
        let code = Zeroizing::new(form_encode(&self.device_code));
        let mut rest = String::new();
        self.client.append_public_client_id(&mut rest);
        Zeroizing::new(
            [
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=",
                code.as_str(),
                &rest,
            ]
            .concat(),
        )
    }

    pub fn authorization_header(&self) -> Option<Zeroizing<String>> {
        self.client.authorization_header()
    }
}
