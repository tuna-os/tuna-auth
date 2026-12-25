#!/usr/bin/python3
"""Test-only OpenID Connect provider for tuna-idbroker, on loopback over plain
HTTP: discovery, the device flow (approved without a person) and a signed ID
token. Run by gdm-tuna-guest.sh. Standard library and the openssl tool only.

  mock-oidc.py PORT CLIENT_ID EMAIL

The token endpoint answers authorization_pending once, then with tokens. Logs
methods, paths and status codes only.
"""

import base64
import json
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, check=True, capture_output=True).stdout


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # answer() logs

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        print(f"{self.command} {self.path} {status}", file=sys.stderr, flush=True)

    def do_GET(self):
        issuer = self.server.issuer
        if self.path == "/.well-known/openid-configuration":
            self.answer(200, {
                "issuer": issuer,
                "device_authorization_endpoint": f"{issuer}/device",
                "token_endpoint": f"{issuer}/token",
                "jwks_uri": f"{issuer}/jwks",
            })
        elif self.path == "/jwks":
            self.answer(200, {"keys": [self.server.jwk]})
        else:
            self.answer(404, {"error": "not_found"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/device":
            self.server.asked = False
            self.answer(200, {
                "device_code": "tunatest-device-code",
                "user_code": "WDJB-MJHT",
                "verification_uri": "https://idp.tunatest.lan/device",
                "expires_in": 600,
                "interval": 1,
            })
        elif self.path != "/token":
            self.answer(404, {"error": "not_found"})
        elif not self.server.asked:
            self.server.asked = True
            self.answer(400, {"error": "authorization_pending"})
        else:
            self.answer(200, {
                "access_token": "tunatest-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": self.server.id_token(),
            })


class Server(HTTPServer):
    def __init__(self, port, client_id, email, key):
        super().__init__(("127.0.0.1", port), Handler)
        # As a client writes it: no port where it is HTTP's own.
        self.issuer = "http://127.0.0.1" + ("" if port == 80 else f":{port}")
        self.client_id, self.email, self.key = client_id, email, key
        self.asked = False
        modulus = openssl("rsa", "-in", key, "-noout", "-modulus").decode().strip().partition("=")[2]
        # "AQAB" is 65537, openssl's default exponent.
        self.jwk = {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                    "n": b64(bytes.fromhex(modulus)), "e": "AQAB"}

    def id_token(self):
        now = int(time.time())
        claims = {"iss": self.issuer, "sub": "tunatest-subject", "aud": self.client_id,
                  "iat": now, "exp": now + 3600, "email": self.email, "email_verified": True}
        header = {"alg": "RS256", "kid": "k1"}
        signed = ".".join(b64(json.dumps(part).encode()) for part in (header, claims))
        signature = openssl("dgst", "-sha256", "-sign", self.key, stdin=signed.encode())
        return f"{signed}.{b64(signature)}"


def main():
    port, client_id, email = int(sys.argv[1]), sys.argv[2], sys.argv[3]
    with tempfile.TemporaryDirectory() as directory:
        key = f"{directory}/key.pem"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
        server = Server(port, client_id, email, key)
        print("ready", file=sys.stderr, flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
