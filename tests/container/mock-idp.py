#!/usr/bin/python3
"""Test-only identity provider: the OAuth 2.0 device flow (RFC 8628) over HTTPS,
approved without a person. Started by sssd-ipa-server.sh in the FreeIPA server
container, for C7 in docs/test-plan-sssd.md. Standard library only.

  mock-idp.py --port N --cert FILE --key FILE --client-id ID --secret-file FILE
              --subject PREFIX=SUBJECT [--subject PREFIX=SUBJECT ...]

Each PREFIX is a provider of its own, whose user is always SUBJECT:

  POST /PREFIX/device    a device code, with the fixed user code and URI below
  POST /PREFIX/token     authorization_pending to the first question about a
                         device code, an access token to the second
  GET  /PREFIX/userinfo  {"sub": SUBJECT}, for that access token

The caller is SSSD 2.13.2's oidc_child, run by FreeIPA 4.13.7's ipa-otpd
(daemons/ipa-otpd/oauth2.c). What it needs, from src/oidc_child/:
- oidc_child_json.c, parse_result(): user_code, device_code, verification_uri,
  interval and expires_in. verification_uri_complete is optional.
- oidc_child_curl.c, get_token(): it asks for the token once right after getting
  the device code, and must then be told authorization_pending or be approved.
  ipa-otpd starts it again for the token proper once the user has answered.
- The client ID and secret come in the form body, not in a header.
- oidc_child.c: without --jwks-uri no token is verified, so the access token can
  be opaque and no id_token is needed.

Logs methods, paths and status codes only: no bodies, secrets, codes or tokens.
"""

import argparse
import hmac
import json
import secrets
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

# Both are in tests/fixtures/sssd/sssd_ipa_eidp.json of tuna-auth-selection.
# Nothing answers at the URI; the code is the example of RFC 8628.
USER_CODE = "WDJB-MJHT"
VERIFICATION_URI = "https://idp.tunatest.lan/device"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


def log(line):
    print(line, file=sys.stderr, flush=True)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port, tls, client_id, secret, subjects):
        super().__init__(("", port), Handler)
        self.tls = tls
        self.client_id = client_id
        self.secret = secret
        self.subjects = subjects
        self.lock = threading.Lock()
        self.asked = {}  # (prefix, device code): was the token asked for before?
        self.tokens = {}  # access token: prefix

    def finish_request(self, request, client_address):
        # In the connection's own thread, so that a client that says nothing
        # cannot block the others.
        request.settimeout(10)
        with self.tls.wrap_socket(request, server_side=True) as connection:
            super().finish_request(connection, client_address)

    def handle_error(self, request, client_address):
        # Such as a client that does not trust the certificate.
        log(f"connection failed: {type(sys.exception()).__name__}")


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
        log(f"{self.command} {self.path.partition('?')[0]} {status}")

    def route(self):
        """The prefix and the endpoint, or None for an unknown path."""
        parts = self.path.split("/")
        if len(parts) == 3 and parts[1] in self.server.subjects:
            return parts[1], parts[2]
        return None, None

    def do_GET(self):
        prefix, endpoint = self.route()
        if endpoint != "userinfo":
            return self.answer(404, {"error": "not_found"})
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        with self.server.lock:
            valid = self.server.tokens.get(token) == prefix
        if scheme.lower() != "bearer" or not valid:
            return self.answer(401, {"error": "invalid_token"})
        self.answer(200, {"sub": self.server.subjects[prefix]})

    def do_POST(self):
        prefix, endpoint = self.route()
        if endpoint not in ("device", "token"):
            return self.answer(404, {"error": "not_found"})
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        # compare_digest takes only ASCII as str.
        secret = form.get("client_secret", "").encode()
        if form.get("client_id") != self.server.client_id or not hmac.compare_digest(
            secret, self.server.secret.encode()
        ):
            return self.answer(401, {"error": "invalid_client"})
        if endpoint == "device":
            self.device(prefix)
        else:
            self.token(prefix, form)

    def device(self, prefix):
        code = secrets.token_urlsafe(24)
        with self.server.lock:
            self.server.asked[prefix, code] = False
        self.answer(
            200,
            {
                "device_code": code,
                "user_code": USER_CODE,
                "verification_uri": VERIFICATION_URI,
                "expires_in": 600,
                "interval": 1,
            },
        )

    def token(self, prefix, form):
        if form.get("grant_type") != DEVICE_GRANT:
            return self.answer(400, {"error": "unsupported_grant_type"})
        key = prefix, form.get("device_code")
        token = secrets.token_urlsafe(24)
        with self.server.lock:
            asked = self.server.asked.get(key)
            if asked is False:
                self.server.asked[key] = True
            elif asked:
                del self.server.asked[key]  # a device code works once
                self.server.tokens[token] = prefix
        if asked is None:
            self.answer(400, {"error": "invalid_grant"})
        elif not asked:
            self.answer(400, {"error": "authorization_pending"})
        else:
            self.answer(200, {"access_token": token, "token_type": "Bearer", "expires_in": 600})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--secret-file", required=True)
    parser.add_argument("--subject", action="append", required=True, metavar="PREFIX=SUBJECT")
    args = parser.parse_args()
    with open(args.secret_file, encoding="ascii") as f:
        secret = f.read().strip()
    if not secret:
        parser.error("the secret file is empty")
    subjects = dict(s.split("=", 1) for s in args.subject)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(args.cert, args.key)
    server = Server(args.port, tls, args.client_id, secret, subjects)
    log("ready")
    server.serve_forever()


if __name__ == "__main__":
    main()
