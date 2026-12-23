#!/usr/bin/env python3
"""MedicalOS: local encrypted RSA key generation and Practice Fusion sandbox authentication."""
import argparse
import base64
import getpass
import json
import os
import ssl
import sys
import time
import uuid
import warnings
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener, HTTPSHandler, HTTPRedirectHandler

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "docs" / ".well-known" / "jwks.json"
PRIVATE = Path.home() / ".medicalos-practice-agent" / "practice-fusion-sandbox.pem"
BASE = "https://api.practicefusion.com/fhir/r4/v1/0f4bdecd-1549-4acf-8255-2012323dc667"
JWKS_URL = "https://ali-amaan.github.io/medicalos-practice-agent/.well-known/jwks.json"
SCOPES = "system/Patient.rs system/Coverage.rs"
MAX_BYTES = 2_000_000
FIELDS = {"kty", "kid", "use", "alg", "n", "e"}


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def uint(value):
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def jwk(key, kid):
    numbers = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS384",
            "n": uint(numbers.n), "e": uint(numbers.e)}


def client_assertion(key, kid, client_id, audience, *, now=None):
    now = int(time.time()) if now is None else int(now)
    header = {"alg": "RS384", "typ": "JWT", "kid": kid, "jku": JWKS_URL}
    claims = {"iss": client_id, "sub": client_id, "aud": audience,
              "iat": now, "exp": now + 240, "jti": str(uuid.uuid4())}
    unsigned = ".".join(b64(json.dumps(x, separators=(",", ":")).encode()) for x in (header, claims))
    signature = key.sign(unsigned.encode("ascii"), padding.PKCS1v15(), hashes.SHA384())
    return unsigned + "." + b64(signature)


def masked(prompt):
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Use a private interactive terminal on the approved practice machine.")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def keygen():
    if PRIVATE.exists() or PUBLIC.exists():
        raise ValueError("Key or public JWKS already exists; refusing to overwrite. Follow documented rotation.")
    if ROOT in PRIVATE.resolve().parents:
        raise ValueError("Private key must be outside the repository.")
    password = masked("New encryption passphrase (at least 16 characters): ")
    if len(password) < 16 or password != masked("Confirm passphrase: "):
        raise ValueError("Passphrase too short or did not match.")
    key = new_key()
    kid = "medicalos-pf-sbx-" + uuid.uuid4().hex
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(password.encode()))
    PRIVATE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if PRIVATE.parent.is_symlink() or PRIVATE.parent.stat().st_mode & 0o077:
        raise ValueError("Private directory must be owned by you and restricted to mode 0700.")
    if hasattr(os, "getuid") and PRIVATE.parent.stat().st_uid != os.getuid():
        raise ValueError("Private directory must be owned by the current user.")
    with os.fdopen(os.open(PRIVATE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)
    PUBLIC.parent.mkdir(parents=True, exist_ok=True)
    with PUBLIC.open("x", encoding="utf-8") as f:
        json.dump({"keys": [jwk(key, kid)]}, f, indent=2)
        f.write("\n")
    print("Encrypted private key saved outside repository:", PRIVATE)
    print("Public JWKS ready to commit:", PUBLIC.relative_to(ROOT))
    print("Keep the private key and passphrase in approved storage; publish ONLY the public JWKS.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(method, url, form=None):
    allowed = {("GET", BASE + "/.well-known/smart-configuration"),
               ("POST", BASE + "/token"), ("GET", JWKS_URL)}
    if (method, url) not in allowed:
        raise ValueError("Unapproved destination.")
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    opener = build_opener(NoRedirect(), HTTPSHandler(context=context))
    headers = {"Accept": "application/json"}
    body = None
    if form is not None:
        body = urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    with opener.open(Request(url, data=body, headers=headers, method=method), timeout=20) as reply:
        if reply.status != 200:
            raise ValueError("Expected HTTP 200.")
        raw = reply.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Response too large.")
        return json.loads(raw)


def metadata():
    data = request_json("GET", BASE + "/.well-known/smart-configuration")
    if data.get("token_endpoint") != BASE + "/token" or "client_credentials" not in data.get("grant_types_supported", []):
        raise ValueError("Unexpected sandbox configuration. Verify vendor documentation.")
    print(json.dumps({"sandbox": True, "metadata_verified": True, "token_endpoint_verified": True}))


def token_check():
    if os.environ.get("PF_SANDBOX_APPROVED") != "YES":
        raise ValueError("Sandbox authorization required; set PF_SANDBOX_APPROVED=YES only when approved.")
    client_id = os.environ.get("PF_SANDBOX_CLIENT_ID")
    if not client_id:
        raise ValueError("Configure your issued sandbox client ID securely.")
    if PRIVATE.is_symlink() or PRIVATE.stat().st_mode & 0o077:
        raise ValueError("Private key file must be restricted to mode 0600 or stricter.")
    key = serialization.load_pem_private_key(PRIVATE.read_bytes(), password=masked("Private key passphrase: ").encode())
    published = request_json("GET", JWKS_URL)
    candidates = published.get("keys", [])
    if len(candidates) != 1 or set(candidates[0]) != FIELDS:
        raise ValueError("Public JWKS must contain only the expected public RSA key fields.")
    kid = candidates[0].get("kid")
    if not isinstance(kid, str) or not kid or candidates[0] != jwk(key, kid):
        raise ValueError("Published key does not match the private key.")
    data = request_json("GET", BASE + "/.well-known/smart-configuration")
    if data.get("token_endpoint") != BASE + "/token" or "client_credentials" not in data.get("grant_types_supported", []):
        raise ValueError("Unexpected sandbox configuration.")
    response = request_json("POST", BASE + "/token", {
        "grant_type": "client_credentials", "scope": SCOPES,
        "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": client_assertion(key, kid, client_id, BASE + "/token")})
    if not response.get("access_token") or str(response.get("token_type", "")).lower() != "bearer":
        raise ValueError("Bearer token not verified.")
    granted = set(str(response.get("scope", "")).split())
    if not set(SCOPES.split()).issubset(granted):
        raise ValueError("Expected sandbox scopes not granted.")
    print(json.dumps({"sandbox": True, "token_verified": True, "requested_scopes_granted": True,
                      "patient_data_accessed": False, "writes_enabled": False}))


def self_test():
    key = new_key()
    public = jwk(key, "offline-test")
    assert set(public) == FIELDS and public["alg"] == "RS384"
    assertion = client_assertion(key, "offline-test", "DEMO", BASE + "/token", now=1000)
    a, b, c = assertion.split(".")
    decode = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    key.public_key().verify(decode(c), (a+"."+b).encode(), padding.PKCS1v15(), hashes.SHA384())
    claims = json.loads(decode(b))
    assert claims["exp"] - claims["iat"] == 240 and claims["aud"] == BASE + "/token"
    assert claims["iss"] == claims["sub"] == "DEMO" and claims["jti"]
    encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.BestAvailableEncryption(b"offline-test-passphrase"))
    assert serialization.load_pem_private_key(encrypted, b"offline-test-passphrase").public_key().public_numbers() == key.public_key().public_numbers()
    print("Offline RSA/JWKS/JWT/encrypted-key checks passed; no files, credentials or requests used.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation", choices=["self-test", "keygen", "metadata", "token-check"])
    p.add_argument("--execute", action="store_true")
    args = p.parse_args()
    try:
        if args.operation == "self-test":
            self_test()
        elif not args.execute:
            print("Preview only. Add --execute to perform this operation.")
        else:
            {"keygen": keygen, "metadata": metadata, "token-check": token_check}[args.operation]()
    except HTTPError as exc:
        print(f"HTTP {exc.code}: request failed. Response body withheld.", file=sys.stderr)
        return 2
    except (ValueError, OSError, EOFError, KeyboardInterrupt, getpass.GetPassWarning, TypeError, KeyError):
        print("Operation failed or configuration invalid. No secrets or raw response disclosed. Check README.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
