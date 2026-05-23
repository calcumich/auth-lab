#!/usr/bin/env python3
"""
Regenerate the sample JWT fixtures in this directory.

This script is a deliberate mirror of the C# JwtSigner in
apps/jwt-auth-server/Program.cs — same algorithm (HS256), same secret, same
claim shape. Two reasons to keep it in Python:

  1. It makes the JWT structure portable: you can read this file in 30 lines
     and see exactly what a JWT is, with no framework noise.
  2. It lets us mint tokens we couldn't easily get from /login — e.g. an
     already-expired token, or one with a wrong issuer — for testing the
     resource server's rejection paths.

Run from the repo root:

    python shared/sample-tokens/generate.py

It will (re)write the .jwt files in this directory.
"""

from __future__ import annotations
import base64
import hashlib
import hmac
import json
import time
from pathlib import Path

# Must match jwt-auth-server / jwt-protected-api appsettings.Development.json.
SECRET   = b"dev-only-do-not-use-anywhere-real-hmac-secret-min-32-bytes!"
ISSUER   = "auth-lab.jwt-auth-server"
AUDIENCE = "auth-lab.jwt-protected-api"


def b64url(data: bytes) -> str:
    """base64url, no padding (RFC 4648 §5)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_hs256(payload: dict, secret: bytes = SECRET) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    # `separators` strips the spaces JSON encoders insert by default. Not
    # strictly required (any valid JSON works) but matches what System.Text.Json
    # produces, which makes the tokens byte-identical to ones minted by the
    # auth server when the claim values match.
    h = b64url(json.dumps(header,  separators=(",", ":")).encode())
    p = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode("ascii")
    sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{b64url(sig)}"


def base_claims(sub: str, role: str, lifetime_seconds: int, *,
                issuer: str = ISSUER, audience: str = AUDIENCE,
                iat_offset: int = 0) -> dict:
    now = int(time.time()) + iat_offset
    return {
        "iss":  issuer,
        "aud":  audience,
        "sub":  sub,
        "iat":  now,
        "exp":  now + lifetime_seconds,
        "role": role,
    }


def main() -> None:
    out_dir = Path(__file__).parent

    fixtures = {
        # Valid 1-hour tokens for the two demo users.
        "valid-user.jwt":  sign_hs256(base_claims("alice", "user",  3600)),
        "valid-admin.jwt": sign_hs256(base_claims("admin", "admin", 3600)),

        # Issued an hour ago with a 1-second lifetime — already expired.
        # Useful for testing /protected's `exp` check.
        "expired.jwt": sign_hs256(base_claims("alice", "user", 1, iat_offset=-3600)),

        # Valid signature, but with an `iss` the resource server doesn't trust.
        "wrong-issuer.jwt": sign_hs256(base_claims(
            "alice", "user", 3600, issuer="evil-corp.idp")),
    }

    valid = sign_hs256(base_claims("alice", "user", 3600))
    # Same payload as valid-user, but with the last char of the signature
    # flipped so the HMAC check fails. This is the test fixture for the
    # tamper-detection path.
    if valid[-1] != "X":
        fixtures["tampered-signature.jwt"] = valid[:-1] + "X"
    else:
        fixtures["tampered-signature.jwt"] = valid[:-1] + "Y"

    for name, token in fixtures.items():
        (out_dir / name).write_text(token + "\n", encoding="ascii")
        print(f"wrote {name}")


if __name__ == "__main__":
    main()
