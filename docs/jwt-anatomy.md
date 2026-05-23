# JWT anatomy

A walkthrough of what's inside a JWT, written so you can read this page once
and then read [`jwt-auth-server/Program.cs`](../apps/jwt-auth-server/Program.cs)
top-to-bottom without surprises.

## The shape

A JWT (specifically, a *JWS* — JSON Web Signature — used as a token) is a
single ASCII string with exactly three dot-separated parts:

```
<header>.<payload>.<signature>
```

Each part is **base64url-encoded** (base64 with `-` and `_` instead of `+`
and `/`, and stripped `=` padding). Decoding the first two parts gives plain
UTF-8 JSON. The third part is the raw signature bytes.

Example token (line-broken for readability — there's no whitespace in a real
JWT):

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
.eyJpc3MiOiJhdXRoLWxhYi5qd3QtYXV0aC1zZXJ2ZXIiLCJhdWQiOiJhdXRoLWxhYi5qd3QtcHJ
vdGVjdGVkLWFwaSIsInN1YiI6ImFsaWNlIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjE3MDAwMDA
5MDAsInJvbGUiOiJ1c2VyIn0
.NtLepTneCmz7xD2p16jOQiKw9l84zJMB0epLUqBb40A
```

## Part 1 — Header

The header declares the signing algorithm and the token type:

```json
{ "alg": "HS256", "typ": "JWT" }
```

`alg` is the only field a verifier *must* read. The most important rule of
JWT verification: **decide which algorithms you accept up front, and reject
everything else.** Trusting the header's stated alg is the
`alg: none`/algorithm-confusion family of vulnerabilities, which we'll
revisit in the JWT Attack Playground project.

## Part 2 — Payload (the claims)

The payload is a JSON object of "claims" — facts asserted about the subject.

RFC 7519 defines a set of "registered" claims with three-letter names:

| Claim | Meaning |
| ----- | ------- |
| `iss` | **Issuer** — who minted the token |
| `aud` | **Audience** — who the token is intended for |
| `sub` | **Subject** — the principal (here: the username) |
| `iat` | **Issued At** — unix seconds, when minted |
| `exp` | **Expiration** — unix seconds, after which the token is invalid |
| `nbf` | **Not Before** — unix seconds, before which the token isn't valid yet |
| `jti` | **JWT ID** — unique identifier for revocation/replay defense |

Anything else is a "private" claim — you pick the name. This lab adds:

```json
{ "role": "user" }
```

A typical token from this lab decodes to:

```json
{
  "iss":  "auth-lab.jwt-auth-server",
  "aud":  "auth-lab.jwt-protected-api",
  "sub":  "alice",
  "iat":  1700000000,
  "exp":  1700000900,
  "role": "user"
}
```

Important: **the payload is not encrypted.** Anyone with the token can read
its claims. JWTs prove integrity (it hasn't been changed) and authenticity
(only someone with the secret made it). They do not provide confidentiality.
Don't put anything secret in a payload.

## Part 3 — Signature

The signature is computed over the literal ASCII bytes of the first two parts,
including the dot:

```
signature = HMAC-SHA256(secret, "<header>.<payload>")
```

…then base64url-encoded and appended:

```
final = "<header>.<payload>.<base64url(signature)>"
```

That's it. There's no clever framing, no length prefixes, no nesting. The
signature *only* covers the first two parts; the verifier reads them as
opaque bytes (not as JSON) before recomputing the HMAC.

### Why HMAC?

HS256 uses a **shared secret**: both the issuer (auth server) and the
verifier (resource server) hold the same key. Easy to set up, but anyone
who can verify can also forge — which becomes a problem the moment you have
more than one verifier.

The alternative is **asymmetric signing** (RS256, ES256, EdDSA): the issuer
signs with a private key, and verifiers check with a public key. The public
key can be safely shared at a `/.well-known/jwks.json` endpoint, and it
cannot be used to mint tokens. We'll move to RS256 in a later milestone.

## Validation checklist

These are the checks `jwt-protected-api` performs, in order. Skipping any of
them is a known vulnerability class.

1. **Three parts.** Reject anything that doesn't split on `.` into exactly 3.
2. **`alg` allowlist.** Decide what you accept (HS256 here) and reject
   everything else — including `none`, and including a different valid alg
   that happens to use the same key bytes.
3. **Signature recompute and constant-time compare.** Recompute HMAC over
   `header.payload` with *your* secret. Compare with `FixedTimeEquals` (or
   equivalent) — a naive byte-by-byte compare leaks via timing.
4. **`iss` matches.** A token from a different issuer (even one you trust for
   another app) shouldn't authenticate against you.
5. **`aud` matches.** A token minted for service A must not be replayable at
   service B. Frequently skipped in the wild; frequently exploited.
6. **`exp` is in the future.** Allow a small clock skew (a few seconds) so
   tiny clock drift doesn't cause user-visible 401s.
7. *(optional)* **`nbf` is in the past**, **`jti` not seen before**, etc.

The `JwtValidator` in
[`jwt-protected-api/Program.cs`](../apps/jwt-protected-api/Program.cs) does
1–6. The Attack Playground project will turn each one off, one at a time,
and demonstrate the corresponding exploit.

## Things that surprise people

- **Decoding does not verify.** Pasting a JWT into jwt.io and seeing the
  payload doesn't mean anything beyond "this is a JWT-shaped string." Run
  `/debug/decode` on this lab's protected API for the same demonstration.
- **JWTs are not session tokens.** Once minted, you can't easily un-mint
  them — a user's "logout" doesn't invalidate a JWT that's already in their
  attacker's hands. Short `exp` and a server-side denylist (or an opaque
  session token) are the usual mitigations.
- **Storing JWTs in `localStorage` is a footgun.** Any XSS gets the token.
  We don't have a frontend in this lab, but it's worth noting now.
- **HS256 keys must be long enough.** RFC 7518 calls for ≥ 256 bits of
  entropy. Short or guessable secrets lose the whole game.
