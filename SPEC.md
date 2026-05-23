# SPEC

## Purpose

`auth-lab` is a personal learning repository. Its job is to make authentication
mechanics — which are usually hidden behind frameworks and identity providers —
visible, inspectable, and breakable.

Every project in this repo should answer at least one of:

- *What is actually inside this token / assertion?*
- *What does the server check, and what happens when each check is removed?*
- *Where are the trust boundaries, and what crosses them?*

## Project arc

The repo will grow through six projects, in roughly this order:

1. **JWT Core** — issue and validate JWTs across two services. *(current)*
2. **JWT Attack Playground** — a deliberately broken API used to practice common
   JWT exploits (`alg:none`, unverified signatures, trusted client claims,
   shared-secret reuse).
3. **Mini SSO** — one IdP, multiple SPs, a single JWT trusted across them.
4. **SAML Lite** — a simplified SAML browser-redirect flow with signed XML.
5. **Auth Inspector** — a dev tool that decodes and explains tokens.
6. **JWT vs SAML comparison** — write-up of tradeoffs based on what was built.

Each project lives under `apps/` and ships with its own README. Cross-cutting
notes go in `docs/`.

## Design principles

- **Clarity over production architecture.** If a clever abstraction would hide
  the auth mechanics, don't add it. Inline the boring code.
- **No premature shared library.** `shared/` holds data (sample tokens, test
  keys), not code, until duplication actually hurts.
- **Heavy comments.** Each non-trivial line of auth code gets a comment
  explaining *why*, not *what*. The comments are the lesson.
- **Secrets are obviously dev-only.** Config keys and filenames carry warnings
  (`WARNING_DEV_ONLY_HMAC_SECRET`, `dev-only-hmac.key`). No secret in this repo
  should ever be reusable in a real system.
- **Inspectability over polish.** Endpoints that echo back parsed claims, decode
  tokens without validation, or expose IdP metadata are *features*, not leaks —
  this is a lab.
- **One thing at a time.** Each milestone introduces one new concept. No refresh
  tokens until JWT Core is solid. No RSA until HMAC is understood. No SAML until
  JWT is fluent.

## JWT Core scope (current milestone)

In scope:
- `POST /login` issuing HMAC-SHA256 JWTs with `iss`, `aud`, `sub`, `role`, `iat`, `exp`.
- `GET /protected` accepting any valid bearer token.
- `GET /admin` requiring `role=admin`.
- `GET /debug/decode` for learning — decodes without validating.
- `GET /.well-known/jwt-info` exposing issuer/audience/algorithm for transparency.
- Hardcoded users: `alice/password123` (user), `admin/admin123` (admin).
- Sample tokens checked into `shared/sample-tokens/`.

Explicitly out of scope for this milestone:
- Refresh tokens
- RSA / asymmetric signing
- A real user store or password hashing
- Frontend
- HTTPS termination, CORS hardening, rate limiting
- SAML, SSO across multiple SPs
