# TASKS

Milestone tracker for `auth-lab`. Tasks are grouped by project. Check items off
as they ship.

---

## Project 1 — JWT Core

### JWT-001: Repo skeleton
- [x] `SPEC.md`, `TASKS.md`, `NOTES.md`, root `README.md`
- [x] `docs/`, `apps/`, `shared/sample-tokens/`, `shared/test-keys/`
- [x] `auth-lab.sln` at repo root
- [x] `.gitignore` for .NET

### JWT-002: `jwt-auth-server`
- [x] ASP.NET Core minimal API project under `apps/jwt-auth-server`
- [x] `GET /health` → `{ "status": "ok" }`
- [x] `POST /login` with hardcoded users:
  - `alice` / `password123` → role `user`
  - `admin` / `admin123` → role `admin`
- [x] Returns `{ access_token, token_type: "Bearer", expires_in }`
- [x] HMAC-SHA256 signing, dev-only secret in `appsettings.Development.json`
- [x] `GET /.well-known/jwt-info` exposing issuer / audience / algorithm
- [x] Heavy comments on header / payload / signature / claims
- [x] Hand-rolled (no `JwtBearer` / `System.IdentityModel` — BCL only)

### JWT-003: `jwt-protected-api`
- [x] ASP.NET Core minimal API project under `apps/jwt-protected-api`
- [x] `GET /health`
- [x] `GET /protected` — any valid bearer token; echoes parsed claims
- [x] `GET /admin` — requires `role=admin`
- [x] `GET /debug/decode?token=...` — decodes without validating (learning aid)
- [x] Validation parameters explicitly enumerated and commented
  (alg, signature, issuer, audience, expiry, clock skew)
- [x] Hand-rolled validator using `HMACSHA256` + `FixedTimeEquals`

### JWT-004: Sample token fixtures
- [x] `shared/sample-tokens/valid-user.jwt`
- [x] `shared/sample-tokens/valid-admin.jwt`
- [x] `shared/sample-tokens/expired.jwt`
- [x] `shared/sample-tokens/tampered-signature.jwt`
- [x] `shared/sample-tokens/wrong-issuer.jwt`
- [x] `shared/sample-tokens/README.md` explaining each
- [x] `shared/sample-tokens/generate.py` — reproducible regeneration script

### JWT-005: Local run + test docs
- [x] `apps/jwt-auth-server/README.md` — how to run, call `/login`
- [x] `apps/jwt-protected-api/README.md` — how to run, call `/protected`,
  test rejection scenarios
- [x] PowerShell examples (Windows-friendly)
- [x] `docs/jwt-anatomy.md` — what's actually inside a JWT

---

## Project 2 — JWT Attack Playground *(planned)*

- [ ] Spec the deliberate vulnerabilities (alg:none, no-verify, trusted claims)
- [ ] Scaffold `apps/jwt-attack-playground`
- [ ] Write attack walkthroughs in `docs/jwt-attacks.md`

## Project 3 — Mini SSO *(planned)*
## Project 4 — SAML Lite *(planned)*
## Project 5 — Auth Inspector *(planned)*
## Project 6 — JWT vs SAML comparison *(planned)*
