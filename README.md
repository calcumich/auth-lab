# auth-lab

A learning-focused, multi-project repository for understanding authentication: JWTs,
SAML, SSO flows, claims, signatures, token validation, and the mistakes that make
auth go wrong in the real world.

The goal is not to build a production auth system. The goal is to build small,
inspectable services that make the underlying mechanics obvious.

## Project index

| # | Project | Status | What it teaches |
|---|---------|--------|-----------------|
| 1 | [`apps/jwt-auth-server`](apps/jwt-auth-server) + [`apps/jwt-protected-api`](apps/jwt-protected-api) | in progress | JWT issue + validate, claims, HMAC signing, bearer auth |
| 2 | `apps/jwt-attack-playground` | planned | `alg:none`, signature stripping, claim tampering, key confusion |
| 3 | `apps/sso-idp` + `sso-app-a` + `sso-app-b` | planned | Trust boundaries, token delegation, multi-SP SSO |
| 4 | `apps/saml-idp` + `apps/saml-sp` | planned | SAML assertions, XML signatures, browser redirect flow |
| 5 | `apps/auth-inspector` | planned | Decode + explain JWT/SAML payloads with claim hints |
| 6 | (comparison write-up) | planned | JWT vs SAML tradeoffs in `docs/` |

## Repo layout

```
auth-lab/
├── SPEC.md              # learning goals + design principles
├── TASKS.md             # milestone tracker
├── NOTES.md             # running scratchpad
├── docs/                # long-form write-ups of concepts learned
├── apps/                # one folder per service
├── shared/
│   ├── sample-tokens/   # pre-made JWTs (valid / expired / tampered / alg:none)
│   └── test-keys/       # dev-only signing material — never use in production
└── auth-lab.sln
```

## Start here

1. Read [`SPEC.md`](SPEC.md) for goals and ground rules.
2. Open the JWT slice: [`apps/jwt-auth-server/README.md`](apps/jwt-auth-server/README.md).

## Conventions

- All secrets in this repo are dev-only. Filenames and config keys shout this loudly.
- Code is heavily commented. Comments explain the *why* of each auth decision —
  this is a teaching repo, not a style exemplar for production code.
- Each app runs standalone with `dotnet run`. No Docker, no DB, no orchestration.
