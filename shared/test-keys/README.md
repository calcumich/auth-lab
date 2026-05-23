# test-keys

Reserved for asymmetric signing material (RSA / EC keypairs) once we move
beyond HS256.

For the current HMAC-only milestone, the dev secret lives in each app's
`appsettings.Development.json`. There's nothing to put here yet.

When we add RS256:
- `dev-only-rsa-private.pem` — used by `jwt-auth-server` to sign
- `dev-only-rsa-public.pem` — published by `jwt-auth-server` and consumed
  by `jwt-protected-api`

Filenames will continue to shout "dev only". Nothing here will ever be safe
to use against a real system.
