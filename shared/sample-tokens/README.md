# sample-tokens

Pre-built JWT fixtures for exercising the resource server's validation paths.
All tokens are signed with the dev HMAC secret in `appsettings.Development.json`
— they only work against this lab.

| File                       | Expected outcome at `/protected` | Why |
| -------------------------- | -------------------------------- | --- |
| `valid-user.jwt`           | 200                              | `sub=alice`, `role=user`, fresh signature |
| `valid-admin.jwt`          | 200                              | `sub=admin`, `role=admin`, fresh signature — also passes `/admin` |
| `expired.jwt`              | 401 "token expired"              | `iat` an hour ago, `exp` one second after that |
| `wrong-issuer.jwt`         | 401 "iss mismatch"               | Valid signature, but `iss` is a stranger |
| `tampered-signature.jwt`   | 401 "signature mismatch"         | Last signature byte flipped — HMAC no longer matches |

## Regenerate

The tokens above are checked in. To regenerate them (e.g. after rotating the
dev secret), run from the repo root:

```bash
python shared/sample-tokens/generate.py
```

The generator script ([`generate.py`](generate.py)) is itself a teaching
artifact: it's a 30-line Python implementation of HS256 JWT signing that
mirrors the C# version in `apps/jwt-auth-server/Program.cs`. Reading it next
to the C# is a useful exercise in seeing past language to the protocol.

## Note on freshness

`valid-user.jwt` and `valid-admin.jwt` have a 1-hour lifetime. If they appear
to fail the `exp` check, regenerate them.
