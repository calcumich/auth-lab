# jwt-protected-api

A resource server. Validates HMAC-SHA256 JWTs minted by [`jwt-auth-server`](../jwt-auth-server/README.md).

Listens on **`http://localhost:5002`**.

## Why this exists

Validation is hand-rolled in [`Program.cs`](Program.cs). Every check a
production library would do — alg allowlist, signature recompute,
constant-time compare, issuer, audience, expiry — is spelled out as a
numbered step you can read top to bottom and toggle individually. That last
property is what makes this a useful base for the JWT Attack Playground project.

## Endpoints

| Method | Path                       | Auth required |
| ------ | -------------------------- | ------------- |
| GET    | `/health`                  | none |
| GET    | `/protected`               | any valid JWT (echoes back parsed claims) |
| GET    | `/admin`                   | valid JWT **and** `role=admin` |
| GET    | `/debug/decode?token=...`  | none — decodes WITHOUT verifying |

## Run it

In one terminal, start `jwt-auth-server` first (so you can mint a token).
In another terminal:

```powershell
dotnet run --project apps/jwt-protected-api
```

## PowerShell examples

### Happy path

```powershell
# 1. Mint a token from the auth server.
$token = (Invoke-RestMethod -Method Post `
    -Uri http://localhost:5001/login `
    -ContentType 'application/json' `
    -Body (@{ username = 'alice'; password = 'password123' } | ConvertTo-Json)
).access_token

# 2. Use it as a bearer token.
Invoke-RestMethod -Uri http://localhost:5002/protected `
    -Headers @{ Authorization = "Bearer $token" }
# message : you are authenticated
# claims  : @{iss=...; aud=...; sub=alice; iat=...; exp=...; role=user}
```

### Role-based access

```powershell
# alice is `role=user` — gets 403 from /admin
try {
    Invoke-RestMethod -Uri http://localhost:5002/admin `
        -Headers @{ Authorization = "Bearer $token" }
} catch { $_.Exception.Response.StatusCode }   # Forbidden

# admin/admin123 succeeds
$adminToken = (Invoke-RestMethod -Method Post `
    -Uri http://localhost:5001/login `
    -ContentType 'application/json' `
    -Body (@{ username = 'admin'; password = 'admin123' } | ConvertTo-Json)
).access_token

Invoke-RestMethod -Uri http://localhost:5002/admin `
    -Headers @{ Authorization = "Bearer $adminToken" }
```

### Rejection scenarios

The repo ships pre-made fixture tokens in
[`shared/sample-tokens/`](../../shared/sample-tokens/) so you can try each
failure mode without having to construct broken tokens by hand.

```powershell
# No Authorization header → 401, "missing or non-Bearer Authorization header"
try { Invoke-RestMethod http://localhost:5002/protected } catch { $_ }

# Expired token (iat an hour ago, exp 1 second after that) → 401, "token expired"
$expired = Get-Content shared/sample-tokens/expired.jwt -Raw
$expired = $expired.Trim()
try {
    Invoke-RestMethod -Uri http://localhost:5002/protected `
        -Headers @{ Authorization = "Bearer $expired" }
} catch { $_.ErrorDetails.Message }

# Token with wrong issuer → 401, "iss mismatch"
$bad = (Get-Content shared/sample-tokens/wrong-issuer.jwt -Raw).Trim()
try {
    Invoke-RestMethod -Uri http://localhost:5002/protected `
        -Headers @{ Authorization = "Bearer $bad" }
} catch { $_.ErrorDetails.Message }

# Tampered signature → 401, "signature mismatch"
$tampered = (Get-Content shared/sample-tokens/tampered-signature.jwt -Raw).Trim()
try {
    Invoke-RestMethod -Uri http://localhost:5002/protected `
        -Headers @{ Authorization = "Bearer $tampered" }
} catch { $_.ErrorDetails.Message }
```

### Decode a token without verifying

```powershell
# /debug/decode shows you the header and payload — anyone can. Try changing
# a character in the payload of a copied token and re-decoding: the change is
# visible. Now hit /protected with the same modified token and watch it 401.
Invoke-RestMethod "http://localhost:5002/debug/decode?token=$token"
```

## Configuration

| Key                                  | Where                              | What it does |
| ------------------------------------ | ---------------------------------- | ------------ |
| `Jwt:Issuer`                         | `appsettings.json`                 | Required value of the `iss` claim |
| `Jwt:Audience`                       | `appsettings.json`                 | Required value of the `aud` claim |
| `Jwt:ClockSkewSeconds`               | `appsettings.json`                 | Tolerance for `exp` enforcement |
| `Jwt:WARNING_DEV_ONLY_HMAC_SECRET`   | `appsettings.Development.json`     | Must match the auth server's secret |
