# jwt-auth-server

Issues HMAC-SHA256 signed JWTs to clients who present valid credentials.

Listens on **`http://localhost:5001`**.

## Why this exists

The whole point of this app is to show what a JWT actually *is*. The signing
in [`Program.cs`](Program.cs) is hand-rolled with `HMACSHA256` and `Convert`
from the BCL — no `Microsoft.AspNetCore.Authentication.JwtBearer`, no
`System.IdentityModel.Tokens.Jwt`. Read it top to bottom and you've read every
line that builds a token.

## Endpoints

| Method | Path                       | Purpose |
| ------ | -------------------------- | ------- |
| GET    | `/health`                  | Liveness check |
| POST   | `/login`                   | Exchange username + password for an access token |
| GET    | `/.well-known/jwt-info`    | Reports issuer / audience / algorithm (transparency) |

## Hardcoded users

| Username | Password    | Role  |
| -------- | ----------- | ----- |
| alice    | password123 | user  |
| admin    | admin123    | admin |

There is no user store and no password hashing. This is on purpose.

## Run it

```powershell
dotnet run --project apps/jwt-auth-server
```

## PowerShell examples

### Get a token

```powershell
$resp = Invoke-RestMethod -Method Post `
    -Uri http://localhost:5001/login `
    -ContentType 'application/json' `
    -Body (@{ username = 'alice'; password = 'password123' } | ConvertTo-Json)

$resp
# access_token  : eyJhbGciOi...
# token_type    : Bearer
# expires_in    : 900

$token = $resp.access_token
```

### Inspect server config

```powershell
Invoke-RestMethod http://localhost:5001/.well-known/jwt-info
```

### Bad credentials

```powershell
try {
    Invoke-RestMethod -Method Post `
        -Uri http://localhost:5001/login `
        -ContentType 'application/json' `
        -Body (@{ username = 'alice'; password = 'wrong' } | ConvertTo-Json)
} catch {
    $_.Exception.Response.StatusCode  # Unauthorized
}
```

## What the issued token looks like

A successful login returns a 3-part dot-separated string:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.<payload-base64url>.<signature-base64url>
```

Decode the first two parts as base64url to see plain JSON. The third part is
the HMAC over the first two — see [`docs/jwt-anatomy.md`](../../docs/jwt-anatomy.md).

To inspect a token without involving a verifier, hit `/debug/decode` on the
[`jwt-protected-api`](../jwt-protected-api/README.md).

## Configuration

| Key                                  | Where                              | What it does |
| ------------------------------------ | ---------------------------------- | ------------ |
| `Jwt:Issuer`                         | `appsettings.json`                 | Goes into the `iss` claim |
| `Jwt:Audience`                       | `appsettings.json`                 | Goes into the `aud` claim |
| `Jwt:AccessTokenLifetimeSeconds`     | `appsettings.json`                 | How long minted tokens are valid |
| `Jwt:WARNING_DEV_ONLY_HMAC_SECRET`   | `appsettings.Development.json`     | The HMAC key. **Dev only.** |

The verifier in `jwt-protected-api` must be configured with the **same**
HMAC secret to accept tokens minted here.
