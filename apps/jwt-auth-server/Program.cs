// =============================================================================
// jwt-auth-server
//
// Issues HMAC-SHA256 signed JWTs to clients who present valid credentials.
//
// Everything that touches the JWT itself is hand-rolled (see JwtSigner and
// Base64Url at the bottom of this file). The whole point of auth-lab is to
// see what the framework would otherwise do for you.
// =============================================================================

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ---- Config ----------------------------------------------------------------
// Issuer and audience are *string identifiers*, not URLs. They tell consumers
// which server minted the token (`iss`) and which audience it's intended for
// (`aud`). The protected API will reject tokens whose iss/aud don't match the
// values it expects — that's how a token meant for service X gets rejected if
// replayed against service Y.
var jwtConfig = builder.Configuration.GetSection("Jwt");
var issuer = jwtConfig["Issuer"] ?? throw new InvalidOperationException("Jwt:Issuer missing");
var audience = jwtConfig["Audience"] ?? throw new InvalidOperationException("Jwt:Audience missing");
var lifetimeSeconds = int.Parse(jwtConfig["AccessTokenLifetimeSeconds"]
    ?? throw new InvalidOperationException("Jwt:AccessTokenLifetimeSeconds missing"));
var hmacSecret = jwtConfig["WARNING_DEV_ONLY_HMAC_SECRET"]
    ?? throw new InvalidOperationException("Jwt:WARNING_DEV_ONLY_HMAC_SECRET missing");

// ---- "User store" ----------------------------------------------------------
// Two hardcoded users, plaintext passwords. Lab-only. A real system would
// store argon2/bcrypt hashes in a database and never compare passwords with
// string ==. We're skipping that on purpose so the auth flow stays the focus.
var users = new Dictionary<string, (string Password, string Role)>
{
    ["alice"] = ("password123", "user"),
    ["admin"] = ("admin123",   "admin"),
};

// ---- Endpoints -------------------------------------------------------------

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));

// POST /login  { "username": "...", "password": "..." }
//
// On success returns a standard OAuth2-style token response:
//   { "access_token": "...", "token_type": "Bearer", "expires_in": 900 }
//
// `expires_in` is seconds, not a timestamp — the client computes its own
// absolute expiry if it cares. The token itself also carries `exp` so the
// resource server can enforce expiration without trusting the client.
app.MapPost("/login", (LoginRequest req) =>
{
    if (!users.TryGetValue(req.Username, out var u) || u.Password != req.Password)
    {
        // Deliberately vague: don't tell the caller WHICH part was wrong. That
        // would let an attacker enumerate valid usernames.
        return Results.Json(new { error = "invalid credentials" }, statusCode: 401);
    }

    var now = DateTimeOffset.UtcNow;
    var token = JwtSigner.SignHs256(
        issuer:     issuer,
        audience:   audience,
        subject:    req.Username,
        role:       u.Role,
        issuedAt:   now,
        expiresAt:  now.AddSeconds(lifetimeSeconds),
        hmacSecret: hmacSecret);

    return Results.Ok(new
    {
        access_token = token,
        token_type = "Bearer",
        expires_in = lifetimeSeconds,
    });
});

// GET /.well-known/jwt-info
//
// Inspectability endpoint. Reports what algorithm we sign with and what
// iss/aud values we use, so the operator of the protected API knows how to
// configure its validator. The shared HMAC secret is intentionally NOT
// returned — with HMAC, knowing the secret means you can mint tokens.
//
// (Asymmetric signing flips this: you'd publish a public key here, like real
// systems do at /.well-known/jwks.json. We'll get there in a later milestone.)
app.MapGet("/.well-known/jwt-info", () => Results.Ok(new
{
    issuer,
    audience,
    algorithm = "HS256",
    note = "HMAC secret intentionally NOT exposed. With HS256, both this " +
           "server and the verifier must be configured with the same secret.",
}));

app.Run();

// ============================================================================

record LoginRequest(string Username, string Password);

// ----------------------------------------------------------------------------
// JwtSigner — hand-rolled HS256 (HMAC-SHA256) JWT minting.
//
// A JWT is just three base64url-encoded parts joined by dots:
//
//     base64url(header) . base64url(payload) . base64url(signature)
//
// The signature is HMAC-SHA256 over the literal bytes of the first two parts
// (including the dot between them), keyed by the shared secret.
// ----------------------------------------------------------------------------
static class JwtSigner
{
    public static string SignHs256(
        string issuer,
        string audience,
        string subject,
        string role,
        DateTimeOffset issuedAt,
        DateTimeOffset expiresAt,
        string hmacSecret)
    {
        // 1. HEADER
        //    `alg` declares the signing algorithm. `typ` is conventionally "JWT".
        //    A verifier MUST check `alg` matches what it expects — accepting the
        //    header's stated alg without question is the classic `alg: none`
        //    vulnerability.
        var header = new { alg = "HS256", typ = "JWT" };
        var headerB64 = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header));

        // 2. PAYLOAD (the "claims set")
        //    Standard ("registered") claims have 3-letter names defined by RFC 7519:
        //      iss = issuer    — who minted the token
        //      aud = audience  — who the token is intended for
        //      sub = subject   — the principal (here: the username)
        //      iat = issued-at — unix seconds, when minted
        //      exp = expires   — unix seconds, after which the token is invalid
        //    Custom ("private") claims use any other name. We add `role` here.
        //    All values are JSON — strings, numbers, bools, arrays, objects.
        var payload = new Dictionary<string, object>
        {
            ["iss"]  = issuer,
            ["aud"]  = audience,
            ["sub"]  = subject,
            ["iat"]  = issuedAt.ToUnixTimeSeconds(),
            ["exp"]  = expiresAt.ToUnixTimeSeconds(),
            ["role"] = role,
        };
        var payloadB64 = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));

        // 3. SIGNATURE
        //    HMAC-SHA256 over the literal ASCII bytes of "header.payload",
        //    keyed by the shared secret. This is what makes the token
        //    tamper-evident: change a single byte of header or payload and the
        //    signature stops matching.
        //
        //    The signature does NOT encrypt anything — header and payload are
        //    plain base64url JSON. Anyone can read them. Only someone with the
        //    secret can produce a valid signature.
        var signingInput = $"{headerB64}.{payloadB64}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(hmacSecret));
        var sigBytes = hmac.ComputeHash(Encoding.UTF8.GetBytes(signingInput));
        var sigB64 = Base64Url.Encode(sigBytes);

        return $"{signingInput}.{sigB64}";
    }
}

// ----------------------------------------------------------------------------
// Base64Url encoding — base64 with two character substitutions and no padding.
//
// Standard base64 uses '+' and '/' (which need URL-encoding) and pads with '='
// (which has special meaning in URLs). The base64url variant (RFC 4648 §5)
// substitutes '-' and '_' and drops the padding. JWTs use this everywhere.
// ----------------------------------------------------------------------------
static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
               .TrimEnd('=')
               .Replace('+', '-')
               .Replace('/', '_');
}
