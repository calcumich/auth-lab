// =============================================================================
// jwt-protected-api
//
// A resource server. Validates HMAC-SHA256 JWTs minted by jwt-auth-server.
//
// Validation is hand-rolled (see JwtValidator below). Every check that a
// production library does — alg, signature, issuer, audience, expiry — is
// spelled out in code so you can see what each one defends against.
//
// Each check is also independently togglable, which makes this a useful
// starting point for the JWT Attack Playground project later: comment one
// check out and see what malicious tokens slip through.
// =============================================================================

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

// ---- Config ----------------------------------------------------------------
var jwtConfig = builder.Configuration.GetSection("Jwt");
var expectedIssuer   = jwtConfig["Issuer"]   ?? throw new InvalidOperationException("Jwt:Issuer missing");
var expectedAudience = jwtConfig["Audience"] ?? throw new InvalidOperationException("Jwt:Audience missing");
var clockSkewSeconds = int.Parse(jwtConfig["ClockSkewSeconds"]
    ?? throw new InvalidOperationException("Jwt:ClockSkewSeconds missing"));
var hmacSecret = jwtConfig["WARNING_DEV_ONLY_HMAC_SECRET"]
    ?? throw new InvalidOperationException("Jwt:WARNING_DEV_ONLY_HMAC_SECRET missing");

var validator = new JwtValidator(hmacSecret, expectedIssuer, expectedAudience, clockSkewSeconds);

// ---- Endpoints -------------------------------------------------------------

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));

// GET /protected
//
// Requires any valid bearer token. On success, echoes back the parsed claims
// — that's deliberate: it makes the contents of the JWT visible to whoever is
// learning, instead of disappearing into framework internals.
app.MapGet("/protected", (HttpContext ctx) =>
{
    var result = validator.ValidateFromRequest(ctx);
    return result.IsValid
        ? Results.Ok(new { message = "you are authenticated", claims = result.Claims })
        : Results.Json(new { error = result.Error }, statusCode: 401);
});

// GET /admin
//
// Requires a valid bearer token AND `role=admin`. Demonstrates that
// authorization (what you can do) is a separate decision from authentication
// (who you are). Both checks live here in plain code.
app.MapGet("/admin", (HttpContext ctx) =>
{
    var result = validator.ValidateFromRequest(ctx);
    if (!result.IsValid)
        return Results.Json(new { error = result.Error }, statusCode: 401);

    if (!result.Claims!.TryGetValue("role", out var roleObj) || roleObj?.ToString() != "admin")
        return Results.Json(new { error = "role 'admin' required" }, statusCode: 403);

    return Results.Ok(new { message = "you are admin", claims = result.Claims });
});

// GET /debug/decode?token=...
//
// LEARNING ENDPOINT. Decodes a JWT WITHOUT verifying its signature.
//
// This drives home the most important fact about JWTs: header and payload are
// just base64url-encoded JSON. Anyone with the token can read them. The
// signature is the only thing that proves they haven't been changed.
//
// Try it: paste a token from /login here, then try changing one character in
// the payload and pasting the result. /debug/decode will happily show the
// modified payload — but /protected will reject the same token because the
// signature no longer matches.
app.MapGet("/debug/decode", (string token) =>
{
    var parts = token.Split('.');
    if (parts.Length != 3)
        return Results.BadRequest(new { error = "expected 3 dot-separated parts" });

    try
    {
        var headerJson  = Encoding.UTF8.GetString(Base64Url.Decode(parts[0]));
        var payloadJson = Encoding.UTF8.GetString(Base64Url.Decode(parts[1]));
        return Results.Ok(new
        {
            header           = JsonSerializer.Deserialize<JsonElement>(headerJson),
            payload          = JsonSerializer.Deserialize<JsonElement>(payloadJson),
            signature_b64url = parts[2],
            note = "Signature NOT verified. Use GET /protected to test verification.",
        });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = $"could not decode: {ex.Message}" });
    }
});

app.Run();

// ============================================================================

// ----------------------------------------------------------------------------
// JwtValidator — hand-rolled HS256 verification.
//
// The order of checks below matters less than completeness: every one of
// these defends against a real-world failure mode. Skipping any one of them
// is a known JWT vulnerability class. They're listed one by one so you can
// turn them off in the attack-playground project and see the attack work.
// ----------------------------------------------------------------------------
class JwtValidator
{
    private readonly byte[] _secret;
    private readonly string _expectedIssuer;
    private readonly string _expectedAudience;
    private readonly int    _clockSkewSeconds;

    public JwtValidator(string secret, string issuer, string audience, int clockSkewSeconds)
    {
        _secret           = Encoding.UTF8.GetBytes(secret);
        _expectedIssuer   = issuer;
        _expectedAudience = audience;
        _clockSkewSeconds = clockSkewSeconds;
    }

    public ValidationResult ValidateFromRequest(HttpContext ctx)
    {
        // Pull the bearer token out of the Authorization header.
        // Format per RFC 6750: `Authorization: Bearer <token>`.
        var auth = ctx.Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(auth) ||
            !auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return ValidationResult.Fail("missing or non-Bearer Authorization header");
        }
        return Validate(auth["Bearer ".Length..].Trim());
    }

    public ValidationResult Validate(string token)
    {
        // ---- 1. Structural check ------------------------------------------
        // A JWT MUST be three dot-separated parts: header.payload.signature.
        var parts = token.Split('.');
        if (parts.Length != 3)
            return ValidationResult.Fail("token must have 3 parts");

        // ---- 2. Parse and check the header --------------------------------
        // Critical: we check `alg` against an explicit allowlist. Trusting the
        // header's claim of which algorithm to use is the classic `alg: none`
        // attack — a token with `{"alg":"none"}` and no signature is accepted
        // by naive verifiers. We reject anything other than HS256.
        JsonElement header;
        try
        {
            header = JsonSerializer.Deserialize<JsonElement>(Base64Url.Decode(parts[0]));
        }
        catch
        {
            return ValidationResult.Fail("header is not valid base64url JSON");
        }
        if (!header.TryGetProperty("alg", out var algProp) || algProp.GetString() != "HS256")
            return ValidationResult.Fail("alg must be HS256");

        // ---- 3. Verify the signature --------------------------------------
        // Recompute HMAC-SHA256 over the raw "header.payload" bytes using OUR
        // secret (not anything from the token). Then constant-time compare
        // against the signature the token claims.
        //
        // FixedTimeEquals is important: a naive byte-by-byte compare returns
        // early on the first mismatch, leaking via timing how many leading
        // bytes match. That's enough information for a remote attacker to
        // forge a valid signature byte-by-byte over many requests.
        var signingInput = Encoding.UTF8.GetBytes($"{parts[0]}.{parts[1]}");
        byte[] expectedSig;
        using (var hmac = new HMACSHA256(_secret))
            expectedSig = hmac.ComputeHash(signingInput);

        byte[] providedSig;
        try { providedSig = Base64Url.Decode(parts[2]); }
        catch { return ValidationResult.Fail("signature is not valid base64url"); }

        if (!CryptographicOperations.FixedTimeEquals(expectedSig, providedSig))
            return ValidationResult.Fail("signature mismatch");

        // ---- 4. Parse the payload -----------------------------------------
        // Now (and only now) is it safe to trust the contents.
        JsonElement payload;
        try
        {
            payload = JsonSerializer.Deserialize<JsonElement>(Base64Url.Decode(parts[1]));
        }
        catch
        {
            return ValidationResult.Fail("payload is not valid base64url JSON");
        }

        // ---- 5. Issuer (`iss`) --------------------------------------------
        // A token signed by some other server we happen to share a key with
        // (or a typo'd issuer string) shouldn't authenticate against us.
        if (!payload.TryGetProperty("iss", out var iss) || iss.GetString() != _expectedIssuer)
            return ValidationResult.Fail($"iss mismatch (expected '{_expectedIssuer}')");

        // ---- 6. Audience (`aud`) ------------------------------------------
        // A token minted for a different downstream service must not be
        // replayable here. This is one of the most commonly skipped checks
        // and a frequent source of real bugs.
        if (!payload.TryGetProperty("aud", out var aud) || aud.GetString() != _expectedAudience)
            return ValidationResult.Fail($"aud mismatch (expected '{_expectedAudience}')");

        // ---- 7. Expiration (`exp`) ----------------------------------------
        // `exp` is unix seconds. Allow a small clock skew so a few seconds of
        // drift between the auth server's clock and ours doesn't cause
        // spurious 401s right at the edge.
        if (!payload.TryGetProperty("exp", out var expProp) || !expProp.TryGetInt64(out var expUnix))
            return ValidationResult.Fail("exp missing or not an integer");

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (nowUnix > expUnix + _clockSkewSeconds)
            return ValidationResult.Fail("token expired");

        // ---- 8. Surface claims --------------------------------------------
        // Build a plain dictionary so the endpoint can echo claims back. In a
        // real system you'd typically project these onto a ClaimsPrincipal
        // and let downstream code use [Authorize] / User.IsInRole(...) — but
        // the dictionary keeps things visible for learning.
        var claims = new Dictionary<string, object?>();
        foreach (var prop in payload.EnumerateObject())
        {
            claims[prop.Name] = prop.Value.ValueKind switch
            {
                JsonValueKind.String => prop.Value.GetString(),
                JsonValueKind.Number => prop.Value.TryGetInt64(out var n) ? n : prop.Value.GetDouble(),
                JsonValueKind.True   => true,
                JsonValueKind.False  => false,
                JsonValueKind.Null   => null,
                _ => prop.Value.ToString(),
            };
        }
        return ValidationResult.Ok(claims);
    }
}

record ValidationResult(bool IsValid, Dictionary<string, object?>? Claims, string? Error)
{
    public static ValidationResult Ok(Dictionary<string, object?> claims) => new(true,  claims, null);
    public static ValidationResult Fail(string error)                     => new(false, null,   error);
}

// Same Base64Url helper as in jwt-auth-server. Kept inline (rather than in a
// shared library) so each project remains a self-contained reading exercise.
static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string s)
    {
        var b64 = s.Replace('-', '+').Replace('_', '/');
        switch (b64.Length % 4)
        {
            case 2: b64 += "=="; break;
            case 3: b64 += "=";  break;
        }
        return Convert.FromBase64String(b64);
    }
}
