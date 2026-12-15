using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace CardControl.Tests.Support;

/// <summary>
/// Issues RS256 access tokens shaped exactly like the mock identity provider's, so the API's real
/// token validation can be exercised without a network call to an authorisation server.
/// </summary>
public sealed class TestTokenIssuer : IDisposable
{
    public const string Issuer = "https://test-idp.example";
    public const string Audience = "api://card-control";
    public const string RequiredRole = "CardControl.Write";
    public const string ClientId = "partner-app";

    private readonly RSA _signingKey = RSA.Create(2048);
    private readonly JsonWebTokenHandler _handler = new();

    public SecurityKey SigningKey => new RsaSecurityKey(_signingKey) { KeyId = "test-signing-key" };

    /// <summary>A token the API should accept: right issuer, audience, lifetime and role.</summary>
    public string IssueValid() => Issue();

    public string Issue(
        string[]? roles = null,
        string? audience = null,
        string? issuer = null,
        TimeSpan? lifetime = null,
        SecurityKey? signingKey = null)
    {
        roles ??= [RequiredRole];
        var now = DateTime.UtcNow;
        var expires = now.Add(lifetime ?? TimeSpan.FromMinutes(30));

        var claims = new Dictionary<string, object>
        {
            ["sub"] = "3b8f2c6e-9a1d-4f7b-8e2c-5d6a7b8c9d01",
            ["azp"] = ClientId,
            ["azpacr"] = "1",
            ["ver"] = "2.0",
        };

        if (roles.Length > 0)
        {
            claims["roles"] = roles;
        }

        return _handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer ?? Issuer,
            Audience = audience ?? Audience,
            Claims = claims,
            // An already-expired token gets a matching nbf/iat, as the mock provider does.
            NotBefore = expires < now ? expires.AddHours(-1) : now,
            IssuedAt = expires < now ? expires.AddHours(-1) : now,
            Expires = expires,
            TokenType = "JWT",
            SigningCredentials = new SigningCredentials(
                signingKey ?? SigningKey, SecurityAlgorithms.RsaSha256),
        });
    }

    public void Dispose()
    {
        _signingKey.Dispose();
    }
}
