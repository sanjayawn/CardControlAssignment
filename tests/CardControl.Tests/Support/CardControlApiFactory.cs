using System.Net.Http.Headers;
using System.Security.Cryptography;
using CardControl.Api.Controllers;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace CardControl.Tests.Support;

/// <summary>
/// Hosts the real API in memory with the bank's downstream services and identity provider replaced by
/// in-process doubles.
/// </summary>
/// <remarks>
/// Everything that matters stays real: JWT validation (signature, issuer, audience, lifetime, role),
/// PEM key loading, JWE decryption, the HTTP clients, model validation and the error contract. Only
/// the network is faked, so the tests are deterministic and need nothing started by hand.
/// </remarks>
public sealed class CardControlApiFactory : WebApplicationFactory<Program>
{
    // One key pair for the whole test run: RSA key generation is the slowest thing these tests would
    // otherwise do, and the key is a fixture, not a subject.
    private static readonly Lazy<byte[]> SharedKey = new(
        () =>
        {
            using var key = RSA.Create(3072);
            return key.ExportPkcs8PrivateKey();
        },
        LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly string _privateKeyPath;

    public CardControlApiFactory()
    {
        // A throwaway key pair for the API to decrypt with, written as PEM so that the production
        // key-loading path is the one under test. Removed again on disposal.
        PanEncryptionKey = RSA.Create();
        PanEncryptionKey.ImportPkcs8PrivateKey(SharedKey.Value, out _);

        _privateKeyPath = Path.Combine(Path.GetTempPath(), $"cardcontrol-test-{Guid.NewGuid():N}.pem");
        File.WriteAllText(_privateKeyPath, PanEncryptionKey.ExportPkcs8PrivateKeyPem());

        Downstream = Bank.CreateHandler();
    }

    /// <summary>The bank's key pair; tests encrypt PANs with it as the partner would.</summary>
    public RSA PanEncryptionKey { get; }

    /// <summary>The in-process tokenisation API and card platform.</summary>
    public FakeBankServices Bank { get; } = new();

    /// <summary>Every downstream request the API made, in order.</summary>
    public StubHttpMessageHandler Downstream { get; }

    public TestTokenIssuer Tokens { get; } = new();

    /// <summary>A client with a valid access token and initiating user already attached.</summary>
    public HttpClient CreateAuthorisedClient(
        string? accessToken = null,
        string initiatingUser = "jane.smith@acme.example")
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", accessToken ?? Tokens.IssueValid());

        if (initiatingUser.Length > 0)
        {
            client.DefaultRequestHeaders.Add(CardsController.InitiatingUserHeader, initiatingUser);
        }

        return client;
    }

    /// <summary>A compact JWE of the given PAN, encrypted the way the partner's tool does.</summary>
    public string EncryptPan(string pan, string keyId = TestJwe.DefaultKeyId) =>
        TestJwe.Encrypt(pan, PanEncryptionKey, keyId);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(Environments.Production);

        builder.ConfigureAppConfiguration(configuration => configuration.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Authentication:Authority"] = TestTokenIssuer.Issuer,
                ["Authentication:Audience"] = TestTokenIssuer.Audience,
                ["Authentication:RequiredRole"] = TestTokenIssuer.RequiredRole,
                ["Authentication:RoleClaimType"] = "roles",
                ["Authentication:RequireHttpsMetadata"] = "true",
                // No skew, so an expired token is expired.
                ["Authentication:ClockSkewSeconds"] = "0",

                ["Jwe:PrivateKeyPath"] = _privateKeyPath,
                ["Jwe:KeyId"] = TestJwe.DefaultKeyId,

                ["Entitlements:AllowedCorporateIds:0"] = "CORP-1001",
                ["Entitlements:AllowedCorporateIds:1"] = "CORP-2002",

                ["Tokenisation:BaseUrl"] = $"http://{FakeBankServices.TokenisationHost}",
                ["Tokenisation:TimeoutSeconds"] = "5",
                ["CardPlatform:BaseUrl"] = $"http://{FakeBankServices.CardPlatformHost}",
                ["CardPlatform:TimeoutSeconds"] = "5",
                ["CardPlatform:Channel"] = "partner-app",

                ["Logging:LogLevel:Default"] = "Warning",
            }));

        builder.ConfigureTestServices(services =>
        {
            // Validate tokens against the test signing key instead of fetching JWKS over the network.
            // Everything else about token validation stays exactly as configured by the application.
            services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, options =>
            {
                var configuration = new OpenIdConnectConfiguration { Issuer = TestTokenIssuer.Issuer };
                configuration.SigningKeys.Add(Tokens.SigningKey);
                options.Configuration = configuration;
            });

            services.ConfigureHttpClientDefaults(http =>
                http.ConfigurePrimaryHttpMessageHandler(() => Downstream));
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (!disposing)
        {
            return;
        }

        PanEncryptionKey.Dispose();
        Tokens.Dispose();

        try
        {
            File.Delete(_privateKeyPath);
        }
        catch (IOException)
        {
            // A leftover temporary key in the OS temp directory must not fail a test run.
        }
    }
}
