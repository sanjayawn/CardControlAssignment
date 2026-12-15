using System.Text;
using CardControl.Api.Configuration;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services.Implementations;
using CardControl.Tests.Support;
using Microsoft.Extensions.Options;

namespace CardControl.Tests.Unit;

public sealed class CorporateEntitlementServiceTests
{
    [Theory]
    [InlineData("CORP-1001", true)]
    [InlineData("CORP-2002", true)]
    [InlineData("CORP-3003", false)]
    [InlineData("corp-1001", false)]   // identifiers are matched exactly
    [InlineData("CORP-1001 ", false)]
    [InlineData("", false)]
    public void Only_configured_corporates_are_entitled(string corporateId, bool expected)
    {
        var service = Service("CORP-1001", "CORP-2002");

        Assert.Equal(expected, service.IsEntitled(corporateId));
    }

    [Fact]
    public void Exposes_the_configured_corporates()
    {
        Assert.Equal(["CORP-1001", "CORP-2002"], Service("CORP-1001", "CORP-2002").EntitledCorporateIds.Order());
    }

    [Fact]
    public void Nothing_is_entitled_when_nothing_is_configured()
    {
        Assert.False(Service().IsEntitled("CORP-1001"));
    }

    private static CorporateEntitlementService Service(params string[] corporateIds) =>
        new(Options.Create(new EntitlementOptions { AllowedCorporateIds = corporateIds }));
}

public sealed class PanFormatTests
{
    [Theory]
    [InlineData("4111111111111111")]
    [InlineData("401288888888188")]    // 15 digits
    [InlineData("400000000000")]       // 12 digits, the minimum
    [InlineData("4000000000000000000")] // 19 digits, the maximum
    public void Accepts_a_plausible_card_number(string pan)
    {
        Assert.True(PanFormat.IsWellFormed(Encoding.UTF8.GetBytes(pan)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("41111111111")]            // 11 digits
    [InlineData("41111111111111111111")]   // 20 digits
    [InlineData("4111 1111 1111 1111")]
    [InlineData("4111-1111-1111-1111")]
    [InlineData("411111111111111a")]
    [InlineData("{\"pan\":\"4111\"}")]
    public void Rejects_anything_else(string payload)
    {
        Assert.False(PanFormat.IsWellFormed(Encoding.UTF8.GetBytes(payload)));
    }

    [Fact]
    public void Rejects_arbitrary_binary_of_a_plausible_length()
    {
        Assert.False(PanFormat.IsWellFormed([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]));
    }
}

public sealed class SensitiveBufferTests
{
    [Fact]
    public void Exposes_the_payload_until_disposed()
    {
        var buffer = new SensitiveBuffer(Encoding.UTF8.GetBytes("4111111111111111"));

        Assert.Equal(16, buffer.Length);
        Assert.Equal("4111111111111111", Encoding.UTF8.GetString(buffer.Span));

        buffer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => buffer.Span.Length);
    }

    [Fact]
    public void Zeroes_the_underlying_array_on_disposal()
    {
        var bytes = Encoding.UTF8.GetBytes("4111111111111111");
        var buffer = new SensitiveBuffer(bytes);

        buffer.Dispose();

        Assert.All(bytes, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Disposing_twice_is_harmless()
    {
        var buffer = new SensitiveBuffer(Encoding.UTF8.GetBytes("4111111111111111"));

        buffer.Dispose();
        buffer.Dispose();
    }
}

public sealed class ScratchBufferWriterTests
{
    [Fact]
    public void Collects_written_bytes()
    {
        using var writer = new ScratchBufferWriter(8);

        Encoding.UTF8.GetBytes("abc").CopyTo(writer.GetSpan(3));
        writer.Advance(3);

        Assert.Equal("abc", Encoding.UTF8.GetString(writer.WrittenSpan));
    }

    [Fact]
    public void Grows_without_losing_what_was_already_written()
    {
        using var writer = new ScratchBufferWriter(4);
        var payload = Encoding.UTF8.GetBytes(new string('x', 300));

        payload.CopyTo(writer.GetSpan(payload.Length));
        writer.Advance(payload.Length);

        Assert.Equal(payload, writer.WrittenSpan.ToArray());
    }

    [Fact]
    public void Cannot_be_used_after_disposal()
    {
        var writer = new ScratchBufferWriter(8);
        writer.Dispose();

        Assert.Throws<ObjectDisposedException>(() => writer.GetSpan(1));
    }
}

public sealed class PemFileJweKeyProviderTests : IDisposable
{
    private readonly List<string> _paths = [];

    public void Dispose()
    {
        foreach (var path in _paths)
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Loads_a_pem_private_key_and_serves_the_configured_key_id()
    {
        using var key = System.Security.Cryptography.RSA.Create(3072);
        var provider = Provider(key.ExportPkcs8PrivateKeyPem(), out _);

        using var loaded = provider.CreateDecryptionKey(TestJwe.DefaultKeyId);

        Assert.Equal(3072, loaded.KeySize);
        Assert.Equal(
            key.ExportSubjectPublicKeyInfoPem(),
            loaded.ExportSubjectPublicKeyInfoPem());
    }

    [Fact]
    public void Hands_out_an_independent_instance_each_time()
    {
        using var key = System.Security.Cryptography.RSA.Create(3072);
        var provider = Provider(key.ExportPkcs8PrivateKeyPem(), out _);

        using var first = provider.CreateDecryptionKey(TestJwe.DefaultKeyId);
        using var second = provider.CreateDecryptionKey(TestJwe.DefaultKeyId);

        Assert.NotSame(first, second);
    }

    [Fact]
    public void Refuses_a_key_id_it_does_not_hold()
    {
        using var key = System.Security.Cryptography.RSA.Create(3072);
        var provider = Provider(key.ExportPkcs8PrivateKeyPem(), out _);

        var exception = Assert.Throws<Api.Contracts.CardControlException>(
            () => provider.CreateDecryptionKey("bank-dev-9"));

        Assert.Equal(Api.Contracts.ApiErrorCodes.UnknownEncryptionKey, exception.Code);
    }

    [Fact]
    public void Fails_fast_when_the_key_is_missing()
    {
        var exception = Assert.Throws<InvalidOperationException>(() => new PemFileJweKeyProvider(
            Options.Create(new JweOptions
            {
                PrivateKeyPath = Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.pem"),
                KeyId = TestJwe.DefaultKeyId,
            }),
            new TestHostEnvironment(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<PemFileJweKeyProvider>.Instance));

        Assert.Contains("was not found", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Fails_fast_when_the_key_is_too_small()
    {
        using var weakKey = System.Security.Cryptography.RSA.Create(1024);

        var exception = Assert.Throws<InvalidOperationException>(
            () => Provider(weakKey.ExportPkcs8PrivateKeyPem(), out _, minimumKeySizeBits: 2048));

        Assert.Contains("1024 bits", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Fails_fast_when_the_file_is_not_a_key()
    {
        var exception = Assert.Throws<InvalidOperationException>(() => Provider("hello", out _));

        Assert.Contains("not a valid PEM-encoded RSA key", exception.Message, StringComparison.Ordinal);
    }

    private PemFileJweKeyProvider Provider(string pem, out string path, int minimumKeySizeBits = 2048)
    {
        path = Path.Combine(Path.GetTempPath(), $"cardcontrol-key-{Guid.NewGuid():N}.pem");
        _paths.Add(path);
        File.WriteAllText(path, pem);

        return new PemFileJweKeyProvider(
            Options.Create(new JweOptions
            {
                PrivateKeyPath = path,
                KeyId = TestJwe.DefaultKeyId,
                MinimumKeySizeBits = minimumKeySizeBits,
            }),
            new TestHostEnvironment(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<PemFileJweKeyProvider>.Instance);
    }

    private sealed class TestHostEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment
    {
        public string ApplicationName { get; set; } = "CardControl.Tests";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } =
            new Microsoft.Extensions.FileProviders.NullFileProvider();
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public string EnvironmentName { get; set; } = "Testing";
    }
}
