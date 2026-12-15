using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Security;
using CardControl.Tests.Support;
using Microsoft.Extensions.Options;

namespace CardControl.Tests.Unit;

/// <summary>
/// Compact JWE decryption: the partner-facing attack surface, so both the happy path and every
/// rejection path are pinned.
/// </summary>
public sealed class JweDecryptorTests : IDisposable
{
    private const string Pan = TestCards.ActivePan;

    private readonly InMemoryJweKeyProvider _keys = new();
    private readonly JweOptions _options = new()
    {
        PrivateKeyPath = "unused",
        KeyId = TestJwe.DefaultKeyId,
        MaxCompactLength = 4096,
        MaxPayloadBytes = 64,
    };

    private JweDecryptor Decryptor => new(_keys, Options.Create(_options));

    public void Dispose() => _keys.Dispose();

    [Fact]
    public void Decrypts_a_valid_compact_jwe()
    {
        var jwe = TestJwe.Encrypt(Pan, _keys.KeyPair);

        using var payload = Decryptor.Decrypt(jwe);

        Assert.Equal(Pan, Encoding.UTF8.GetString(payload.Span));
    }

    [Fact]
    public void Accepts_the_protected_header_the_starter_tool_produces()
    {
        // Pins interop with starter/tools/jwe-tool.cs: byte-for-byte the header it writes.
        const string toolHeader = """{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"bank-dev-1"}""";
        Assert.Equal(toolHeader, TestJwe.StarterToolProtectedHeader());

        var jwe = TestJwe.Encrypt(Encoding.UTF8.GetBytes(Pan), _keys.KeyPair, toolHeader);

        using var payload = Decryptor.Decrypt(jwe);

        Assert.Equal(Pan, Encoding.UTF8.GetString(payload.Span));
    }

    [Fact]
    public void Payload_buffer_is_wiped_when_disposed()
    {
        var jwe = TestJwe.Encrypt(Pan, _keys.KeyPair);
        var payload = Decryptor.Decrypt(jwe);

        payload.Dispose();

        Assert.Throws<ObjectDisposedException>(() => payload.Length);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-jwe")]
    [InlineData("aaaa.bbbb.cccc.dddd")]                  // four segments
    [InlineData("aaaa.bbbb.cccc.dddd.eeee.ffff")]        // six segments
    [InlineData("..cccc.dddd.eeee")]                     // empty segments
    [InlineData("aaa$.bbbb.cccc.dddd.eeee")]             // not base64url
    public void Rejects_malformed_input(string compactJwe)
    {
        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(compactJwe));
    }

    [Fact]
    public void Rejects_input_longer_than_the_configured_limit()
    {
        _options.MaxCompactLength = 128;
        var jwe = TestJwe.Encrypt(Pan, _keys.KeyPair);

        Assert.True(jwe.Length > 128, "the fixture should exceed the limit under test");
        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(jwe));
    }

    [Theory]
    [InlineData("""{"alg":"RSA1_5","enc":"A256GCM","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"RSA-OAEP","enc":"A256GCM","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"dir","enc":"A256GCM","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"RSA-OAEP-256","enc":"A128GCM","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"RSA-OAEP-256","enc":"A256CBC-HS512","kid":"bank-dev-1"}""")]
    [InlineData("""{"enc":"A256GCM","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"RSA-OAEP-256","kid":"bank-dev-1"}""")]
    [InlineData("""{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"bank-dev-1","zip":"DEF"}""")]
    [InlineData("""{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"bank-dev-1","crit":["exp"]}""")]
    public void Rejects_unsupported_header_parameters(string header)
    {
        var jwe = TestJwe.WithProtectedHeader(TestJwe.Encrypt(Pan, _keys.KeyPair), header);

        AssertRejects(ApiErrorCodes.UnsupportedEncryption, () => Decryptor.Decrypt(jwe));
    }

    [Theory]
    [InlineData("""{"alg":"RSA-OAEP-256","alg":"dir","enc":"A256GCM","kid":"bank-dev-1"}""")]   // duplicated
    [InlineData("""{"alg":["RSA-OAEP-256"],"enc":"A256GCM","kid":"bank-dev-1"}""")]             // not a string
    [InlineData("""{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":42}""")]                         // not a string
    [InlineData("[]")]                                                                          // not an object
    [InlineData("not json")]
    public void Rejects_a_header_that_is_not_a_well_formed_single_valued_object(string header)
    {
        var jwe = TestJwe.WithProtectedHeader(TestJwe.Encrypt(Pan, _keys.KeyPair), header);

        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(jwe));
    }

    [Theory]
    [InlineData("bank-dev-2")]
    [InlineData("BANK-DEV-1")]
    public void Rejects_an_unknown_key_id(string keyId)
    {
        var jwe = TestJwe.Encrypt(Pan, _keys.KeyPair, keyId);

        AssertRejects(ApiErrorCodes.UnknownEncryptionKey, () => Decryptor.Decrypt(jwe));
    }

    [Fact]
    public void Rejects_a_header_with_no_key_id()
    {
        var jwe = TestJwe.WithProtectedHeader(
            TestJwe.Encrypt(Pan, _keys.KeyPair),
            """{"alg":"RSA-OAEP-256","enc":"A256GCM"}""");

        AssertRejects(ApiErrorCodes.UnknownEncryptionKey, () => Decryptor.Decrypt(jwe));
    }

    [Theory]
    [InlineData(1)] // encrypted content encryption key
    [InlineData(3)] // ciphertext
    [InlineData(4)] // authentication tag
    public void Rejects_tampering_with_the_same_code_whichever_segment_changed(int segmentIndex)
    {
        var jwe = TestJwe.TamperSegment(TestJwe.Encrypt(Pan, _keys.KeyPair), segmentIndex);

        // One code for every key-dependent failure: the caller cannot tell an RSA unwrap failure from
        // a failed authentication tag, so the endpoint is not a decryption oracle.
        AssertRejects(ApiErrorCodes.EncryptedPanDecryptionFailed, () => Decryptor.Decrypt(jwe));
    }

    [Fact]
    public void Rejects_a_changed_initialisation_vector()
    {
        var jwe = TestJwe.TamperSegment(TestJwe.Encrypt(Pan, _keys.KeyPair), 2);

        AssertRejects(ApiErrorCodes.EncryptedPanDecryptionFailed, () => Decryptor.Decrypt(jwe));
    }

    [Fact]
    public void Rejects_a_jwe_encrypted_for_a_different_key_pair()
    {
        using var otherBank = RSA.Create(3072);
        var jwe = TestJwe.Encrypt(Pan, otherBank);

        AssertRejects(ApiErrorCodes.EncryptedPanDecryptionFailed, () => Decryptor.Decrypt(jwe));
    }

    [Fact]
    public void Rejects_an_authentication_tag_of_the_wrong_length()
    {
        var segments = TestJwe.Encrypt(Pan, _keys.KeyPair).Split('.');
        segments[4] = Base64Url.EncodeToString(Base64Url.DecodeFromChars(segments[4])[..8]);

        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(string.Join('.', segments)));
    }

    [Fact]
    public void Rejects_an_initialisation_vector_of_the_wrong_length()
    {
        var segments = TestJwe.Encrypt(Pan, _keys.KeyPair).Split('.');
        segments[2] = Base64Url.EncodeToString(new byte[16]);

        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(string.Join('.', segments)));
    }

    [Fact]
    public void Rejects_a_payload_larger_than_the_configured_limit()
    {
        _options.MaxPayloadBytes = 32;
        var jwe = TestJwe.Encrypt(new string('4', 64), _keys.KeyPair);

        // Rejected on size before any key material is used.
        AssertRejects(ApiErrorCodes.MalformedEncryptedPan, () => Decryptor.Decrypt(jwe));
    }

    [Fact]
    public void Decrypts_a_payload_that_is_not_a_pan_without_judging_it()
    {
        // Validating the payload is the workflow's job, not the decryptor's.
        var jwe = TestJwe.Encrypt("not-a-pan", _keys.KeyPair);

        using var payload = Decryptor.Decrypt(jwe);

        Assert.Equal("not-a-pan", Encoding.UTF8.GetString(payload.Span));
    }

    private static void AssertRejects(string expectedCode, Func<SensitiveBuffer> act)
    {
        var exception = Assert.Throws<CardControlException>(() => act().Dispose());

        Assert.Equal(expectedCode, exception.Code);
        Assert.Equal(StatusCodes.Status400BadRequest, exception.StatusCode);
        Assert.DoesNotContain(Pan, exception.PublicDetail, StringComparison.Ordinal);
        Assert.DoesNotContain(Pan, exception.Message, StringComparison.Ordinal);
    }
}
