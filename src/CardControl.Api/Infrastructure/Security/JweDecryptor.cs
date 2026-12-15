using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// RFC 7516 compact JWE decryption restricted to <c>RSA-OAEP-256</c> key wrapping and
/// <c>A256GCM</c> content encryption.
/// </summary>
/// <remarks>
/// <para>
/// Built on .NET's own primitives (<see cref="RSA"/> and <see cref="AesGcm"/>); only the compact
/// serialisation parsing and header validation are implemented here. The accepted algorithms are
/// pinned as constants rather than taken from the header, so a caller cannot negotiate the API down
/// to a weaker algorithm.
/// </para>
/// <para>
/// Error reporting is deliberately asymmetric. Structural problems (segment count, header contents,
/// segment sizes) are reported precisely because they reveal nothing secret. Everything that depends
/// on key material - RSA unwrap failure, a wrong-sized content encryption key, a failed GCM
/// authentication tag - returns the single code <c>EncryptedPanDecryptionFailed</c>, so the endpoint
/// cannot be used as a decryption oracle.
/// </para>
/// </remarks>
public sealed class JweDecryptor : IJweDecryptor
{
    private const string SupportedKeyManagementAlgorithm = "RSA-OAEP-256";
    private const string SupportedContentEncryptionAlgorithm = "A256GCM";
    private const int ContentEncryptionKeyBytes = 32; // A256GCM
    private const int NonceBytes = 12;                // AesGcm.NonceByteSizes
    private const int AuthenticationTagBytes = 16;    // A256GCM
    private const int CompactSegmentCount = 5;

    private readonly IJweKeyProvider _keys;
    private readonly JweOptions _options;

    public JweDecryptor(IJweKeyProvider keys, IOptions<JweOptions> options)
    {
        _keys = keys;
        _options = options.Value;
    }

    public SensitiveBuffer Decrypt(string compactJwe)
    {
        if (string.IsNullOrWhiteSpace(compactJwe) || compactJwe.Length > _options.MaxCompactLength)
        {
            throw CardControlException.MalformedEncryptedPan();
        }

        var segments = compactJwe.Split('.');
        if (segments.Length != CompactSegmentCount || segments.Any(string.IsNullOrEmpty))
        {
            throw CardControlException.MalformedEncryptedPan();
        }

        var encodedProtectedHeader = segments[0];
        var keyId = ReadAndValidateProtectedHeader(encodedProtectedHeader);

        var encryptedKey = Decode(segments[1]);
        var nonce = Decode(segments[2]);
        var ciphertext = Decode(segments[3]);
        var authenticationTag = Decode(segments[4]);

        if (nonce.Length != NonceBytes ||
            authenticationTag.Length != AuthenticationTagBytes ||
            ciphertext.Length == 0 ||
            ciphertext.Length > _options.MaxPayloadBytes)
        {
            throw CardControlException.MalformedEncryptedPan();
        }

        // RFC 7516 section 5.1: the additional authenticated data is the ASCII bytes of the encoded
        // protected header exactly as it arrived, so re-encoding it here would break verification.
        var additionalAuthenticatedData = Encoding.ASCII.GetBytes(encodedProtectedHeader);

        using var rsa = _keys.CreateDecryptionKey(keyId);

        byte[]? contentEncryptionKey = null;
        var plaintext = new byte[ciphertext.Length];
        try
        {
            contentEncryptionKey = rsa.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
            if (contentEncryptionKey.Length != ContentEncryptionKeyBytes)
            {
                throw CardControlException.DecryptionFailed();
            }

            using var aes = new AesGcm(contentEncryptionKey, AuthenticationTagBytes);
            aes.Decrypt(nonce, ciphertext, authenticationTag, plaintext, additionalAuthenticatedData);

            var payload = new SensitiveBuffer(plaintext);
            plaintext = null; // ownership transferred to the caller
            return payload;
        }
        catch (CryptographicException ex)
        {
            // Covers both a failed RSA unwrap and a failed GCM tag check - indistinguishable by design.
            throw CardControlException.DecryptionFailed(ex);
        }
        finally
        {
            if (contentEncryptionKey is not null)
            {
                CryptographicOperations.ZeroMemory(contentEncryptionKey);
            }

            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    /// <summary>
    /// Validates the protected header and returns its key identifier. Duplicate parameters are
    /// rejected rather than resolved, and unsupported extensions (<c>crit</c>, <c>zip</c>) are refused.
    /// </summary>
    private string ReadAndValidateProtectedHeader(string encodedProtectedHeader)
    {
        string? algorithm = null;
        string? encryption = null;
        string? keyId = null;

        using var document = Parse(Decode(encodedProtectedHeader));
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw CardControlException.MalformedEncryptedPan();
        }

        foreach (var member in document.RootElement.EnumerateObject())
        {
            switch (member.Name)
            {
                case "alg":
                    algorithm = ReadSingleString(member, algorithm);
                    break;
                case "enc":
                    encryption = ReadSingleString(member, encryption);
                    break;
                case "kid":
                    keyId = ReadSingleString(member, keyId);
                    break;

                // Not supported: "crit" would oblige us to understand extensions we do not implement,
                // and "zip" would let a caller hand us a compressed payload to inflate.
                case "crit":
                case "zip":
                    throw CardControlException.UnsupportedEncryption();
            }
        }

        if (algorithm != SupportedKeyManagementAlgorithm || encryption != SupportedContentEncryptionAlgorithm)
        {
            throw CardControlException.UnsupportedEncryption();
        }

        return keyId ?? throw CardControlException.UnknownEncryptionKey();
    }

    private static string ReadSingleString(JsonProperty member, string? existingValue)
    {
        if (existingValue is not null || member.Value.ValueKind != JsonValueKind.String)
        {
            throw CardControlException.MalformedEncryptedPan();
        }

        return member.Value.GetString()!;
    }

    private static JsonDocument Parse(byte[] utf8Json)
    {
        try
        {
            return JsonDocument.Parse(utf8Json);
        }
        catch (JsonException)
        {
            throw CardControlException.MalformedEncryptedPan();
        }
    }

    private static byte[] Decode(string base64Url)
    {
        try
        {
            return Base64Url.DecodeFromChars(base64Url);
        }
        catch (FormatException)
        {
            throw CardControlException.MalformedEncryptedPan();
        }
    }
}
