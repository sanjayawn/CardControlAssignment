using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace CardControl.Tests.Support;

/// <summary>
/// Plays the partner's side of PAN encryption in tests.
/// </summary>
/// <remarks>
/// Deliberately a mirror of <c>starter/tools/jwe-tool.cs</c> - same protected header, same algorithms,
/// same compact layout - with hooks for producing the malformed variants the API has to reject.
/// </remarks>
public static class TestJwe
{
    public const string DefaultKeyId = "bank-dev-1";

    /// <summary>The exact protected header the starter tool emits, used to pin the interop surface.</summary>
    public static string StarterToolProtectedHeader(string keyId = DefaultKeyId) =>
        $$"""{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"{{keyId}}"}""";

    public static string Encrypt(string payload, RSA recipientPublicKey, string keyId = DefaultKeyId) =>
        Encrypt(Encoding.UTF8.GetBytes(payload), recipientPublicKey, StarterToolProtectedHeader(keyId));

    public static string Encrypt(byte[] payload, RSA recipientPublicKey, string protectedHeaderJson)
    {
        var encodedHeader = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(protectedHeaderJson));

        var cek = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[payload.Length];
        var tag = new byte[16];

        using (var aes = new AesGcm(cek, tagSizeInBytes: 16))
        {
            aes.Encrypt(iv, payload, ciphertext, tag, Encoding.ASCII.GetBytes(encodedHeader));
        }

        var encryptedKey = recipientPublicKey.Encrypt(cek, RSAEncryptionPadding.OaepSHA256);
        CryptographicOperations.ZeroMemory(cek);

        return string.Join(
            '.',
            encodedHeader,
            Base64Url.EncodeToString(encryptedKey),
            Base64Url.EncodeToString(iv),
            Base64Url.EncodeToString(ciphertext),
            Base64Url.EncodeToString(tag));
    }

    /// <summary>Re-encodes a compact JWE with a different protected header, leaving the rest intact.</summary>
    public static string WithProtectedHeader(string compactJwe, string protectedHeaderJson)
    {
        var segments = compactJwe.Split('.');
        segments[0] = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(protectedHeaderJson));
        return string.Join('.', segments);
    }

    /// <summary>Flips one byte of the named segment, as a man-in-the-middle would.</summary>
    public static string TamperSegment(string compactJwe, int segmentIndex)
    {
        var segments = compactJwe.Split('.');
        var bytes = Base64Url.DecodeFromChars(segments[segmentIndex]);
        bytes[^1] ^= 0x01;
        segments[segmentIndex] = Base64Url.EncodeToString(bytes);
        return string.Join('.', segments);
    }

    public static string Header(string compactJwe) => compactJwe.Split('.')[0];
}
