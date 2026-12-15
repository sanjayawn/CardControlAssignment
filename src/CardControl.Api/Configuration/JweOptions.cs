using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Configuration;

/// <summary>
/// Settings for decrypting the compact JWE that carries the PAN.
/// </summary>
public sealed class JweOptions
{
    public const string SectionName = "Jwe";

    /// <summary>
    /// Path to the bank's RSA private key (PKCS#8 PEM). Relative paths resolve against the content root.
    /// The key itself is never committed; see the README.
    /// </summary>
    [Required]
    public string PrivateKeyPath { get; set; } = "";

    /// <summary>Key identifier the JWE protected header must name in its "kid" field.</summary>
    [Required]
    public string KeyId { get; set; } = "";

    /// <summary>Upper bound on the compact serialisation length, to bound work done on untrusted input.</summary>
    [Range(128, 16384)]
    public int MaxCompactLength { get; set; } = 4096;

    /// <summary>
    /// Upper bound on the decrypted payload. The payload is a PAN (at most 19 digits), so anything
    /// larger is rejected before any decryption work happens.
    /// </summary>
    [Range(19, 1024)]
    public int MaxPayloadBytes { get; set; } = 64;

    /// <summary>Minimum accepted RSA key size for the configured private key.</summary>
    [Range(2048, 8192)]
    public int MinimumKeySizeBits { get; set; } = 2048;
}
