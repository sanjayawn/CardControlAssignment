using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Contracts.Requests;

/// <summary>
/// Body of a lock or unlock request. The card is identified by its encrypted PAN; a plaintext PAN is
/// never accepted through this API.
/// </summary>
public sealed class CardControlRequest
{
    /// <summary>
    /// The card number, encrypted for the bank as a compact JWE (RFC 7516) using
    /// <c>alg: RSA-OAEP-256</c> and <c>enc: A256GCM</c>.
    /// </summary>
    /// <example>eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiYmFuay1kZXYtMSJ9.AAA.BBB.CCC.DDD</example>
    [Required(AllowEmptyStrings = false, ErrorMessage = "'encryptedPan' is required.")]
    [StringLength(4096, MinimumLength = 16, ErrorMessage = "'encryptedPan' must be between 16 and 4096 characters.")]
    [RegularExpression(
        @"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){4}$",
        ErrorMessage = "'encryptedPan' must be a compact JWE with five base64url segments.")]
    public string? EncryptedPan { get; set; }

    /// <summary>
    /// The corporate the card belongs to, taken from the partner's own records. The partner may only
    /// act on corporates it has been enabled for.
    /// </summary>
    /// <example>CORP-1001</example>
    [Required(AllowEmptyStrings = false, ErrorMessage = "'corporateId' is required.")]
    [StringLength(64, MinimumLength = 1, ErrorMessage = "'corporateId' must be between 1 and 64 characters.")]
    [RegularExpression(
        "^[A-Za-z0-9][A-Za-z0-9._-]*$",
        ErrorMessage = "'corporateId' may only contain letters, digits, '.', '_' and '-'.")]
    public string? CorporateId { get; set; }
}
