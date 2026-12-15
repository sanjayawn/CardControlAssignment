namespace CardControl.Api.Contracts;

/// <summary>
/// Machine-readable error codes returned in the <c>code</c> member of every Problem Details response.
/// Partners should branch on these rather than on the HTTP status code alone.
/// </summary>
public static class ApiErrorCodes
{
    // Request / authentication
    public const string InvalidRequest = "InvalidRequest";
    public const string Unauthorized = "Unauthorized";
    public const string InsufficientPermissions = "InsufficientPermissions";
    public const string ResourceNotFound = "ResourceNotFound";
    public const string MethodNotAllowed = "MethodNotAllowed";
    public const string NotAcceptable = "NotAcceptable";
    public const string UnsupportedMediaType = "UnsupportedMediaType";

    // Encrypted PAN handling. Structural problems are reported precisely; anything that depends on
    // key material collapses into a single code so the endpoint cannot be used as a decryption oracle.
    public const string MalformedEncryptedPan = "MalformedEncryptedPan";
    public const string UnsupportedEncryption = "UnsupportedEncryption";
    public const string UnknownEncryptionKey = "UnknownEncryptionKey";
    public const string EncryptedPanDecryptionFailed = "EncryptedPanDecryptionFailed";
    public const string InvalidPan = "InvalidPan";

    // Entitlement
    public const string CorporateNotEntitled = "CorporateNotEntitled";

    // Card state (mirrors the card platform's codes)
    public const string CardNotFound = "CardNotFound";
    public const string CardAlreadyLocked = "CardAlreadyLocked";
    public const string CardNotLocked = "CardNotLocked";
    public const string CardCancelled = "CardCancelled";

    // Downstream / infrastructure
    public const string DownstreamError = "DownstreamError";
    public const string ServiceUnavailable = "ServiceUnavailable";
    public const string DownstreamTimeout = "DownstreamTimeout";
    public const string InternalError = "InternalError";
}
