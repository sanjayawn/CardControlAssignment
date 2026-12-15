namespace CardControl.Api.Contracts;

/// <summary>
/// An expected failure that maps directly onto this API's error contract. Everything carried here is
/// safe to return to the partner: construction sites are responsible for keeping PANs, key material and
/// downstream internals out of <see cref="PublicDetail"/>.
/// </summary>
public sealed class CardControlException : Exception
{
    public CardControlException(
        string code,
        int statusCode,
        string publicDetail,
        string? logDetail = null,
        Exception? innerException = null)
        : base($"{code}: {publicDetail}", innerException)
    {
        Code = code;
        StatusCode = statusCode;
        PublicDetail = publicDetail;
        LogDetail = logDetail;
    }

    /// <summary>Machine-readable error code returned to the caller.</summary>
    public string Code { get; }

    /// <summary>HTTP status code returned to the caller.</summary>
    public int StatusCode { get; }

    /// <summary>Caller-safe explanation, returned as the Problem Details <c>detail</c>.</summary>
    public string PublicDetail { get; }

    /// <summary>
    /// Extra context for server-side logs only - never returned to the caller. Used where the real
    /// reason is deliberately hidden from the partner (for example a cross-corporate card access).
    /// </summary>
    public string? LogDetail { get; }

    public static CardControlException InvalidRequest(string detail) =>
        new(ApiErrorCodes.InvalidRequest, StatusCodes.Status400BadRequest, detail);

    public static CardControlException MalformedEncryptedPan() =>
        new(ApiErrorCodes.MalformedEncryptedPan, StatusCodes.Status400BadRequest,
            "'encryptedPan' is not a well-formed compact JWE.");

    public static CardControlException UnsupportedEncryption() =>
        new(ApiErrorCodes.UnsupportedEncryption, StatusCodes.Status400BadRequest,
            "'encryptedPan' must use alg 'RSA-OAEP-256' and enc 'A256GCM', with no additional critical header parameters.");

    public static CardControlException UnknownEncryptionKey() =>
        new(ApiErrorCodes.UnknownEncryptionKey, StatusCodes.Status400BadRequest,
            "'encryptedPan' names an encryption key ('kid') this API does not hold.");

    public static CardControlException DecryptionFailed(Exception? inner = null) =>
        new(ApiErrorCodes.EncryptedPanDecryptionFailed, StatusCodes.Status400BadRequest,
            "'encryptedPan' could not be decrypted. Re-encrypt the card number with the bank's current public key.",
            innerException: inner);

    public static CardControlException InvalidPan() =>
        new(ApiErrorCodes.InvalidPan, StatusCodes.Status400BadRequest,
            "The encrypted value is not a valid card number.");

    public static CardControlException CorporateNotEntitled(string corporateId) =>
        new(ApiErrorCodes.CorporateNotEntitled, StatusCodes.Status403Forbidden,
            $"This client is not entitled to manage cards for corporate '{corporateId}'.");

    /// <summary>
    /// Returned both for an unknown card and for a card that does not belong to the requested corporate,
    /// so the partner cannot probe for cards outside its own corporates. The real reason is logged.
    /// </summary>
    public static CardControlException CardNotFound(string? logDetail = null) =>
        new(ApiErrorCodes.CardNotFound, StatusCodes.Status404NotFound,
            "No card matching the supplied card number was found for the requested corporate.",
            logDetail);

    public static CardControlException CardAlreadyLocked() =>
        new(ApiErrorCodes.CardAlreadyLocked, StatusCodes.Status409Conflict, "The card is already locked.");

    public static CardControlException CardNotLocked() =>
        new(ApiErrorCodes.CardNotLocked, StatusCodes.Status409Conflict, "The card is not locked.");

    public static CardControlException CardCancelled() =>
        new(ApiErrorCodes.CardCancelled, StatusCodes.Status422UnprocessableEntity,
            "The card is cancelled; its lock status cannot be changed.");

    public static CardControlException DownstreamError(string service, string? logDetail = null, Exception? inner = null) =>
        new(ApiErrorCodes.DownstreamError, StatusCodes.Status502BadGateway,
            "A downstream bank service returned an unexpected response. The request was not completed.",
            logDetail is null ? service : $"{service}: {logDetail}", inner);

    public static CardControlException ServiceUnavailable(string service, Exception? inner = null) =>
        new(ApiErrorCodes.ServiceUnavailable, StatusCodes.Status503ServiceUnavailable,
            "A downstream bank service is temporarily unavailable. The request was not completed; please retry.",
            service, inner);

    public static CardControlException DownstreamTimeout(string service, Exception? inner = null) =>
        new(ApiErrorCodes.DownstreamTimeout, StatusCodes.Status504GatewayTimeout,
            "A downstream bank service did not respond in time. The request may not have been completed.",
            service, inner);
}
