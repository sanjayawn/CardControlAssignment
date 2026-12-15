namespace CardControl.Api.Contracts.Responses;

/// <summary>
/// Result of a successful lock or unlock. Returns the card as the card platform now holds it;
/// the PAN is never echoed back, only the platform's masked form.
/// </summary>
/// <param name="Operation">The operation performed: <c>Lock</c> or <c>Unlock</c>.</param>
/// <param name="CardToken">The card platform's surrogate for the card.</param>
/// <param name="CorporateId">The corporate the card belongs to.</param>
/// <param name="CardholderName">Name of the cardholder as held by the card platform.</param>
/// <param name="MaskedPan">Masked card number as held by the card platform.</param>
/// <param name="Status">Card status after the operation: <c>Active</c>, <c>Locked</c> or <c>Cancelled</c>.</param>
/// <param name="UpdatedAt">When the card platform last changed the card.</param>
/// <param name="InitiatingUser">The initiating user recorded against the card platform's audit entry.</param>
public sealed record CardControlResponse(
    string Operation,
    string CardToken,
    string? CorporateId,
    string CardholderName,
    string MaskedPan,
    string Status,
    DateTimeOffset UpdatedAt,
    string InitiatingUser);
