namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// A card as held by the card platform. Identified by card token only - the card platform never
/// sees a PAN.
/// </summary>
public sealed record CardDetails(
    string CardToken,
    string? CorporateId,
    string CardholderName,
    string MaskedPan,
    string Status,
    DateTimeOffset UpdatedAt)
{
    public const string ActiveStatus = "Active";
    public const string LockedStatus = "Locked";
    public const string CancelledStatus = "Cancelled";

    public bool IsLocked => string.Equals(Status, LockedStatus, StringComparison.OrdinalIgnoreCase);

    public bool IsCancelled => string.Equals(Status, CancelledStatus, StringComparison.OrdinalIgnoreCase);
}
