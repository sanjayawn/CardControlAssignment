using CardControl.Api.Services;

namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// The bank's card platform: the system of record for card status and for the audit trail of who
/// locked or unlocked a card. Addressed by card token only.
/// </summary>
public interface ICardPlatformClient
{
    /// <summary>Retrieves a card, including its owning corporate and lock status.</summary>
    Task<CardDetails> GetCardAsync(string cardToken, CancellationToken cancellationToken);

    /// <summary>
    /// Locks or unlocks a card and records the attempt against <paramref name="initiatingUser"/> in the
    /// platform's audit trail.
    /// </summary>
    Task<CardDetails> SetLockStateAsync(
        string cardToken,
        CardOperation operation,
        string initiatingUser,
        CancellationToken cancellationToken);
}
