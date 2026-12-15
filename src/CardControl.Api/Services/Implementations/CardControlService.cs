using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services.Interfaces;

namespace CardControl.Api.Services.Implementations;

/// <summary>
/// The lock/unlock workflow.
/// </summary>
/// <remarks>
/// The order of the steps is deliberate:
/// <list type="number">
///   <item>entitlement first, so an unauthorised corporate costs no decryption and no downstream calls;</item>
///   <item>decrypt and tokenise inside one tight scope, so the PAN exists for as short a time as possible;</item>
///   <item>read the card and check its corporate before any state change, so a cross-corporate request is
///         refused without ever reaching the card platform's lock endpoint or its audit trail;</item>
///   <item>let the card platform decide on card state (already locked, cancelled) - it is the system of
///         record, and it audits the attempt.</item>
/// </list>
/// </remarks>
public sealed class CardControlService : ICardControlService
{
    private readonly ICorporateEntitlementService _entitlements;
    private readonly IJweDecryptor _jweDecryptor;
    private readonly ITokenisationClient _tokenisation;
    private readonly ICardPlatformClient _cardPlatform;
    private readonly ILogger<CardControlService> _logger;

    public CardControlService(
        ICorporateEntitlementService entitlements,
        IJweDecryptor jweDecryptor,
        ITokenisationClient tokenisation,
        ICardPlatformClient cardPlatform,
        ILogger<CardControlService> logger)
    {
        _entitlements = entitlements;
        _jweDecryptor = jweDecryptor;
        _tokenisation = tokenisation;
        _cardPlatform = cardPlatform;
        _logger = logger;
    }

    public async Task<CardDetails> ExecuteAsync(CardControlCommand command, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(command);

        using var scope = _logger.BeginScope(new Dictionary<string, object?>
        {
            ["Operation"] = command.Operation,
            ["CorporateId"] = command.CorporateId,
            ["InitiatingUser"] = command.InitiatingUser,
        });

        if (!_entitlements.IsEntitled(command.CorporateId))
        {
            _logger.LogWarning(
                "Rejected {Operation}: client is not entitled to corporate {CorporateId}",
                command.Operation, command.CorporateId);
            throw CardControlException.CorporateNotEntitled(command.CorporateId);
        }

        var cardToken = await ResolveCardTokenAsync(command.EncryptedPan, cancellationToken).ConfigureAwait(false);

        var card = await _cardPlatform.GetCardAsync(cardToken, cancellationToken).ConfigureAwait(false);
        EnsureCardBelongsToCorporate(card, command.CorporateId);

        var updated = await _cardPlatform
            .SetLockStateAsync(cardToken, command.Operation, command.InitiatingUser, cancellationToken)
            .ConfigureAwait(false);

        _logger.LogInformation(
            "Completed {Operation} of card {CardToken}; status is now {CardStatus}",
            command.Operation, updated.CardToken, updated.Status);

        return updated;
    }

    /// <summary>
    /// Decrypts the PAN and exchanges it for a card token. The PAN lives only inside this method: the
    /// buffer is wiped on the way out, whether the exchange succeeded or threw.
    /// </summary>
    private async Task<string> ResolveCardTokenAsync(string encryptedPan, CancellationToken cancellationToken)
    {
        using var pan = _jweDecryptor.Decrypt(encryptedPan);

        if (!PanFormat.IsWellFormed(pan.Span))
        {
            // Logged without any part of the payload: a decrypted value of the wrong shape is still
            // sensitive, and its length alone is enough to investigate a partner integration problem.
            _logger.LogWarning(
                "Decrypted payload was not a card number: {PayloadLength} bytes", pan.Length);
            throw CardControlException.InvalidPan();
        }

        return await _tokenisation.ExchangePanForCardTokenAsync(pan, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Confirms the card really belongs to the corporate the partner named. A card with no corporate,
    /// or one belonging to a different corporate, is reported to the caller as not found so that the
    /// API cannot be used to discover cards outside the partner's own corporates.
    /// </summary>
    private void EnsureCardBelongsToCorporate(CardDetails card, string requestedCorporateId)
    {
        if (card.CorporateId is null)
        {
            _logger.LogWarning(
                "Refused {CardToken}: the card platform holds no corporate for this card, requested {CorporateId}",
                card.CardToken, requestedCorporateId);
            throw CardControlException.CardNotFound(
                $"card {card.CardToken} has no corporate; requested {requestedCorporateId}");
        }

        if (!string.Equals(card.CorporateId, requestedCorporateId, StringComparison.Ordinal))
        {
            _logger.LogWarning(
                "Refused {CardToken}: the card belongs to {ActualCorporateId}, not the requested {CorporateId}",
                card.CardToken, card.CorporateId, requestedCorporateId);
            throw CardControlException.CardNotFound(
                $"card {card.CardToken} belongs to {card.CorporateId}; requested {requestedCorporateId}");
        }
    }
}
