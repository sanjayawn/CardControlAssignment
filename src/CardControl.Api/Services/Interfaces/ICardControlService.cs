using CardControl.Api.Infrastructure.Clients;

namespace CardControl.Api.Services.Interfaces;

/// <summary>A validated request to change a card's lock state.</summary>
/// <param name="Operation">Lock or unlock.</param>
/// <param name="EncryptedPan">The card number as a compact JWE.</param>
/// <param name="CorporateId">The corporate the partner claims the card belongs to.</param>
/// <param name="InitiatingUser">The person inside the partner platform who started the action.</param>
public sealed record CardControlCommand(
    CardOperation Operation,
    string EncryptedPan,
    string CorporateId,
    string InitiatingUser);

/// <summary>
/// Orchestrates the lock/unlock workflow: entitlement, PAN decryption, tokenisation, card lookup,
/// corporate ownership and the card platform update.
/// </summary>
public interface ICardControlService
{
    /// <summary>
    /// Runs the workflow and returns the card as the card platform holds it afterwards.
    /// </summary>
    /// <exception cref="Contracts.CardControlException">For any expected business or downstream failure.</exception>
    Task<CardDetails> ExecuteAsync(CardControlCommand command, CancellationToken cancellationToken);
}
