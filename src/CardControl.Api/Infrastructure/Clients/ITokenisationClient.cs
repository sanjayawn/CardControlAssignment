using CardControl.Api.Infrastructure.Security;

namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// The bank's tokenisation API: the only downstream service this API sends a PAN to.
/// </summary>
public interface ITokenisationClient
{
    /// <summary>
    /// Exchanges a PAN for the card platform's card token.
    /// </summary>
    /// <param name="pan">The decrypted PAN. Owned by the caller and not retained by the client.</param>
    /// <param name="cancellationToken">Cancelled if the caller abandons the request.</param>
    /// <exception cref="Contracts.CardControlException">
    /// <c>InvalidPan</c> when the tokeniser rejects the card number, or a downstream code when the
    /// service is unavailable, times out or answers unexpectedly.
    /// </exception>
    Task<string> ExchangePanForCardTokenAsync(SensitiveBuffer pan, CancellationToken cancellationToken);
}
