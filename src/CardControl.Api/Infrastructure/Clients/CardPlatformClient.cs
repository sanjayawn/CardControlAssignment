using System.Net;
using System.Net.Http.Json;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Services;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// HTTP client for the card platform.
/// </summary>
/// <remarks>
/// Every call is keyed by card token; this client has no way to express a PAN. Lock and unlock are
/// never retried: the platform audits every attempt, including rejected ones, so a blind retry would
/// corrupt the audit trail that answers who locked a card and when.
/// </remarks>
public sealed class CardPlatformClient : ICardPlatformClient
{
    /// <summary>Name used for this dependency in logs and error context.</summary>
    public const string ServiceName = "card-platform";

    private readonly HttpClient _http;
    private readonly CardPlatformOptions _options;
    private readonly ILogger<CardPlatformClient> _logger;

    public CardPlatformClient(
        HttpClient http,
        IOptions<CardPlatformOptions> options,
        ILogger<CardPlatformClient> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<CardDetails> GetCardAsync(string cardToken, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, CardPath(cardToken));
        return await SendAsync(request, cardToken, operation: null, cancellationToken).ConfigureAwait(false);
    }

    public async Task<CardDetails> SetLockStateAsync(
        string cardToken,
        CardOperation operation,
        string initiatingUser,
        CancellationToken cancellationToken)
    {
        var action = operation == CardOperation.Lock ? "lock" : "unlock";

        using var request = new HttpRequestMessage(HttpMethod.Post, CardPath(cardToken) + "/" + action)
        {
            Content = JsonContent.Create(
                new ChangeCardStateRequest(initiatingUser, _options.Channel),
                options: DownstreamJson.Options),
        };

        _logger.LogInformation(
            "Requesting {Operation} of card {CardToken} on behalf of {InitiatingUser} via {Channel}",
            operation, cardToken, initiatingUser, _options.Channel);

        return await SendAsync(request, cardToken, operation, cancellationToken).ConfigureAwait(false);
    }

    private async Task<CardDetails> SendAsync(
        HttpRequestMessage request,
        string cardToken,
        CardOperation? operation,
        CancellationToken cancellationToken)
    {
        using var response = await DownstreamJson
            .SendAsync(_http, request, ServiceName, cancellationToken)
            .ConfigureAwait(false);

        if (response.IsSuccessStatusCode)
        {
            var card = await DownstreamJson
                .ReadAsync<CardPlatformCard>(response, ServiceName, cancellationToken)
                .ConfigureAwait(false);
            return ToCardDetails(card);
        }

        throw await TranslateFailureAsync(response, cardToken, operation, cancellationToken).ConfigureAwait(false);
    }

    private async Task<CardControlException> TranslateFailureAsync(
        HttpResponseMessage response,
        string cardToken,
        CardOperation? operation,
        CancellationToken cancellationToken)
    {
        var code = await DownstreamJson.ReadErrorCodeAsync(response, cancellationToken).ConfigureAwait(false);

        switch (response.StatusCode)
        {
            case HttpStatusCode.NotFound:
                _logger.LogInformation("Card platform does not know card {CardToken}", cardToken);
                return CardControlException.CardNotFound("card platform returned CardNotFound for " + cardToken);

            case HttpStatusCode.Conflict:
                _logger.LogInformation(
                    "Card platform rejected {Operation} of card {CardToken}: {Code}", operation, cardToken, code);
                return code switch
                {
                    "CardAlreadyLocked" => CardControlException.CardAlreadyLocked(),
                    "CardNotLocked" => CardControlException.CardNotLocked(),
                    // Fall back on the requested operation if the platform omits a code.
                    _ when operation == CardOperation.Lock => CardControlException.CardAlreadyLocked(),
                    _ when operation == CardOperation.Unlock => CardControlException.CardNotLocked(),
                    _ => CardControlException.DownstreamError(ServiceName, "unexpected conflict, code " + (code ?? "none")),
                };

            case HttpStatusCode.UnprocessableContent:
                _logger.LogInformation("Card {CardToken} rejected by the card platform: {Code}", cardToken, code);
                return code is "CardCancelled"
                    ? CardControlException.CardCancelled()
                    : CardControlException.DownstreamError(ServiceName, "unprocessable, code " + (code ?? "none"));

            case HttpStatusCode.ServiceUnavailable:
            case HttpStatusCode.TooManyRequests:
            case HttpStatusCode.GatewayTimeout:
                _logger.LogWarning(
                    "Card platform is unavailable: {StatusCode} {Code}", (int)response.StatusCode, code);
                return CardControlException.ServiceUnavailable(ServiceName);

            case HttpStatusCode.BadRequest:
                // The card platform rejected a request this API built, which is a defect on this side
                // rather than the caller's: logged as an error, reported as a downstream fault.
                _logger.LogError(
                    "Card platform rejected a request built by this API for card {CardToken}: {Code}", cardToken, code);
                return CardControlException.DownstreamError(ServiceName, "request rejected, code " + (code ?? "none"));

            default:
                _logger.LogError(
                    "Card platform returned an unexpected response for card {CardToken}: {StatusCode} {Code}",
                    cardToken, (int)response.StatusCode, code);
                return CardControlException.DownstreamError(
                    ServiceName, $"unexpected status {(int)response.StatusCode}, code " + (code ?? "none"));
        }
    }

    private static string CardPath(string cardToken) => "cards/" + Uri.EscapeDataString(cardToken);

    private static CardDetails ToCardDetails(CardPlatformCard card)
    {
        if (string.IsNullOrEmpty(card.CardToken) || string.IsNullOrEmpty(card.Status))
        {
            throw CardControlException.DownstreamError(ServiceName, "card response was missing cardToken or status");
        }

        return new CardDetails(
            card.CardToken,
            card.CorporateId,
            card.CardholderName ?? string.Empty,
            card.MaskedPan ?? string.Empty,
            card.Status,
            card.UpdatedAt ?? DateTimeOffset.MinValue);
    }

    private sealed record ChangeCardStateRequest(string InitiatingUser, string? Channel);

    private sealed record CardPlatformCard(
        string? CardToken,
        string? CorporateId,
        string? CardholderName,
        string? MaskedPan,
        string? Status,
        DateTimeOffset? UpdatedAt);
}
