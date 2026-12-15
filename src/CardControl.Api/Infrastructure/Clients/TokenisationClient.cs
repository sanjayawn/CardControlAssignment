using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Security;

namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// HTTP client for the tokenisation API.
/// </summary>
/// <remarks>
/// The PAN is written straight from its owning buffer into a pooled request body and both copies are
/// wiped once the request has been sent. It is never formatted into a string, interpolated into a URL,
/// or logged - including in exception messages, which is why every failure here is reported through
/// <see cref="CardControlException"/> with a fixed, caller-safe message.
/// </remarks>
public sealed partial class TokenisationClient : ITokenisationClient
{
    /// <summary>Name used for this dependency in logs and error context.</summary>
    public const string ServiceName = "tokenisation";

    private static readonly JsonEncodedText PanPropertyName = JsonEncodedText.Encode("pan");
    private static readonly MediaTypeHeaderValue JsonContentType = new("application/json") { CharSet = "utf-8" };

    private readonly HttpClient _http;
    private readonly ILogger<TokenisationClient> _logger;

    public TokenisationClient(HttpClient http, ILogger<TokenisationClient> logger)
    {
        _http = http;
        _logger = logger;
    }

    public async Task<string> ExchangePanForCardTokenAsync(SensitiveBuffer pan, CancellationToken cancellationToken)
    {
        var body = BuildRequestBody(pan);
        try
        {
            using var content = new ByteArrayContent(body);
            content.Headers.ContentType = JsonContentType;

            using var request = new HttpRequestMessage(HttpMethod.Post, "tokens") { Content = content };
            using var response = await DownstreamJson
                .SendAsync(_http, request, ServiceName, cancellationToken)
                .ConfigureAwait(false);

            if (response.IsSuccessStatusCode)
            {
                var payload = await DownstreamJson
                    .ReadAsync<TokeniseResponse>(response, ServiceName, cancellationToken)
                    .ConfigureAwait(false);

                var cardToken = payload.CardToken;
                if (string.IsNullOrEmpty(cardToken) || !CardTokenPattern().IsMatch(cardToken))
                {
                    throw CardControlException.DownstreamError(ServiceName, "card token was missing or malformed");
                }

                _logger.LogInformation("Tokenisation returned card token {CardToken}", cardToken);
                return cardToken;
            }

            throw await TranslateFailureAsync(response, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // The request body held a copy of the PAN.
            CryptographicOperations.ZeroMemory(body);
        }
    }

    private async Task<CardControlException> TranslateFailureAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        var code = await DownstreamJson.ReadErrorCodeAsync(response, cancellationToken).ConfigureAwait(false);

        switch (response.StatusCode)
        {
            case HttpStatusCode.BadRequest when code is "InvalidPan":
                _logger.LogWarning("Tokenisation rejected the supplied card number as invalid");
                return CardControlException.InvalidPan();

            case HttpStatusCode.ServiceUnavailable:
            case HttpStatusCode.TooManyRequests:
            case HttpStatusCode.GatewayTimeout:
                _logger.LogWarning(
                    "Tokenisation is unavailable: {StatusCode} {Code}", (int)response.StatusCode, code);
                return CardControlException.ServiceUnavailable(ServiceName);

            default:
                _logger.LogError(
                    "Tokenisation returned an unexpected response: {StatusCode} {Code}",
                    (int)response.StatusCode, code);
                return CardControlException.DownstreamError(
                    ServiceName, $"unexpected status {(int)response.StatusCode} (code {code ?? "none"})");
        }
    }

    /// <summary>
    /// Serialises <c>{"pan":"..."}</c> without the PAN ever reaching a string. The returned array is
    /// the caller's to wipe; the pooled scratch buffer is wiped here.
    /// </summary>
    private static byte[] BuildRequestBody(SensitiveBuffer pan)
    {
        using var scratch = new ScratchBufferWriter(128);
        using (var writer = new Utf8JsonWriter(scratch))
        {
            writer.WriteStartObject();
            writer.WritePropertyName(PanPropertyName);
            writer.WriteStringValue(pan.Span);
            writer.WriteEndObject();
        }

        return scratch.ToArray();
    }

    [GeneratedRegex("^[A-Za-z0-9_-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex CardTokenPattern();

    private sealed record TokeniseResponse(string? CardToken);
}
