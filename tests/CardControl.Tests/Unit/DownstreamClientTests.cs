using System.Text;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services;
using CardControl.Tests.Support;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CardControl.Tests.Unit;

/// <summary>
/// The tokenisation client, driven through a stub <see cref="HttpMessageHandler"/>: wire format,
/// status mapping and transport failures.
/// </summary>
public sealed class TokenisationClientTests
{
    [Fact]
    public async Task Posts_the_pan_as_json_and_returns_the_card_token()
    {
        var handler = StubHttpMessageHandler.Returning(
            HttpStatusCode.OK, $$"""{"cardToken":"{{TestCards.ActiveCardToken}}"}""");

        var cardToken = await Exchange(handler, TestCards.ActivePan);

        Assert.Equal(TestCards.ActiveCardToken, cardToken);

        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("http://tokenisation.test/tokens", request.Uri.ToString());
        Assert.Equal($$"""{"pan":"{{TestCards.ActivePan}}"}""", request.Body);
    }

    [Fact]
    public async Task Maps_an_invalid_pan_to_the_invalid_pan_code()
    {
        var handler = StubHttpMessageHandler.Returning(
            HttpStatusCode.BadRequest,
            """{"title":"InvalidPan","status":400,"code":"InvalidPan"}""");

        var exception = await AssertFails(handler, ApiErrorCodes.InvalidPan);

        Assert.Equal(StatusCodes.Status400BadRequest, exception.StatusCode);
    }

    [Fact]
    public async Task Maps_an_outage_to_service_unavailable()
    {
        var handler = StubHttpMessageHandler.Returning(
            HttpStatusCode.ServiceUnavailable,
            """{"title":"ServiceUnavailable","status":503,"code":"ServiceUnavailable"}""");

        await AssertFails(handler, ApiErrorCodes.ServiceUnavailable);
    }

    [Fact]
    public async Task Maps_a_timeout_to_downstream_timeout()
    {
        await AssertFails(StubHttpMessageHandler.TimingOut(), ApiErrorCodes.DownstreamTimeout);
    }

    [Fact]
    public async Task Maps_a_connection_failure_to_service_unavailable()
    {
        var handler = StubHttpMessageHandler.Failing(new HttpRequestException("connection refused"));

        await AssertFails(handler, ApiErrorCodes.ServiceUnavailable);
    }

    [Theory]
    [InlineData("""{"cardToken":""}""")]
    [InlineData("""{"cardToken":null}""")]
    [InlineData("""{"somethingElse":"x"}""")]
    [InlineData("""{"cardToken":"../../etc/passwd"}""")]
    [InlineData("not json at all")]
    public async Task Rejects_a_malformed_success_response(string body)
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.OK, body);

        await AssertFails(handler, ApiErrorCodes.DownstreamError);
    }

    [Fact]
    public async Task Never_puts_the_pan_in_an_error()
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.InternalServerError, "boom");

        var exception = await AssertFails(handler, ApiErrorCodes.DownstreamError);

        Assert.DoesNotContain(TestCards.ActivePan, exception.ToString(), StringComparison.Ordinal);
    }

    private static async Task<CardControlException> AssertFails(
        StubHttpMessageHandler handler,
        string expectedCode)
    {
        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => Exchange(handler, TestCards.ActivePan));

        Assert.Equal(expectedCode, exception.Code);
        return exception;
    }

    private static Task<string> Exchange(StubHttpMessageHandler handler, string pan)
    {
        var http = new HttpClient(handler) { BaseAddress = new Uri("http://tokenisation.test/") };
        var client = new TokenisationClient(http, NullLogger<TokenisationClient>.Instance);

        using var buffer = new SensitiveBuffer(Encoding.UTF8.GetBytes(pan));
        return client.ExchangePanForCardTokenAsync(buffer, CancellationToken.None);
    }
}

/// <summary>
/// The card platform client: request shape, the documented status codes, and the guarantee that it
/// only ever speaks card tokens.
/// </summary>
public sealed class CardPlatformClientTests
{
    private const string CardJson = """
        {"cardToken":"ctok_8f3a1c2e9b7d4a01","corporateId":"CORP-1001","cardholderName":"Aroha Ngata",
         "maskedPan":"411111******1111","status":"Active","updatedAt":"2026-01-01T00:00:00+00:00"}
        """;

    [Fact]
    public async Task Gets_a_card_by_token()
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.OK, CardJson);

        var card = await Client(handler).GetCardAsync(TestCards.ActiveCardToken, CancellationToken.None);

        Assert.Equal(TestCards.ActiveCardToken, card.CardToken);
        Assert.Equal("CORP-1001", card.CorporateId);
        Assert.Equal("411111******1111", card.MaskedPan);
        Assert.False(card.IsLocked);

        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Get, request.Method);
        Assert.Equal($"http://card-platform.test/cards/{TestCards.ActiveCardToken}", request.Uri.ToString());
    }

    [Fact]
    public async Task Accepts_a_card_with_a_null_corporate()
    {
        var handler = StubHttpMessageHandler.Returning(
            HttpStatusCode.OK,
            """{"cardToken":"ctok_7c2e5a9f3d1b6c06","corporateId":null,"cardholderName":"Sam Taylor","maskedPan":"400000******3220","status":"Active","updatedAt":"2026-01-01T00:00:00+00:00"}""");

        var card = await Client(handler).GetCardAsync(TestCards.NoCorporateCardToken, CancellationToken.None);

        Assert.Null(card.CorporateId);
    }

    [Theory]
    [InlineData(CardOperation.Lock, "lock")]
    [InlineData(CardOperation.Unlock, "unlock")]
    public async Task Posts_the_initiating_user_and_channel_on_a_state_change(
        CardOperation operation,
        string expectedPath)
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.OK, CardJson);

        await Client(handler).SetLockStateAsync(
            TestCards.ActiveCardToken, operation, "jane.smith@acme.example", CancellationToken.None);

        var request = Assert.Single(handler.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal(
            $"http://card-platform.test/cards/{TestCards.ActiveCardToken}/{expectedPath}",
            request.Uri.ToString());
        Assert.Equal(
            """{"initiatingUser":"jane.smith@acme.example","channel":"partner-app"}""",
            request.Body);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound, "CardNotFound", ApiErrorCodes.CardNotFound, 404)]
    [InlineData(HttpStatusCode.Conflict, "CardAlreadyLocked", ApiErrorCodes.CardAlreadyLocked, 409)]
    [InlineData(HttpStatusCode.Conflict, "CardNotLocked", ApiErrorCodes.CardNotLocked, 409)]
    [InlineData(HttpStatusCode.UnprocessableContent, "CardCancelled", ApiErrorCodes.CardCancelled, 422)]
    [InlineData(HttpStatusCode.ServiceUnavailable, "ServiceUnavailable", ApiErrorCodes.ServiceUnavailable, 503)]
    [InlineData(HttpStatusCode.BadRequest, "InvalidRequest", ApiErrorCodes.DownstreamError, 502)]
    [InlineData(HttpStatusCode.InternalServerError, null, ApiErrorCodes.DownstreamError, 502)]
    public async Task Maps_the_documented_responses(
        HttpStatusCode status,
        string? downstreamCode,
        string expectedCode,
        int expectedStatus)
    {
        var handler = downstreamCode is null
            ? StubHttpMessageHandler.Returning(status, "{}")
            : new StubHttpMessageHandler(_ => StubHttpMessageHandler.Problem(status, downstreamCode));

        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => Client(handler).SetLockStateAsync(
                TestCards.ActiveCardToken, CardOperation.Lock, "jane@acme.example", CancellationToken.None));

        Assert.Equal(expectedCode, exception.Code);
        Assert.Equal(expectedStatus, exception.StatusCode);
    }

    [Fact]
    public async Task Falls_back_on_the_requested_operation_when_a_conflict_has_no_code()
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.Conflict, "{}");

        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => Client(handler).SetLockStateAsync(
                TestCards.ActiveCardToken, CardOperation.Unlock, "jane@acme.example", CancellationToken.None));

        Assert.Equal(ApiErrorCodes.CardNotLocked, exception.Code);
    }

    [Theory]
    [InlineData("""{"status":"Active"}""")]
    [InlineData("""{"cardToken":"ctok_1"}""")]
    [InlineData("<html>gateway error</html>")]
    public async Task Rejects_a_malformed_card_response(string body)
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.OK, body);

        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => Client(handler).GetCardAsync(TestCards.ActiveCardToken, CancellationToken.None));

        Assert.Equal(ApiErrorCodes.DownstreamError, exception.Code);
    }

    [Fact]
    public async Task Maps_a_timeout_to_downstream_timeout()
    {
        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => Client(StubHttpMessageHandler.TimingOut())
                .GetCardAsync(TestCards.ActiveCardToken, CancellationToken.None));

        Assert.Equal(ApiErrorCodes.DownstreamTimeout, exception.Code);
        Assert.Equal(StatusCodes.Status504GatewayTimeout, exception.StatusCode);
    }

    [Fact]
    public async Task Propagates_caller_cancellation_rather_than_reporting_a_timeout()
    {
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        var handler = new StubHttpMessageHandler(_ => throw new OperationCanceledException());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Client(handler).GetCardAsync(TestCards.ActiveCardToken, cancellation.Token));
    }

    [Fact]
    public async Task Escapes_the_card_token_in_the_request_path()
    {
        var handler = StubHttpMessageHandler.Returning(HttpStatusCode.OK, CardJson);

        await Client(handler).GetCardAsync("ctok_a/../b c", CancellationToken.None);

        Assert.Equal(
            "http://card-platform.test/cards/ctok_a%2F..%2Fb%20c",
            Assert.Single(handler.Requests).Uri.AbsoluteUri);
    }

    private static CardPlatformClient Client(StubHttpMessageHandler handler)
    {
        var http = new HttpClient(handler) { BaseAddress = new Uri("http://card-platform.test/") };
        var options = Options.Create(new CardPlatformOptions
        {
            BaseUrl = new Uri("http://card-platform.test/"),
            Channel = "partner-app",
        });

        return new CardPlatformClient(http, options, NullLogger<CardPlatformClient>.Instance);
    }
}
