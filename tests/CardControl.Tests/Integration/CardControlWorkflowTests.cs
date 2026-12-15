using System.Net.Http.Json;
using System.Text.Json;
using CardControl.Api.Contracts;
using CardControl.Tests.Support;

namespace CardControl.Tests.Integration;

/// <summary>
/// The lock/unlock workflow over real HTTP, through the real controller, authentication, JWE
/// decryption and downstream clients, with the bank's services answered in process.
/// </summary>
public sealed class CardControlWorkflowTests : IDisposable
{
    private readonly CardControlApiFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    [Fact]
    public async Task Locks_an_active_card_of_an_entitled_corporate()
    {
        var response = await Send("lock", TestCards.ActivePan, "CORP-1001");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Lock", body.GetProperty("operation").GetString());
        Assert.Equal(TestCards.ActiveCardToken, body.GetProperty("cardToken").GetString());
        Assert.Equal("CORP-1001", body.GetProperty("corporateId").GetString());
        Assert.Equal("Locked", body.GetProperty("status").GetString());
        Assert.Equal("411111******1111", body.GetProperty("maskedPan").GetString());
        Assert.Equal("Aroha Ngata", body.GetProperty("cardholderName").GetString());
        Assert.Equal("jane.smith@acme.example", body.GetProperty("initiatingUser").GetString());

        Assert.Equal("Locked", _factory.Bank.Card(TestCards.ActiveCardToken)!.Status);
    }

    [Fact]
    public async Task Unlocks_a_locked_card_of_an_entitled_corporate()
    {
        var response = await Send("unlock", TestCards.LockedPan, "CORP-1001");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("Unlock", body.GetProperty("operation").GetString());
        Assert.Equal("Active", body.GetProperty("status").GetString());
        Assert.Equal("Active", _factory.Bank.Card(TestCards.LockedCardToken)!.Status);
    }

    [Fact]
    public async Task Locks_a_card_of_the_second_entitled_corporate()
    {
        var response = await Send("lock", TestCards.OtherCorporatePan, "CORP-2002");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Locking_an_already_locked_card_is_a_conflict()
    {
        await AssertFails("lock", TestCards.LockedPan, "CORP-1001",
            HttpStatusCode.Conflict, ApiErrorCodes.CardAlreadyLocked);
    }

    [Fact]
    public async Task Unlocking_a_card_that_is_not_locked_is_a_conflict()
    {
        await AssertFails("unlock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.Conflict, ApiErrorCodes.CardNotLocked);
    }

    [Fact]
    public async Task A_cancelled_card_cannot_be_locked()
    {
        await AssertFails("lock", TestCards.CancelledPan, "CORP-2002",
            HttpStatusCode.UnprocessableContent, ApiErrorCodes.CardCancelled);
    }

    [Fact]
    public async Task An_unknown_card_is_not_found()
    {
        // A valid PAN the tokeniser will happily tokenise, but the card platform does not know.
        await AssertFails("lock", TestCards.UnknownPan, "CORP-1001",
            HttpStatusCode.NotFound, ApiErrorCodes.CardNotFound);
    }

    [Fact]
    public async Task A_card_number_the_tokeniser_rejects_is_a_bad_request()
    {
        await AssertFails("lock", TestCards.InvalidLuhnPan, "CORP-1001",
            HttpStatusCode.BadRequest, ApiErrorCodes.InvalidPan);
    }

    [Fact]
    public async Task A_corporate_the_partner_is_not_entitled_to_is_refused()
    {
        await AssertFails("lock", TestCards.UnentitledPan, "CORP-3003",
            HttpStatusCode.Forbidden, ApiErrorCodes.CorporateNotEntitled);

        // Refused before anything downstream was called, so no PAN was even decrypted.
        Assert.Empty(_factory.Downstream.Requests);
    }

    [Fact]
    public async Task A_card_belonging_to_another_corporate_is_reported_as_not_found()
    {
        var problem = await AssertFails("lock", TestCards.OtherCorporatePan, "CORP-1001",
            HttpStatusCode.NotFound, ApiErrorCodes.CardNotFound);

        // The response must not reveal which corporate really owns the card.
        Assert.DoesNotContain("CORP-2002", problem, StringComparison.Ordinal);

        // The card was read but never changed, and nothing was written to the audit trail.
        Assert.Equal("Active", _factory.Bank.Card(TestCards.OtherCorporateCardToken)!.Status);
        Assert.Empty(_factory.Bank.Audit);
    }

    [Fact]
    public async Task A_card_with_no_corporate_is_reported_as_not_found()
    {
        await AssertFails("lock", TestCards.NoCorporatePan, "CORP-1001",
            HttpStatusCode.NotFound, ApiErrorCodes.CardNotFound);

        Assert.Empty(_factory.Bank.Audit);
    }

    [Fact]
    public async Task The_initiating_user_reaches_the_card_platform_audit_trail()
    {
        using var client = _factory.CreateAuthorisedClient(initiatingUser: "owner@acme.example");

        await client.PostAsJsonAsync("/api/v1/cards/lock", Body(TestCards.ActivePan, "CORP-1001"));

        var entry = Assert.Single(_factory.Bank.Audit);
        Assert.Equal("owner@acme.example", entry.InitiatingUser);
        Assert.Equal("partner-app", entry.Channel);
        Assert.Equal("Lock", entry.Action);
        Assert.Equal("Success", entry.Outcome);
    }

    [Fact]
    public async Task An_initiating_user_with_surrounding_whitespace_is_trimmed()
    {
        using var client = _factory.CreateAuthorisedClient(initiatingUser: "  owner@acme.example  ");

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", Body(TestCards.ActivePan, "CORP-1001"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("owner@acme.example", Assert.Single(_factory.Bank.Audit).InitiatingUser);
    }

    [Fact]
    public async Task The_pan_goes_to_the_tokenisation_service_and_nowhere_else()
    {
        await Send("lock", TestCards.ActivePan, "CORP-1001");

        var requests = _factory.Downstream.Requests;
        Assert.Equal(3, requests.Count);

        var carryingThePan = requests.Where(request => request.Contains(TestCards.ActivePan)).ToList();
        var tokenisation = Assert.Single(carryingThePan);
        Assert.Equal(FakeBankServices.TokenisationHost, tokenisation.Uri.Host);

        // Every card platform call speaks card tokens only.
        foreach (var request in requests.Where(r => r.Uri.Host == FakeBankServices.CardPlatformHost))
        {
            Assert.DoesNotContain(TestCards.ActivePan, request.Uri.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain(TestCards.ActivePan, request.Body ?? "", StringComparison.Ordinal);
            Assert.Contains(TestCards.ActiveCardToken, request.Uri.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_card_is_read_before_it_is_changed()
    {
        await Send("lock", TestCards.ActivePan, "CORP-1001");

        var cardPlatformCalls = _factory.Downstream.Requests
            .Where(request => request.Uri.Host == FakeBankServices.CardPlatformHost)
            .ToList();

        Assert.Equal(HttpMethod.Get, cardPlatformCalls[0].Method);
        Assert.Equal(HttpMethod.Post, cardPlatformCalls[1].Method);
        Assert.EndsWith("/lock", cardPlatformCalls[1].Uri.AbsolutePath, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_lock_is_not_retried_when_the_card_platform_fails()
    {
        // Retrying a mutating call would add a second entry to the card platform's audit trail.
        _factory.Bank.CardPlatformFault = () =>
            StubHttpMessageHandler.Problem(HttpStatusCode.ServiceUnavailable, "ServiceUnavailable");

        await AssertFails("lock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.ServiceUnavailable, ApiErrorCodes.ServiceUnavailable);

        Assert.Single(_factory.Downstream.Requests, r => r.Uri.Host == FakeBankServices.CardPlatformHost);
    }

    [Fact]
    public async Task A_tokenisation_outage_is_reported_as_service_unavailable()
    {
        _factory.Bank.TokenisationFault = () =>
            StubHttpMessageHandler.Problem(HttpStatusCode.ServiceUnavailable, "ServiceUnavailable");

        await AssertFails("lock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.ServiceUnavailable, ApiErrorCodes.ServiceUnavailable);
    }

    [Fact]
    public async Task A_tokenisation_timeout_is_reported_as_a_gateway_timeout()
    {
        _factory.Bank.TokenisationFault =
            () => throw new TaskCanceledException("timeout", new TimeoutException());

        await AssertFails("lock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.GatewayTimeout, ApiErrorCodes.DownstreamTimeout);
    }

    [Fact]
    public async Task A_card_platform_connection_failure_is_reported_as_service_unavailable()
    {
        _factory.Bank.CardPlatformFault = () => throw new HttpRequestException("connection refused");

        await AssertFails("lock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.ServiceUnavailable, ApiErrorCodes.ServiceUnavailable);
    }

    [Fact]
    public async Task An_unexpected_downstream_response_is_reported_as_a_bad_gateway()
    {
        _factory.Bank.CardPlatformFault = () =>
            StubHttpMessageHandler.Respond(HttpStatusCode.OK, "<html>not json</html>", "text/html");

        await AssertFails("lock", TestCards.ActivePan, "CORP-1001",
            HttpStatusCode.BadGateway, ApiErrorCodes.DownstreamError);
    }

    private async Task<HttpResponseMessage> Send(string operation, string pan, string corporateId)
    {
        using var client = _factory.CreateAuthorisedClient();
        return await client.PostAsJsonAsync($"/api/v1/cards/{operation}", Body(pan, corporateId));
    }

    private async Task<string> AssertFails(
        string operation,
        string pan,
        string corporateId,
        HttpStatusCode expectedStatus,
        string expectedCode)
    {
        var response = await Send(operation, pan, corporateId);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(expectedStatus, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);

        var problem = JsonDocument.Parse(body).RootElement;
        Assert.Equal(expectedCode, problem.GetProperty("code").GetString());
        Assert.Equal((int)expectedStatus, problem.GetProperty("status").GetInt32());

        // Nothing sensitive and nothing internal in an error response.
        Assert.DoesNotContain(pan, body, StringComparison.Ordinal);
        Assert.DoesNotContain("Exception", body, StringComparison.Ordinal);
        Assert.DoesNotContain("   at ", body, StringComparison.Ordinal);

        return body;
    }

    private object Body(string pan, string corporateId) => new
    {
        encryptedPan = _factory.EncryptPan(pan),
        corporateId,
    };
}
