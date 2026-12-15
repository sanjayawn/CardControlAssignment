using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services;
using CardControl.Api.Services.Implementations;
using CardControl.Api.Services.Interfaces;
using CardControl.Tests.Support;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CardControl.Tests.Unit;

/// <summary>
/// The workflow itself, with the downstream clients faked: step order, entitlement, corporate
/// ownership and what reaches the card platform.
/// </summary>
public sealed class CardControlServiceTests : IDisposable
{
    private readonly InMemoryJweKeyProvider _keys = new();
    private readonly FakeTokenisationClient _tokenisation = new();
    private readonly FakeCardPlatformClient _cardPlatform = new();
    private readonly CardControlService _service;

    public CardControlServiceTests()
    {
        var jweOptions = Options.Create(new JweOptions
        {
            PrivateKeyPath = "unused",
            KeyId = TestJwe.DefaultKeyId,
        });

        var entitlements = new CorporateEntitlementService(Options.Create(new EntitlementOptions
        {
            AllowedCorporateIds = ["CORP-1001", "CORP-2002"],
        }));

        _service = new CardControlService(
            entitlements,
            new JweDecryptor(_keys, jweOptions),
            _tokenisation,
            _cardPlatform,
            NullLogger<CardControlService>.Instance);
    }

    public void Dispose() => _keys.Dispose();

    [Theory]
    [InlineData(CardOperation.Lock, CardDetails.LockedStatus)]
    [InlineData(CardOperation.Unlock, CardDetails.ActiveStatus)]
    public async Task Locks_and_unlocks_an_eligible_card(CardOperation operation, string expectedStatus)
    {
        var result = await _service.ExecuteAsync(Command(operation), CancellationToken.None);

        Assert.Equal(expectedStatus, result.Status);
        Assert.Equal(TestCards.ActiveCardToken, result.CardToken);

        var change = Assert.Single(_cardPlatform.Changes);
        Assert.Equal(TestCards.ActiveCardToken, change.CardToken);
        Assert.Equal(operation, change.Operation);
    }

    [Fact]
    public async Task Sends_the_decrypted_pan_to_the_tokenisation_service()
    {
        await _service.ExecuteAsync(Command(), CancellationToken.None);

        Assert.Equal(TestCards.ActivePan, _tokenisation.ReceivedPan);
        Assert.Equal(1, _tokenisation.CallCount);
    }

    [Fact]
    public async Task Passes_the_initiating_user_through_to_the_card_platform()
    {
        await _service.ExecuteAsync(Command(initiatingUser: "owner@acme.example"), CancellationToken.None);

        Assert.Equal("owner@acme.example", Assert.Single(_cardPlatform.Changes).InitiatingUser);
    }

    [Fact]
    public async Task Reads_the_card_before_changing_it()
    {
        await _service.ExecuteAsync(Command(), CancellationToken.None);

        Assert.Equal(TestCards.ActiveCardToken, Assert.Single(_cardPlatform.Lookups));
        Assert.Single(_cardPlatform.Changes);
    }

    [Theory]
    [InlineData("CORP-3003")]
    [InlineData("corp-1001")]
    [InlineData("CORP-1001 ")]
    public async Task Refuses_a_corporate_the_partner_is_not_entitled_to(string corporateId)
    {
        var exception = await AssertFails(ApiErrorCodes.CorporateNotEntitled, Command(corporateId: corporateId));

        Assert.Equal(StatusCodes.Status403Forbidden, exception.StatusCode);

        // Nothing downstream, and no PAN decrypted, for a corporate we were never going to act on.
        Assert.Equal(0, _tokenisation.CallCount);
        Assert.Empty(_cardPlatform.Lookups);
        Assert.Empty(_cardPlatform.Changes);
    }

    [Fact]
    public async Task Refuses_a_card_belonging_to_another_corporate_without_touching_it()
    {
        _cardPlatform.Card = TestCards.Active("CORP-2002");

        var exception = await AssertFails(ApiErrorCodes.CardNotFound, Command(corporateId: "CORP-1001"));

        Assert.Equal(StatusCodes.Status404NotFound, exception.StatusCode);
        Assert.Empty(_cardPlatform.Changes);

        // The caller is told only that there is no such card; the real reason is kept for the log.
        Assert.DoesNotContain("CORP-2002", exception.PublicDetail, StringComparison.Ordinal);
        Assert.Contains("CORP-2002", exception.LogDetail!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refuses_a_card_with_no_corporate()
    {
        _cardPlatform.Card = TestCards.Active(corporateId: null);

        await AssertFails(ApiErrorCodes.CardNotFound, Command());

        Assert.Empty(_cardPlatform.Changes);
    }

    [Fact]
    public async Task Refuses_an_unknown_card_without_attempting_a_change()
    {
        _cardPlatform.GetFailure = CardControlException.CardNotFound();

        await AssertFails(ApiErrorCodes.CardNotFound, Command());

        Assert.Empty(_cardPlatform.Changes);
    }

    [Fact]
    public async Task Reports_a_payload_that_decrypts_to_something_other_than_a_pan()
    {
        var command = Command() with { EncryptedPan = TestJwe.Encrypt("hello", _keys.KeyPair) };

        await AssertFails(ApiErrorCodes.InvalidPan, command);

        Assert.Equal(0, _tokenisation.CallCount);
    }

    [Fact]
    public async Task Surfaces_an_invalid_pan_rejected_by_the_tokenisation_service()
    {
        _tokenisation.Failure = CardControlException.InvalidPan();

        await AssertFails(ApiErrorCodes.InvalidPan, Command(pan: TestCards.InvalidLuhnPan));

        Assert.Empty(_cardPlatform.Lookups);
    }

    [Theory]
    [InlineData(ApiErrorCodes.CardAlreadyLocked, CardOperation.Lock)]
    [InlineData(ApiErrorCodes.CardNotLocked, CardOperation.Unlock)]
    [InlineData(ApiErrorCodes.CardCancelled, CardOperation.Lock)]
    public async Task Surfaces_card_state_conflicts_from_the_card_platform(string code, CardOperation operation)
    {
        _cardPlatform.ChangeFailure = code switch
        {
            ApiErrorCodes.CardAlreadyLocked => CardControlException.CardAlreadyLocked(),
            ApiErrorCodes.CardNotLocked => CardControlException.CardNotLocked(),
            _ => CardControlException.CardCancelled(),
        };

        await AssertFails(code, Command(operation));
    }

    [Fact]
    public async Task Surfaces_a_tokenisation_outage()
    {
        _tokenisation.Failure = CardControlException.ServiceUnavailable("tokenisation");

        var exception = await AssertFails(ApiErrorCodes.ServiceUnavailable, Command());

        Assert.Equal(StatusCodes.Status503ServiceUnavailable, exception.StatusCode);
    }

    [Fact]
    public async Task Surfaces_a_card_platform_timeout()
    {
        _cardPlatform.GetFailure = CardControlException.DownstreamTimeout("card-platform");

        var exception = await AssertFails(ApiErrorCodes.DownstreamTimeout, Command());

        Assert.Equal(StatusCodes.Status504GatewayTimeout, exception.StatusCode);
    }

    [Fact]
    public async Task Refuses_an_encrypted_pan_this_api_cannot_decrypt()
    {
        var command = Command() with { EncryptedPan = "aaaa.bbbb.cccc.dddd.eeee" };

        await AssertFails(ApiErrorCodes.MalformedEncryptedPan, command);

        Assert.Equal(0, _tokenisation.CallCount);
    }

    private async Task<CardControlException> AssertFails(string expectedCode, CardControlCommand command)
    {
        var exception = await Assert.ThrowsAsync<CardControlException>(
            () => _service.ExecuteAsync(command, CancellationToken.None));

        Assert.Equal(expectedCode, exception.Code);
        Assert.DoesNotContain(TestCards.ActivePan, exception.PublicDetail, StringComparison.Ordinal);
        return exception;
    }

    private CardControlCommand Command(
        CardOperation operation = CardOperation.Lock,
        string corporateId = "CORP-1001",
        string initiatingUser = "jane.smith@acme.example",
        string pan = TestCards.ActivePan) =>
        new(operation, TestJwe.Encrypt(pan, _keys.KeyPair), corporateId, initiatingUser);
}
