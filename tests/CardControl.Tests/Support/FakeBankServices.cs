using System.Net;
using System.Text.Json;

namespace CardControl.Tests.Support;

/// <summary>
/// In-process stand-ins for the tokenisation API and the card platform, with the starter kit's seed
/// data and documented error contract.
/// </summary>
/// <remarks>
/// This lets the integration tests exercise the real HTTP clients, JSON contracts and workflow without
/// anyone having to start the starter kit by hand, and lets a test inject a fault on one hop only.
/// Requests are routed by host, so the two dependencies stay distinguishable in assertions.
/// </remarks>
public sealed class FakeBankServices
{
    public const string TokenisationHost = "tokenisation.test";
    public const string CardPlatformHost = "card-platform.test";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Dictionary<string, string> _tokenByPan = new(StringComparer.Ordinal)
    {
        ["4111111111111111"] = "ctok_8f3a1c2e9b7d4a01",
        ["4242424242424242"] = "ctok_2b9e7f4c1a6d3e02",
        ["4012888888881881"] = "ctok_5d1c8a3f7e2b9c03",
        ["4000056655665556"] = "ctok_9e4b2d7a1c8f5e04",
        ["4000002500003155"] = "ctok_3a7f9c1e5b2d8a05",
        ["4000000000003220"] = "ctok_7c2e5a9f3d1b6c06",
    };

    private readonly Dictionary<string, FakeCard> _cards = new(StringComparer.Ordinal)
    {
        ["ctok_8f3a1c2e9b7d4a01"] = new("ctok_8f3a1c2e9b7d4a01", "CORP-1001", "Aroha Ngata", "411111******1111", "Active"),
        ["ctok_2b9e7f4c1a6d3e02"] = new("ctok_2b9e7f4c1a6d3e02", "CORP-1001", "Liam Chen", "424242******4242", "Locked"),
        ["ctok_5d1c8a3f7e2b9c03"] = new("ctok_5d1c8a3f7e2b9c03", "CORP-2002", "Priya Patel", "401288******1881", "Active"),
        ["ctok_9e4b2d7a1c8f5e04"] = new("ctok_9e4b2d7a1c8f5e04", "CORP-2002", "Tom Wilson", "400005******5556", "Cancelled"),
        ["ctok_3a7f9c1e5b2d8a05"] = new("ctok_3a7f9c1e5b2d8a05", "CORP-3003", "Mere Tane", "400000******3155", "Active"),
        ["ctok_7c2e5a9f3d1b6c06"] = new("ctok_7c2e5a9f3d1b6c06", null, "Sam Taylor", "400000******3220", "Active"),
    };

    /// <summary>Audit entries the card platform recorded, mirroring its real behaviour.</summary>
    public List<FakeAuditEntry> Audit { get; } = [];

    /// <summary>Set to make the tokenisation hop fail the way the real service can.</summary>
    public Func<HttpResponseMessage>? TokenisationFault { get; set; }

    /// <summary>Set to make the card platform hop fail the way the real service can.</summary>
    public Func<HttpResponseMessage>? CardPlatformFault { get; set; }

    public StubHttpMessageHandler CreateHandler() => new(Handle);

    public FakeCard? Card(string cardToken) => _cards.GetValueOrDefault(cardToken);

    private HttpResponseMessage Handle(RecordedRequest request)
    {
        var host = request.Uri.Host;
        var path = request.Uri.AbsolutePath;

        if (host == TokenisationHost)
        {
            return TokenisationFault?.Invoke() ?? Tokenise(path, request.Body);
        }

        if (host == CardPlatformHost)
        {
            return CardPlatformFault?.Invoke() ?? CardPlatform(request.Method, path, request.Body);
        }

        throw new InvalidOperationException($"Unexpected downstream host '{host}'.");
    }

    private HttpResponseMessage Tokenise(string path, string? body)
    {
        if (path != "/tokens")
        {
            return StubHttpMessageHandler.Problem(HttpStatusCode.NotFound, "NotFound");
        }

        var pan = JsonSerializer.Deserialize<TokeniseRequest>(body ?? "{}", Json)?.Pan;

        if (pan is null || !IsValidPan(pan))
        {
            return StubHttpMessageHandler.Problem(HttpStatusCode.BadRequest, "InvalidPan");
        }

        // As in the real stub, an unknown but valid PAN gets a token the card platform will not know.
        if (!_tokenByPan.TryGetValue(pan, out var cardToken))
        {
            cardToken = "ctok_" + Convert.ToHexStringLower(Random.Shared.GetItems<byte>([1, 2, 3, 4, 5, 6, 7, 8], 8));
            _tokenByPan[pan] = cardToken;
        }

        return StubHttpMessageHandler.Respond(
            HttpStatusCode.OK, JsonSerializer.Serialize(new { cardToken }, Json));
    }

    private HttpResponseMessage CardPlatform(HttpMethod method, string path, string? body)
    {
        var segments = path.Trim('/').Split('/');
        if (segments is not ["cards", var cardToken, ..])
        {
            return StubHttpMessageHandler.Problem(HttpStatusCode.NotFound, "NotFound");
        }

        cardToken = Uri.UnescapeDataString(cardToken);

        if (method == HttpMethod.Get && segments.Length == 2)
        {
            return _cards.TryGetValue(cardToken, out var card)
                ? StubHttpMessageHandler.Respond(HttpStatusCode.OK, JsonSerializer.Serialize(card, Json))
                : StubHttpMessageHandler.Problem(HttpStatusCode.NotFound, "CardNotFound");
        }

        if (method != HttpMethod.Post || segments is not ["cards", _, "lock" or "unlock"])
        {
            return StubHttpMessageHandler.Problem(HttpStatusCode.NotFound, "NotFound");
        }

        var action = segments[2] == "lock" ? "Lock" : "Unlock";
        var change = JsonSerializer.Deserialize<ChangeRequest>(body ?? "{}", Json);

        if (string.IsNullOrWhiteSpace(change?.InitiatingUser) || change.InitiatingUser.Length > 128)
        {
            return StubHttpMessageHandler.Problem(HttpStatusCode.BadRequest, "InvalidRequest");
        }

        var (outcome, response) = Transition(cardToken, action);
        Audit.Add(new FakeAuditEntry(cardToken, action, outcome, change.InitiatingUser, change.Channel));
        return response;
    }

    private (string Outcome, HttpResponseMessage Response) Transition(string cardToken, string action)
    {
        if (!_cards.TryGetValue(cardToken, out var card))
        {
            return ("CardNotFound", StubHttpMessageHandler.Problem(HttpStatusCode.NotFound, "CardNotFound"));
        }

        if (card.Status == "Cancelled")
        {
            return ("CardCancelled",
                StubHttpMessageHandler.Problem(HttpStatusCode.UnprocessableContent, "CardCancelled"));
        }

        var target = action == "Lock" ? "Locked" : "Active";
        if (card.Status == target)
        {
            var code = action == "Lock" ? "CardAlreadyLocked" : "CardNotLocked";
            return (code, StubHttpMessageHandler.Problem(HttpStatusCode.Conflict, code));
        }

        var updated = card with { Status = target, UpdatedAt = DateTimeOffset.UtcNow };
        _cards[cardToken] = updated;
        return ("Success",
            StubHttpMessageHandler.Respond(HttpStatusCode.OK, JsonSerializer.Serialize(updated, Json)));
    }

    private static bool IsValidPan(string pan)
    {
        if (pan.Length is < 12 or > 19 || !pan.All(char.IsAsciiDigit))
        {
            return false;
        }

        var sum = 0;
        for (var i = 0; i < pan.Length; i++)
        {
            var digit = pan[pan.Length - 1 - i] - '0';
            if (i % 2 == 1)
            {
                digit *= 2;
                if (digit > 9)
                {
                    digit -= 9;
                }
            }

            sum += digit;
        }

        return sum % 10 == 0;
    }

    public sealed record FakeCard(
        string CardToken,
        string? CorporateId,
        string CardholderName,
        string MaskedPan,
        string Status,
        DateTimeOffset UpdatedAt = default);

    public sealed record FakeAuditEntry(
        string CardToken,
        string Action,
        string Outcome,
        string InitiatingUser,
        string? Channel);

    private sealed record TokeniseRequest(string? Pan);

    private sealed record ChangeRequest(string? InitiatingUser, string? Channel);
}
