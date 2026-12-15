using System.Security.Cryptography;
using System.Text;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services;

namespace CardControl.Tests.Support;

/// <summary>
/// An <see cref="IJweKeyProvider"/> over an in-memory key pair, for unit testing the decryptor
/// without touching the file system.
/// </summary>
public sealed class InMemoryJweKeyProvider : IJweKeyProvider, IDisposable
{
    private readonly byte[] _pkcs8;

    public InMemoryJweKeyProvider(string keyId = TestJwe.DefaultKeyId, int keySizeBits = 3072)
    {
        KeyId = keyId;
        KeyPair = RSA.Create(keySizeBits);
        _pkcs8 = KeyPair.ExportPkcs8PrivateKey();
    }

    public string KeyId { get; }

    public RSA KeyPair { get; }

    /// <summary>Returns a fresh instance each time, as the production provider does.</summary>
    public RSA CreateDecryptionKey(string keyId)
    {
        if (!string.Equals(keyId, KeyId, StringComparison.Ordinal))
        {
            throw CardControlException.UnknownEncryptionKey();
        }

        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(_pkcs8, out _);
        return rsa;
    }

    public void Dispose() => KeyPair.Dispose();
}

/// <summary>Records the PAN it was given and answers with a scripted card token or failure.</summary>
public sealed class FakeTokenisationClient : ITokenisationClient
{
    public string CardToken { get; set; } = "ctok_8f3a1c2e9b7d4a01";

    public Exception? Failure { get; set; }

    /// <summary>The PAN as the service handed it over - the test's way of proving what was sent.</summary>
    public string? ReceivedPan { get; private set; }

    public int CallCount { get; private set; }

    public Task<string> ExchangePanForCardTokenAsync(SensitiveBuffer pan, CancellationToken cancellationToken)
    {
        CallCount++;
        ReceivedPan = Encoding.UTF8.GetString(pan.Span);

        return Failure is not null
            ? Task.FromException<string>(Failure)
            : Task.FromResult(CardToken);
    }
}

/// <summary>Scriptable card platform, recording the lock/unlock calls it received.</summary>
public sealed class FakeCardPlatformClient : ICardPlatformClient
{
    public CardDetails? Card { get; set; } = TestCards.Active("CORP-1001");

    public Exception? GetFailure { get; set; }

    public Exception? ChangeFailure { get; set; }

    public List<(string CardToken, CardOperation Operation, string InitiatingUser)> Changes { get; } = [];

    public List<string> Lookups { get; } = [];

    public Task<CardDetails> GetCardAsync(string cardToken, CancellationToken cancellationToken)
    {
        Lookups.Add(cardToken);

        if (GetFailure is not null)
        {
            return Task.FromException<CardDetails>(GetFailure);
        }

        return Card is null
            ? Task.FromException<CardDetails>(CardControlException.CardNotFound())
            : Task.FromResult(Card);
    }

    public Task<CardDetails> SetLockStateAsync(
        string cardToken,
        CardOperation operation,
        string initiatingUser,
        CancellationToken cancellationToken)
    {
        Changes.Add((cardToken, operation, initiatingUser));

        if (ChangeFailure is not null)
        {
            return Task.FromException<CardDetails>(ChangeFailure);
        }

        var status = operation == CardOperation.Lock ? CardDetails.LockedStatus : CardDetails.ActiveStatus;
        return Task.FromResult(Card! with { Status = status, UpdatedAt = DateTimeOffset.UtcNow });
    }
}

/// <summary>Card fixtures matching the starter kit's seed data.</summary>
public static class TestCards
{
    public const string ActivePan = "4111111111111111";       // CORP-1001, Active
    public const string LockedPan = "4242424242424242";       // CORP-1001, Locked
    public const string OtherCorporatePan = "4012888888881881"; // CORP-2002, Active
    public const string CancelledPan = "4000056655665556";    // CORP-2002, Cancelled
    public const string UnentitledPan = "4000002500003155";   // CORP-3003, Active
    public const string NoCorporatePan = "4000000000003220";  // no corporate
    public const string UnknownPan = "4263982640269299";      // valid Luhn, not seeded
    public const string InvalidLuhnPan = "4111111111111112";

    public const string ActiveCardToken = "ctok_8f3a1c2e9b7d4a01";
    public const string LockedCardToken = "ctok_2b9e7f4c1a6d3e02";
    public const string OtherCorporateCardToken = "ctok_5d1c8a3f7e2b9c03";
    public const string NoCorporateCardToken = "ctok_7c2e5a9f3d1b6c06";

    public static CardDetails Active(string? corporateId) =>
        new(ActiveCardToken, corporateId, "Aroha Ngata", "411111******1111",
            CardDetails.ActiveStatus, DateTimeOffset.UnixEpoch);
}
