using CardControl.Api.Configuration;
using CardControl.Api.Services.Interfaces;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Services.Implementations;

/// <summary>
/// Entitlement check backed by configuration.
/// </summary>
/// <remarks>
/// Matching is ordinal (case-sensitive): a corporate id is an opaque identifier taken from the
/// partner's own records, and accepting case variants would mean this API and the card platform could
/// disagree about which corporate a request named.
/// </remarks>
public sealed class CorporateEntitlementService : ICorporateEntitlementService
{
    private readonly HashSet<string> _entitled;

    public CorporateEntitlementService(IOptions<EntitlementOptions> options) =>
        _entitled = new HashSet<string>(options.Value.AllowedCorporateIds, StringComparer.Ordinal);

    public IReadOnlyCollection<string> EntitledCorporateIds => _entitled;

    public bool IsEntitled(string corporateId) =>
        !string.IsNullOrEmpty(corporateId) && _entitled.Contains(corporateId);
}
