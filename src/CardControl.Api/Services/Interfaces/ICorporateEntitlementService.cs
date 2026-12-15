namespace CardControl.Api.Services.Interfaces;

/// <summary>
/// Decides which corporates this partner may act on. The list is the bank's responsibility, not the
/// card platform's, so it lives in this API's configuration.
/// </summary>
public interface ICorporateEntitlementService
{
    /// <summary>True when the partner is enabled for the given corporate. Matched case-sensitively.</summary>
    bool IsEntitled(string corporateId);

    /// <summary>The configured corporates, for diagnostics and the health of the configuration.</summary>
    IReadOnlyCollection<string> EntitledCorporateIds { get; }
}
