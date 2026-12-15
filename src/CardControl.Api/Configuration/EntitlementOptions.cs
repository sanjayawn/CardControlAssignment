using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Configuration;

/// <summary>
/// The corporates this partner is enabled for. Holding this list is the API's responsibility,
/// not the card platform's.
/// </summary>
public sealed class EntitlementOptions
{
    public const string SectionName = "Entitlements";

    /// <summary>Corporate identifiers the partner may act on. Matched case-sensitively.</summary>
    [MinLength(1, ErrorMessage = "At least one entitled corporate ID must be configured.")]
    public string[] AllowedCorporateIds { get; set; } = [];
}
