using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Configuration;

/// <summary>
/// Settings for validating the partner's OAuth 2.0 access tokens.
/// </summary>
public sealed class PartnerAuthenticationOptions
{
    public const string SectionName = "Authentication";

    /// <summary>OIDC authority. Metadata is read from {Authority}/.well-known/openid-configuration.</summary>
    [Required]
    public string Authority { get; set; } = "";

    /// <summary>The audience this API accepts (the resource identifier the partner requests a token for).</summary>
    [Required]
    public string Audience { get; set; } = "";

    /// <summary>Application role the caller's token must carry.</summary>
    [Required]
    public string RequiredRole { get; set; } = "CardControl.Write";

    /// <summary>
    /// Claim type holding the application roles. The mock identity provider follows Entra ID and uses
    /// the plural "roles" claim, which is *not* part of the default inbound claim-type map.
    /// </summary>
    [Required]
    public string RoleClaimType { get; set; } = "roles";

    /// <summary>
    /// Require HTTPS for authority metadata. Only turned off for local development, where the mock
    /// identity provider runs on plain HTTP.
    /// </summary>
    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>Allowed clock skew when validating nbf/exp. Deliberately much tighter than the 5 minute default.</summary>
    [Range(0, 300)]
    public int ClockSkewSeconds { get; set; } = 30;
}
