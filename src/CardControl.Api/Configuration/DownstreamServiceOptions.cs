using System.ComponentModel.DataAnnotations;

namespace CardControl.Api.Configuration;

/// <summary>Common settings for a downstream HTTP dependency.</summary>
public abstract class DownstreamServiceOptions
{
    /// <summary>Base address of the service, including a trailing slash.</summary>
    [Required]
    public Uri? BaseUrl { get; set; }

    /// <summary>Per-request timeout.</summary>
    [Range(1, 120)]
    public int TimeoutSeconds { get; set; } = 5;
}

/// <summary>Settings for the tokenisation API - the only downstream service that receives a PAN.</summary>
public sealed class TokenisationOptions : DownstreamServiceOptions
{
    public const string SectionName = "Tokenisation";
}

/// <summary>Settings for the card platform - works by card token only and owns the audit trail.</summary>
public sealed class CardPlatformOptions : DownstreamServiceOptions
{
    public const string SectionName = "CardPlatform";

    /// <summary>Channel recorded against every lock/unlock in the card platform's audit trail.</summary>
    [Required]
    [StringLength(128, MinimumLength = 1)]
    public string Channel { get; set; } = "partner-app";
}
