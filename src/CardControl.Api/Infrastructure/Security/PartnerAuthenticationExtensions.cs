using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Middleware;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Registers OAuth 2.0 bearer authentication against the bank's authorisation server and the
/// role-based authorisation policy every card operation requires.
/// </summary>
public static class PartnerAuthenticationExtensions
{
    /// <summary>Name of the authorisation policy that requires the card control application role.</summary>
    public const string CardControlWritePolicy = "CardControl.Write";

    public static IServiceCollection AddPartnerAuthentication(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddOptions<PartnerAuthenticationOptions>()
            .Bind(configuration.GetSection(PartnerAuthenticationOptions.SectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();

        // Bound from options rather than read from configuration here, so there is exactly one place
        // where these settings are validated and nothing is captured before configuration is final.
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<PartnerAuthenticationOptions>>(ConfigureJwtBearer);

        services.AddSingleton<IAuthorizationHandler, ApplicationRoleAuthorizationHandler>();

        services.AddAuthorizationBuilder()
            .AddPolicy(CardControlWritePolicy, policy => policy
                .RequireAuthenticatedUser()
                .AddRequirements(new ApplicationRoleRequirement()));

        return services;
    }

    private static void ConfigureJwtBearer(JwtBearerOptions options, IOptions<PartnerAuthenticationOptions> partner)
    {
        var settings = partner.Value;

        // Signing keys come from the authority's discovery document and JWKS endpoint, and are
        // refreshed by the framework. No key material is configured here.
        options.Authority = settings.Authority;
        options.Audience = settings.Audience;
        options.RequireHttpsMetadata = settings.RequireHttpsMetadata;

        // Keeps the raw bearer token out of the authentication ticket, so it cannot leak through
        // anything that serialises request state.
        options.SaveToken = false;

        // Claims keep the names the identity provider issued. Left on (the default), the inbound
        // claim-type map rewrites "roles" to the legacy
        // http://schemas.microsoft.com/ws/2008/06/identity/claims/role URI, and a RoleClaimType of
        // "roles" would then match nothing: an authenticated partner holding the right role would be
        // refused with a 403. Turning the map off keeps the token and the configuration talking about
        // the same claim names.
        options.MapInboundClaims = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = settings.Authority.TrimEnd('/'),
            ValidateAudience = true,
            ValidAudience = settings.Audience,
            RequireAudience = true,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,

            // Pinned so a caller cannot downgrade the signature algorithm or present a token of
            // another type (an ID token, say) in place of an access token.
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = [JwtConstants.HeaderType],

            ClockSkew = TimeSpan.FromSeconds(settings.ClockSkewSeconds),

            // Used by IsInRole and by the application role requirement below.
            RoleClaimType = settings.RoleClaimType,

            // The caller is an application, not a person: name it by its client id.
            NameClaimType = "azp",
        };

        options.Events = new JwtBearerEvents
        {
            OnChallenge = OnChallengeAsync,
            OnForbidden = OnForbiddenAsync,
        };
    }

    /// <summary>
    /// Replaces the framework's empty 401 body with this API's Problem Details shape. The reason the
    /// token was rejected (expired, bad signature, wrong audience) is logged by the handler but not
    /// returned, beyond the standard <c>invalid_token</c> challenge.
    /// </summary>
    private static Task OnChallengeAsync(JwtBearerChallengeContext context)
    {
        context.HandleResponse();

        var response = context.Response;
        if (response.HasStarted)
        {
            return Task.CompletedTask;
        }

        response.StatusCode = StatusCodes.Status401Unauthorized;
        response.Headers.WWWAuthenticate = string.IsNullOrEmpty(context.AuthenticateFailure?.Message)
            ? "Bearer"
            : "Bearer error=\"invalid_token\"";

        return WriteProblemAsync(
            context.HttpContext,
            StatusCodes.Status401Unauthorized,
            ApiErrorCodes.Unauthorized,
            "Unauthorized",
            "A valid OAuth 2.0 bearer token is required.");
    }

    private static Task OnForbiddenAsync(ForbiddenContext context) =>
        WriteProblemAsync(
            context.HttpContext,
            StatusCodes.Status403Forbidden,
            ApiErrorCodes.InsufficientPermissions,
            "Forbidden",
            "The access token does not carry the application role required for card control operations.");

    private static Task WriteProblemAsync(
        HttpContext httpContext,
        int statusCode,
        string code,
        string title,
        string detail) =>
        ApiProblemDetails.WriteAsync(
            httpContext,
            ApiProblemDetails.Create(statusCode, code, title, detail, httpContext));
}

/// <summary>Requires the configured application role on the caller's access token.</summary>
public sealed class ApplicationRoleRequirement : IAuthorizationRequirement;

/// <summary>
/// Checks the application role against configuration at request time.
/// </summary>
/// <remarks>
/// A deliberate alternative to <c>RequireRole</c>: the role name and the claim type that carries it
/// are configuration, and reading them when the policy is registered would freeze them before
/// configuration is complete. It also states plainly which claim grants access, which matters when
/// the provider's claim naming is the subtle part.
/// </remarks>
public sealed class ApplicationRoleAuthorizationHandler : AuthorizationHandler<ApplicationRoleRequirement>
{
    private readonly IOptionsMonitor<PartnerAuthenticationOptions> _options;
    private readonly ILogger<ApplicationRoleAuthorizationHandler> _logger;

    public ApplicationRoleAuthorizationHandler(
        IOptionsMonitor<PartnerAuthenticationOptions> options,
        ILogger<ApplicationRoleAuthorizationHandler> logger)
    {
        _options = options;
        _logger = logger;
    }

    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ApplicationRoleRequirement requirement)
    {
        var settings = _options.CurrentValue;

        var hasRole = context.User.Claims.Any(claim =>
            string.Equals(claim.Type, settings.RoleClaimType, StringComparison.Ordinal) &&
            string.Equals(claim.Value, settings.RequiredRole, StringComparison.Ordinal));

        if (hasRole)
        {
            context.Succeed(requirement);
        }
        else
        {
            _logger.LogWarning(
                "Refused {ClientId}: the access token does not carry the {RequiredRole} application role",
                context.User.Identity?.Name ?? "unknown client", settings.RequiredRole);
        }

        return Task.CompletedTask;
    }
}
