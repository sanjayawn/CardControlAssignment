using CardControl.Api.Configuration;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.Extensions.Options;
using Microsoft.OpenApi;

namespace CardControl.Api.Infrastructure.OpenApi;

/// <summary>
/// Describes the API and its OAuth 2.0 bearer requirement in the generated OpenAPI document, so the
/// document is usable as partner-facing documentation rather than just a route listing.
/// </summary>
public sealed class CardControlDocumentTransformer : IOpenApiDocumentTransformer
{
    private const string SecuritySchemeName = "bearerAuth";

    private readonly PartnerAuthenticationOptions _authentication;

    public CardControlDocumentTransformer(IOptions<PartnerAuthenticationOptions> authentication) =>
        _authentication = authentication.Value;

    public Task TransformAsync(
        OpenApiDocument document,
        OpenApiDocumentTransformerContext context,
        CancellationToken cancellationToken)
    {
        document.Info = new OpenApiInfo
        {
            Title = "Partner Card Control API",
            Version = "v1",
            Description =
                "Lets an authorised partner platform lock and unlock corporate cards.\n\n" +
                "- Authenticate with an OAuth 2.0 client-credentials access token from the bank's " +
                $"authorisation server ({_authentication.Authority}), issued for audience " +
                $"`{_authentication.Audience}`. The token must carry the `{_authentication.RequiredRole}` " +
                "application role.\n" +
                "- Send the card number as a compact JWE (`alg: RSA-OAEP-256`, `enc: A256GCM`) encrypted " +
                "with the bank's public key. A plaintext card number is never accepted.\n" +
                "- Send the person who started the action in the `X-Initiating-User` header; it is " +
                "recorded in the card platform's audit trail.\n" +
                "- Errors are RFC 9457 Problem Details with a machine-readable `code` member.",
        };

        document.Components ??= new OpenApiComponents();
        document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
        document.Components.SecuritySchemes[SecuritySchemeName] = new OpenApiSecurityScheme
        {
            Type = SecuritySchemeType.Http,
            Scheme = "bearer",
            BearerFormat = "JWT",
            Description =
                $"OAuth 2.0 client-credentials access token for audience '{_authentication.Audience}', " +
                $"carrying the '{_authentication.RequiredRole}' application role.",
        };

        document.Security ??= [];
        document.Security.Add(new OpenApiSecurityRequirement
        {
            [new OpenApiSecuritySchemeReference(SecuritySchemeName, document)] = [],
        });

        return Task.CompletedTask;
    }
}
