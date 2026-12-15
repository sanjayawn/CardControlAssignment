using System.Diagnostics;
using System.Net.Http.Headers;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.OpenApi;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Middleware;
using CardControl.Api.Services.Implementations;
using CardControl.Api.Services.Interfaces;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ModelBinding;
using Microsoft.AspNetCore.Mvc.ModelBinding.Metadata;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Infrastructure;

/// <summary>
/// Composition root for the API. Grouped by concern so <c>Program.cs</c> stays readable.
/// </summary>
public static class CardControlServiceCollectionExtensions
{
    /// <summary>
    /// Binds and validates every configuration section. Validation runs at start-up, so a missing
    /// downstream URL or an empty entitlement list stops the service instead of failing per request.
    /// </summary>
    public static IServiceCollection AddCardControlOptions(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        services.AddOptions<JweOptions>()
            .Bind(configuration.GetSection(JweOptions.SectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddOptions<EntitlementOptions>()
            .Bind(configuration.GetSection(EntitlementOptions.SectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddOptions<TokenisationOptions>()
            .Bind(configuration.GetSection(TokenisationOptions.SectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddOptions<CardPlatformOptions>()
            .Bind(configuration.GetSection(CardPlatformOptions.SectionName))
            .ValidateDataAnnotations()
            .ValidateOnStart();

        return services;
    }

    /// <summary>Registers the workflow services and the JWE decryption stack.</summary>
    public static IServiceCollection AddCardControlServices(this IServiceCollection services)
    {
        services.AddSingleton<IJweKeyProvider, PemFileJweKeyProvider>();
        services.AddSingleton<IJweDecryptor, JweDecryptor>();
        services.AddSingleton<ICorporateEntitlementService, CorporateEntitlementService>();
        services.AddScoped<ICardControlService, CardControlService>();
        return services;
    }

    /// <summary>
    /// Registers the downstream HTTP clients. Typed clients over <c>IHttpClientFactory</c> so that
    /// handler lifetime, DNS refresh and per-dependency timeouts are the factory's problem, and so the
    /// tests can swap the primary handler without touching the client code.
    /// </summary>
    public static IServiceCollection AddDownstreamClients(this IServiceCollection services)
    {
        services.AddHttpClient<ITokenisationClient, TokenisationClient>(ConfigureFrom<TokenisationOptions>);
        services.AddHttpClient<ICardPlatformClient, CardPlatformClient>(ConfigureFrom<CardPlatformOptions>);
        return services;
    }

    /// <summary>
    /// Controllers, the single error shape, and the model-validation response. Validation failures are
    /// reported field by field, but never echo the submitted value - the body carries an encrypted PAN.
    /// </summary>
    public static IServiceCollection AddCardControlApiBehaviour(this IServiceCollection services)
    {
        services.AddProblemDetails(options => options.CustomizeProblemDetails = context =>
        {
            var problemDetails = context.ProblemDetails;
            problemDetails.Instance ??= context.HttpContext.Request.Path.Value;
            problemDetails.Extensions.TryAdd("traceId", Activity.Current?.Id ?? context.HttpContext.TraceIdentifier);

            if (!problemDetails.Extensions.ContainsKey(ApiProblemDetails.CodeMember))
            {
                problemDetails.Extensions[ApiProblemDetails.CodeMember] = DefaultCodeFor(problemDetails.Status);
            }
        });

        services.AddExceptionHandler<CardControlExceptionHandler>();

        services.AddControllers(options =>
                // Report validation errors against the JSON field names the partner sent
                // ("encryptedPan"), not the C# property names ("EncryptedPan").
                options.ModelMetadataDetailsProviders.Add(new SystemTextJsonValidationMetadataProvider()))
            .ConfigureApiBehaviorOptions(options =>
            {
                options.InvalidModelStateResponseFactory = context =>
                {
                    var problemDetails = ApiProblemDetails.Create(
                        StatusCodes.Status400BadRequest,
                        ApiErrorCodes.InvalidRequest,
                        "Bad Request",
                        "The request is not valid. See 'errors' for the fields concerned.",
                        context.HttpContext);

                    problemDetails.Extensions["errors"] = context.ModelState
                        .Where(entry => entry.Value?.Errors.Count > 0)
                        .ToDictionary(
                            entry => entry.Key,
                            entry => entry.Value!.Errors.Select(SafeMessage).ToArray(),
                            StringComparer.Ordinal);

                    return new ProblemDetailsResult(problemDetails);
                };
            });

        return services;
    }

    /// <summary>OpenAPI document describing the two endpoints and their security requirement.</summary>
    public static IServiceCollection AddCardControlOpenApi(this IServiceCollection services)
    {
        services.AddOpenApi(options =>
        {
            options.AddDocumentTransformer<CardControlDocumentTransformer>();
            options.AddOperationTransformer<CardsOperationTransformer>();
        });
        return services;
    }

    private static void ConfigureFrom<TOptions>(IServiceProvider provider, HttpClient http)
        where TOptions : DownstreamServiceOptions
    {
        var options = provider.GetRequiredService<IOptions<TOptions>>().Value;

        // A base address without a trailing slash would silently drop the last path segment.
        var baseUrl = options.BaseUrl!.AbsoluteUri.EndsWith('/')
            ? options.BaseUrl
            : new Uri(options.BaseUrl.AbsoluteUri + "/");

        http.BaseAddress = baseUrl;
        http.Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds);
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    /// <summary>
    /// Model-binding failures carry an exception rather than a message (malformed JSON, for example).
    /// Those messages can quote the offending input, so they are replaced with a generic one.
    /// </summary>
    private static string SafeMessage(ModelError error) =>
        string.IsNullOrWhiteSpace(error.ErrorMessage) || error.Exception is not null
            ? "The value supplied for this field is not valid."
            : error.ErrorMessage;

    private static string DefaultCodeFor(int? statusCode) => statusCode switch
    {
        StatusCodes.Status400BadRequest => ApiErrorCodes.InvalidRequest,
        StatusCodes.Status401Unauthorized => ApiErrorCodes.Unauthorized,
        StatusCodes.Status403Forbidden => ApiErrorCodes.InsufficientPermissions,
        StatusCodes.Status404NotFound => ApiErrorCodes.ResourceNotFound,
        StatusCodes.Status405MethodNotAllowed => ApiErrorCodes.MethodNotAllowed,
        StatusCodes.Status406NotAcceptable => ApiErrorCodes.NotAcceptable,
        StatusCodes.Status415UnsupportedMediaType => ApiErrorCodes.UnsupportedMediaType,
        StatusCodes.Status503ServiceUnavailable => ApiErrorCodes.ServiceUnavailable,
        _ => ApiErrorCodes.InternalError,
    };
}
