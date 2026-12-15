using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

namespace CardControl.Api.Middleware;

/// <summary>
/// Builds and writes the single error shape this API returns: RFC 9457 Problem Details with a
/// machine-readable <c>code</c> member and a correlation id.
/// </summary>
/// <remarks>
/// Every error path - model validation, the authentication events, the global exception handler and
/// the framework's own status-code responses - goes through here, so there is one place that decides
/// what an error looks like and one guarantee that it is served as <c>application/problem+json</c>.
/// </remarks>
public static class ApiProblemDetails
{
    /// <summary>
    /// Namespace for problem types. A placeholder for this exercise; in production it would resolve to
    /// the partner-facing error documentation.
    /// </summary>
    public const string TypeUriPrefix = "https://problems.cardcontrol.example/";

    /// <summary>Name of the machine-readable error code member, matching the bank's stubs.</summary>
    public const string CodeMember = "code";

    public const string ContentType = "application/problem+json";

    private static readonly JsonSerializerOptions FallbackSerializerOptions = new(JsonSerializerDefaults.Web);

    public static ProblemDetails Create(
        int statusCode,
        string code,
        string title,
        string? detail,
        HttpContext httpContext)
    {
        var problemDetails = new ProblemDetails
        {
            Status = statusCode,
            Title = title,
            Detail = detail,
            Type = TypeUriPrefix + ToKebabCase(code),
            Instance = httpContext.Request.Path.Value,
        };

        problemDetails.Extensions[CodeMember] = code;
        problemDetails.Extensions["traceId"] = Activity.Current?.Id ?? httpContext.TraceIdentifier;
        return problemDetails;
    }

    /// <summary>
    /// Writes the problem to the response. Uses <see cref="IProblemDetailsService"/> so that content
    /// negotiation and the shared customisation apply, with a direct write as a last resort.
    /// </summary>
    public static async Task WriteAsync(HttpContext httpContext, ProblemDetails problemDetails)
    {
        if (httpContext.Response.HasStarted)
        {
            return;
        }

        httpContext.Response.StatusCode =
            problemDetails.Status ?? StatusCodes.Status500InternalServerError;

        var problemDetailsService = httpContext.RequestServices.GetService<IProblemDetailsService>();
        if (problemDetailsService is not null &&
            await problemDetailsService.TryWriteAsync(new ProblemDetailsContext
            {
                HttpContext = httpContext,
                ProblemDetails = problemDetails,
                AdditionalMetadata = httpContext.GetEndpoint()?.Metadata,
            }))
        {
            return;
        }

        httpContext.Response.ContentType = ContentType;
        await httpContext.Response.WriteAsync(
            JsonSerializer.Serialize(problemDetails, FallbackSerializerOptions));
    }

    private static string ToKebabCase(string value)
    {
        var builder = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var character = value[i];
            if (char.IsUpper(character))
            {
                if (i > 0)
                {
                    builder.Append('-');
                }

                builder.Append(char.ToLowerInvariant(character));
            }
            else
            {
                builder.Append(character);
            }
        }

        return builder.ToString();
    }
}

/// <summary>
/// An <see cref="IActionResult"/> that writes a Problem Details response through
/// <see cref="ApiProblemDetails.WriteAsync"/>.
/// </summary>
/// <remarks>
/// MVC's own <c>ObjectResult</c> negotiates its way back to <c>application/json</c> for a
/// <see cref="ProblemDetails"/> body, which would make validation failures the one error response with
/// a different media type. Writing it directly keeps the contract uniform.
/// </remarks>
public sealed class ProblemDetailsResult : IActionResult
{
    private readonly ProblemDetails _problemDetails;

    public ProblemDetailsResult(ProblemDetails problemDetails) => _problemDetails = problemDetails;

    public Task ExecuteResultAsync(ActionContext context) =>
        ApiProblemDetails.WriteAsync(context.HttpContext, _problemDetails);
}
