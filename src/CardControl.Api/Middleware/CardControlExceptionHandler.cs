using CardControl.Api.Contracts;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.WebUtilities;

namespace CardControl.Api.Middleware;

/// <summary>
/// Turns every unhandled exception into this API's Problem Details shape.
/// </summary>
/// <remarks>
/// Expected failures arrive as <see cref="CardControlException"/> and carry a caller-safe detail.
/// Anything else becomes a flat <c>InternalError</c>: the exception, its message and its stack trace
/// are written to the log and never to the response, because an unexpected exception is the most
/// likely place for a PAN or key material to surface.
/// </remarks>
public sealed class CardControlExceptionHandler : IExceptionHandler
{
    private readonly ILogger<CardControlExceptionHandler> _logger;

    public CardControlExceptionHandler(ILogger<CardControlExceptionHandler> logger) => _logger = logger;

    public async ValueTask<bool> TryHandleAsync(
        HttpContext httpContext,
        Exception exception,
        CancellationToken cancellationToken)
    {
        if (exception is OperationCanceledException && httpContext.RequestAborted.IsCancellationRequested)
        {
            _logger.LogInformation("The caller abandoned the request before it completed");
            return true;
        }

        var (statusCode, code, detail) = Describe(exception);
        Log(exception, statusCode, code);

        if (httpContext.Response.HasStarted)
        {
            // Too late to replace the body; let the server tear the response down.
            return false;
        }

        await ApiProblemDetails.WriteAsync(
            httpContext,
            ApiProblemDetails.Create(
                statusCode,
                code,
                ReasonPhrases.GetReasonPhrase(statusCode),
                detail,
                httpContext));

        return true;
    }

    private static (int StatusCode, string Code, string Detail) Describe(Exception exception) =>
        exception switch
        {
            CardControlException known => (known.StatusCode, known.Code, known.PublicDetail),
            BadHttpRequestException => (
                StatusCodes.Status400BadRequest,
                ApiErrorCodes.InvalidRequest,
                "The request could not be read."),
            _ => (
                StatusCodes.Status500InternalServerError,
                ApiErrorCodes.InternalError,
                "The request could not be completed because of an unexpected error."),
        };

    private void Log(Exception exception, int statusCode, string code)
    {
        if (exception is not CardControlException known)
        {
            _logger.LogError(exception, "Unhandled exception; returning {StatusCode} {Code}", statusCode, code);
            return;
        }

        // Downstream and infrastructure failures are already logged with context by the component that
        // detected them, so this is a single summary line rather than a second stack trace.
        if (statusCode >= StatusCodes.Status500InternalServerError)
        {
            _logger.LogWarning(
                "Returning {StatusCode} {Code} ({LogDetail})", statusCode, code, known.LogDetail ?? "no further detail");
        }
        else
        {
            _logger.LogInformation(
                "Returning {StatusCode} {Code} ({LogDetail})", statusCode, code, known.LogDetail ?? "no further detail");
        }
    }
}
