using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using CardControl.Api.Contracts;

namespace CardControl.Api.Infrastructure.Clients;

/// <summary>
/// Shared plumbing for the downstream clients: JSON settings, transport failure translation and
/// best-effort reading of the bank services' Problem Details.
/// </summary>
internal static class DownstreamJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>
    /// Sends a request, translating transport-level failures into this API's error contract.
    /// A cancellation that came from the caller is propagated untouched.
    /// </summary>
    public static async Task<HttpResponseMessage> SendAsync(
        HttpClient http,
        HttpRequestMessage request,
        string serviceName,
        CancellationToken cancellationToken)
    {
        try
        {
            return await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            // HttpClient surfaces its own timeout as a cancellation with a TimeoutException inside.
            throw CardControlException.DownstreamTimeout(serviceName, ex);
        }
        catch (HttpRequestException ex)
        {
            throw CardControlException.ServiceUnavailable(serviceName, ex);
        }
    }

    public static async Task<T> ReadAsync<T>(
        HttpResponseMessage response,
        string serviceName,
        CancellationToken cancellationToken)
    {
        try
        {
            return await response.Content.ReadFromJsonAsync<T>(Options, cancellationToken).ConfigureAwait(false)
                ?? throw CardControlException.DownstreamError(serviceName, "response body was null");
        }
        catch (JsonException ex)
        {
            throw CardControlException.DownstreamError(serviceName, "response body was not valid JSON", ex);
        }
        catch (NotSupportedException ex)
        {
            throw CardControlException.DownstreamError(serviceName, "unexpected response content type", ex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw CardControlException.DownstreamTimeout(serviceName, ex);
        }
    }

    /// <summary>
    /// Reads the machine-readable <c>code</c> from an RFC 9457 error response. Returns <c>null</c>
    /// rather than throwing: a service that is already failing may not return a parseable body.
    /// </summary>
    public static async Task<string?> ReadErrorCodeAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        try
        {
            var problem = await response.Content
                .ReadFromJsonAsync<DownstreamProblem>(Options, cancellationToken)
                .ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(problem?.Code) ? null : problem.Code;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or HttpRequestException)
        {
            return null;
        }
    }

    private sealed record DownstreamProblem(string? Code, string? Title);
}
