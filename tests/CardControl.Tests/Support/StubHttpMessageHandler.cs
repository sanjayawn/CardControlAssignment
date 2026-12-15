using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace CardControl.Tests.Support;

/// <summary>A request as it reached the stub handler, including its body.</summary>
public sealed record RecordedRequest(HttpMethod Method, Uri Uri, string? Body)
{
    public bool Contains(string value) =>
        Uri.ToString().Contains(value, StringComparison.Ordinal) ||
        (Body?.Contains(value, StringComparison.Ordinal) ?? false);
}

/// <summary>
/// Scriptable <see cref="HttpMessageHandler"/> for the downstream clients: records every request
/// (so tests can assert what was and was not sent) and answers from a supplied function.
/// </summary>
public sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<RecordedRequest, HttpResponseMessage> _respond;

    public StubHttpMessageHandler(Func<RecordedRequest, HttpResponseMessage> respond) => _respond = respond;

    public List<RecordedRequest> Requests { get; } = [];

    /// <summary>Always answers with the given status and body.</summary>
    public static StubHttpMessageHandler Returning(HttpStatusCode statusCode, string? json = null) =>
        new(_ => Respond(statusCode, json));

    /// <summary>Fails the way a connection failure does.</summary>
    public static StubHttpMessageHandler Failing(Exception exception) => new(_ => throw exception);

    /// <summary>Fails the way <see cref="HttpClient"/> surfaces its own timeout.</summary>
    public static StubHttpMessageHandler TimingOut() =>
        Failing(new TaskCanceledException("The request timed out.", new TimeoutException()));

    public static HttpResponseMessage Respond(HttpStatusCode statusCode, string? json, string? mediaType = null)
    {
        var response = new HttpResponseMessage(statusCode);
        if (json is not null)
        {
            response.Content = new StringContent(json, Encoding.UTF8);
            response.Content.Headers.ContentType = new MediaTypeHeaderValue(
                mediaType ?? (statusCode >= HttpStatusCode.BadRequest ? "application/problem+json" : "application/json"));
        }

        return response;
    }

    public static HttpResponseMessage Problem(HttpStatusCode statusCode, string code) =>
        Respond(statusCode, $$"""{"title":"{{code}}","status":{{(int)statusCode}},"code":"{{code}}"}""");

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var body = request.Content is null
            ? null
            : await request.Content.ReadAsStringAsync(cancellationToken);

        var recorded = new RecordedRequest(request.Method, request.RequestUri!, body);
        lock (Requests)
        {
            Requests.Add(recorded);
        }

        var response = _respond(recorded);
        response.RequestMessage = request;
        return response;
    }
}
