using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using CardControl.Api.Contracts;
using CardControl.Tests.Support;

namespace CardControl.Tests.Integration;

/// <summary>
/// Request validation and the error contract: what the API accepts, and the shape of what it returns
/// when it says no.
/// </summary>
public sealed class RequestContractTests : IDisposable
{
    private readonly CardControlApiFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    [Theory]
    [InlineData("""{"corporateId":"CORP-1001"}""")]
    [InlineData("""{"encryptedPan":"","corporateId":"CORP-1001"}""")]
    [InlineData("""{"encryptedPan":null,"corporateId":"CORP-1001"}""")]
    [InlineData("""{"encryptedPan":"4111111111111111","corporateId":"CORP-1001"}""")]
    [InlineData("""{"encryptedPan":"one.two.three.four","corporateId":"CORP-1001"}""")]
    [InlineData("""{"encryptedPan":"one.two.three.four.five.six","corporateId":"CORP-1001"}""")]
    public async Task A_plaintext_or_malformed_encrypted_pan_is_rejected_before_any_work(string body)
    {
        var problem = await AssertBadRequest(body);

        Assert.Equal(ApiErrorCodes.InvalidRequest, problem.GetProperty("code").GetString());
        Assert.True(problem.TryGetProperty("errors", out var errors));
        Assert.True(errors.TryGetProperty("encryptedPan", out _));

        // Rejected by model validation, so nothing downstream was touched.
        Assert.Empty(_factory.Downstream.Requests);
    }

    [Fact]
    public async Task A_validation_error_never_echoes_the_submitted_value()
    {
        var problem = await AssertBadRequest(
            """{"encryptedPan":"4111111111111111","corporateId":"CORP-1001"}""");

        Assert.DoesNotContain(TestCards.ActivePan, problem.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"encryptedPan":"PLACEHOLDER"}""")]
    [InlineData("""{"encryptedPan":"PLACEHOLDER","corporateId":""}""")]
    [InlineData("""{"encryptedPan":"PLACEHOLDER","corporateId":"  "}""")]
    [InlineData("""{"encryptedPan":"PLACEHOLDER","corporateId":"CORP 1001"}""")]
    [InlineData("""{"encryptedPan":"PLACEHOLDER","corporateId":"../CORP-1001"}""")]
    public async Task A_missing_or_malformed_corporate_id_is_rejected(string template)
    {
        var problem = await AssertBadRequest(template.Replace("PLACEHOLDER", _factory.EncryptPan(TestCards.ActivePan)));

        Assert.True(problem.GetProperty("errors").TryGetProperty("corporateId", out _));
    }

    [Fact]
    public async Task A_body_that_is_not_json_is_rejected()
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.PostAsync(
            "/api/v1/cards/lock",
            new StringContent("{ not json", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Exception", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_missing_initiating_user_header_is_rejected()
    {
        using var client = _factory.CreateAuthorisedClient(initiatingUser: "");

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", ValidBody());
        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(ApiErrorCodes.InvalidRequest, problem.GetProperty("code").GetString());
        Assert.True(problem.GetProperty("errors").TryGetProperty("X-Initiating-User", out _));
        Assert.Empty(_factory.Downstream.Requests);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("\t")]
    public async Task A_blank_initiating_user_header_is_rejected(string initiatingUser)
    {
        using var client = _factory.CreateAuthorisedClient(initiatingUser: initiatingUser);

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", ValidBody());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task An_over_long_initiating_user_header_is_rejected()
    {
        using var client = _factory.CreateAuthorisedClient(initiatingUser: new string('u', 129));

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", ValidBody());

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Every_problem_response_carries_a_code_and_a_trace_id()
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", new
        {
            encryptedPan = _factory.EncryptPan(TestCards.UnentitledPan),
            corporateId = "CORP-3003",
        });

        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(ApiErrorCodes.CorporateNotEntitled, problem.GetProperty("code").GetString());
        Assert.False(string.IsNullOrWhiteSpace(problem.GetProperty("traceId").GetString()));
        Assert.Equal("/api/v1/cards/lock", problem.GetProperty("instance").GetString());
        Assert.StartsWith(
            "https://problems.cardcontrol.example/",
            problem.GetProperty("type").GetString(),
            StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("MalformedEncryptedPan", 1)]
    [InlineData("UnsupportedEncryption", 2)]
    [InlineData("UnknownEncryptionKey", 3)]
    [InlineData("EncryptedPanDecryptionFailed", 4)]
    public async Task Each_kind_of_bad_encrypted_pan_gets_its_own_code(string expectedCode, int variant)
    {
        var valid = _factory.EncryptPan(TestCards.ActivePan);
        var encryptedPan = variant switch
        {
            1 => TestJwe.WithProtectedHeader(valid, "not json"),
            2 => TestJwe.WithProtectedHeader(valid, """{"alg":"RSA1_5","enc":"A256GCM","kid":"bank-dev-1"}"""),
            3 => _factory.EncryptPan(TestCards.ActivePan, keyId: "bank-dev-9"),
            _ => TestJwe.TamperSegment(valid, 3),
        };

        using var client = _factory.CreateAuthorisedClient();
        var response = await client.PostAsJsonAsync(
            "/api/v1/cards/lock",
            new { encryptedPan, corporateId = "CORP-1001" });

        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(expectedCode, problem.GetProperty("code").GetString());
        Assert.Empty(_factory.Downstream.Requests);
    }

    [Fact]
    public async Task An_unknown_route_returns_the_same_problem_shape()
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.GetAsync("/api/v1/cards/does-not-exist");
        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(ApiErrorCodes.ResourceNotFound, problem.GetProperty("code").GetString());
    }

    [Fact]
    public async Task The_wrong_http_method_returns_the_same_problem_shape()
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.GetAsync("/api/v1/cards/lock");
        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(HttpStatusCode.MethodNotAllowed, response.StatusCode);
        Assert.Equal(ApiErrorCodes.MethodNotAllowed, problem.GetProperty("code").GetString());
    }

    [Fact]
    public async Task An_unsupported_content_type_returns_the_same_problem_shape()
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.PostAsync(
            "/api/v1/cards/lock",
            new StringContent("encryptedPan=x", Encoding.UTF8, "application/x-www-form-urlencoded"));
        var problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
        Assert.Equal(ApiErrorCodes.UnsupportedMediaType, problem.GetProperty("code").GetString());
    }

    private async Task<JsonElement> AssertBadRequest(string body)
    {
        using var client = _factory.CreateAuthorisedClient();

        var response = await client.PostAsync(
            "/api/v1/cards/lock",
            new StringContent(body, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);

        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement;
    }

    private object ValidBody() => new
    {
        encryptedPan = _factory.EncryptPan(TestCards.ActivePan),
        corporateId = "CORP-1001",
    };
}
