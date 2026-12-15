using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using CardControl.Api.Contracts;
using CardControl.Tests.Support;
using Microsoft.IdentityModel.Tokens;

namespace CardControl.Tests.Integration;

/// <summary>
/// Token validation end to end through the real JWT bearer handler: signature, issuer, audience,
/// lifetime, token type and the application role.
/// </summary>
public sealed class AuthenticationTests : IDisposable
{
    private readonly CardControlApiFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    [Fact]
    public async Task A_valid_token_with_the_required_role_is_accepted()
    {
        var response = await Post(_factory.Tokens.IssueValid());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_request_with_no_token_is_rejected()
    {
        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Initiating-User", "jane.smith@acme.example");

        var response = await client.PostAsJsonAsync("/api/v1/cards/lock", Body());

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        await AssertProblem(response, ApiErrorCodes.Unauthorized);
        Assert.Contains("Bearer", response.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-token")]
    [InlineData("header.payload.signature")]
    public async Task A_token_that_is_not_a_valid_jwt_is_rejected(string token)
    {
        var response = await Post(token);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_expired_token_is_rejected()
    {
        var response = await Post(_factory.Tokens.Issue(lifetime: TimeSpan.FromMinutes(-10)));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        await AssertProblem(response, ApiErrorCodes.Unauthorized);
    }

    [Fact]
    public async Task A_token_for_another_audience_is_rejected()
    {
        var response = await Post(_factory.Tokens.Issue(audience: "api://other-api"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_token_from_another_issuer_is_rejected()
    {
        var response = await Post(_factory.Tokens.Issue(issuer: "https://attacker.example"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_token_signed_with_an_unknown_key_is_rejected()
    {
        using var attackerKey = RSA.Create(2048);
        var signingKey = new RsaSecurityKey(attackerKey) { KeyId = "test-signing-key" };

        var response = await Post(_factory.Tokens.Issue(signingKey: signingKey));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_unsigned_token_is_rejected()
    {
        // alg: none with an empty signature, the classic downgrade attempt.
        const string unsigned =
            "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0" +
            ".eyJpc3MiOiJodHRwczovL3Rlc3QtaWRwLmV4YW1wbGUiLCJhdWQiOiJhcGk6Ly9jYXJkLWNvbnRyb2wiLCJyb2xlcyI6WyJDYXJkQ29udHJvbC5Xcml0ZSJdLCJleHAiOjQwNzA5MDg4MDB9" +
            ".";

        var response = await Post(unsigned);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    public static TheoryData<string[]> RolesThatDoNotGrantAccess()
    {
        var data = new TheoryData<string[]>();
        data.Add(Array.Empty<string>());          // no roles claim, as for the partner-readonly client
        data.Add(new[] { "SomeOther.Role" });
        data.Add(new[] { "cardcontrol.write" });  // roles are matched exactly
        return data;
    }

    [Theory]
    [MemberData(nameof(RolesThatDoNotGrantAccess))]
    public async Task An_authenticated_client_without_the_required_role_is_refused(string[] roles)
    {
        var response = await Post(_factory.Tokens.Issue(roles: roles));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        await AssertProblem(response, ApiErrorCodes.InsufficientPermissions);
    }

    [Fact]
    public async Task A_token_carrying_the_required_role_among_others_is_accepted()
    {
        var response = await Post(_factory.Tokens.Issue(roles: ["Other.Role", "CardControl.Write"]));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task The_health_endpoint_stays_anonymous()
    {
        using var client = _factory.CreateClient();

        var response = await client.GetAsync("/healthz");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task No_downstream_call_is_made_for_a_request_that_fails_authorisation()
    {
        await Post(_factory.Tokens.Issue(roles: []));

        Assert.Empty(_factory.Downstream.Requests);
    }

    private async Task<HttpResponseMessage> Post(string accessToken)
    {
        using var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Initiating-User", "jane.smith@acme.example");

        if (accessToken.Length > 0)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        }

        return await client.PostAsJsonAsync("/api/v1/cards/lock", Body());
    }

    private object Body() => new
    {
        encryptedPan = _factory.EncryptPan(TestCards.ActivePan),
        corporateId = "CORP-1001",
    };

    private static async Task AssertProblem(HttpResponseMessage response, string expectedCode)
    {
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);

        var problem = await response.Content.ReadFromJsonAsync<Dictionary<string, object>>();

        Assert.Equal(expectedCode, problem!["code"].ToString());
    }
}
