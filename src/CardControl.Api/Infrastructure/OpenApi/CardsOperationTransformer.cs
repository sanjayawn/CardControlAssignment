using System.Text.Json.Nodes;
using CardControl.Api.Controllers;
using Microsoft.AspNetCore.OpenApi;
using Microsoft.OpenApi;

namespace CardControl.Api.Infrastructure.OpenApi;

/// <summary>
/// Fills in the parts of the card operations' documentation that cannot come from XML comments:
/// the audit header's description and worked request and response examples.
/// </summary>
public sealed class CardsOperationTransformer : IOpenApiOperationTransformer
{
    private const string ExampleJwe =
        "eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiYmFuay1kZXYtMSJ9" +
        ".<encrypted-key>.<iv>.<ciphertext>.<tag>";

    public Task TransformAsync(
        OpenApiOperation operation,
        OpenApiOperationTransformerContext context,
        CancellationToken cancellationToken)
    {
        if (!context.Description.ActionDescriptor.RouteValues.TryGetValue("controller", out var controller) ||
            controller != "Cards")
        {
            return Task.CompletedTask;
        }

        var isLock = context.Description.RelativePath?.EndsWith("lock", StringComparison.OrdinalIgnoreCase) == true;

        DescribeInitiatingUserHeader(operation);
        DescribeRequestBody(operation);
        AddSuccessExample(operation, isLock);

        AddProblemExample(operation, "403", "CorporateNotEntitled", StatusCodes.Status403Forbidden,
            "This client is not entitled to manage cards for corporate 'CORP-3003'.");
        AddProblemExample(operation, "404", "CardNotFound", StatusCodes.Status404NotFound,
            "No card matching the supplied card number was found for the requested corporate.");
        AddProblemExample(operation, "409", isLock ? "CardAlreadyLocked" : "CardNotLocked",
            StatusCodes.Status409Conflict,
            isLock ? "The card is already locked." : "The card is not locked.");
        AddProblemExample(operation, "422", "CardCancelled", StatusCodes.Status422UnprocessableEntity,
            "The card is cancelled; its lock status cannot be changed.");

        return Task.CompletedTask;
    }

    private static void DescribeInitiatingUserHeader(OpenApiOperation operation)
    {
        var header = operation.Parameters?
            .OfType<OpenApiParameter>()
            .FirstOrDefault(parameter => parameter.Name == CardsController.InitiatingUserHeader);

        if (header is null)
        {
            return;
        }

        header.Description =
            "The person inside the partner platform who started the action. Recorded against the " +
            "operation in the card platform's audit trail, which answers who locked or unlocked a card " +
            "and when. Required.";
        header.Example = JsonValue.Create("jane.smith@acme.example");
    }

    private static void DescribeRequestBody(OpenApiOperation operation)
    {
        if (operation.RequestBody is not OpenApiRequestBody requestBody)
        {
            return;
        }

        requestBody.Description = "The encrypted card number and the corporate the card belongs to.";

        SetExample(requestBody.Content, new JsonObject
        {
            ["encryptedPan"] = ExampleJwe,
            ["corporateId"] = "CORP-1001",
        });
    }

    private static void AddSuccessExample(OpenApiOperation operation, bool isLock)
    {
        if (operation.Responses?.TryGetValue("200", out var success) != true)
        {
            return;
        }

        SetExample((success as OpenApiResponse)?.Content, new JsonObject
        {
            ["operation"] = isLock ? "Lock" : "Unlock",
            ["cardToken"] = "ctok_8f3a1c2e9b7d4a01",
            ["corporateId"] = "CORP-1001",
            ["cardholderName"] = "Aroha Ngata",
            ["maskedPan"] = "411111******1111",
            ["status"] = isLock ? "Locked" : "Active",
            ["updatedAt"] = "2026-11-21T10:13:42.356+00:00",
            ["initiatingUser"] = "jane.smith@acme.example",
        });
    }

    private static void AddProblemExample(
        OpenApiOperation operation,
        string statusKey,
        string code,
        int status,
        string detail)
    {
        if (operation.Responses?.TryGetValue(statusKey, out var response) != true)
        {
            return;
        }

        SetExample((response as OpenApiResponse)?.Content, new JsonObject
        {
            ["type"] = "https://problems.cardcontrol.example/" + code,
            ["title"] = code,
            ["status"] = status,
            ["detail"] = detail,
            ["instance"] = "/api/v1/cards/lock",
            ["code"] = code,
            ["traceId"] = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        });
    }

    private static void SetExample(IDictionary<string, OpenApiMediaType>? content, JsonNode example)
    {
        if (content is null)
        {
            return;
        }

        foreach (var mediaType in content.Values)
        {
            mediaType.Example = example.DeepClone();
        }
    }
}
