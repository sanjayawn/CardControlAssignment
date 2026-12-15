using System.ComponentModel.DataAnnotations;
using CardControl.Api.Contracts.Requests;
using CardControl.Api.Contracts.Responses;
using CardControl.Api.Infrastructure.Clients;
using CardControl.Api.Infrastructure.Security;
using CardControl.Api.Services;
using CardControl.Api.Services.Interfaces;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CardControl.Api.Controllers;

/// <summary>
/// Card control operations for the partner platform. Every operation requires an access token
/// carrying the <c>CardControl.Write</c> application role.
/// </summary>
[ApiController]
[Route("api/v1/cards")]
[Authorize(Policy = PartnerAuthenticationExtensions.CardControlWritePolicy)]
[Produces("application/json")]
[Consumes("application/json")]
[ProducesResponseType(StatusCodes.Status400BadRequest, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status401Unauthorized, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status403Forbidden, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status404NotFound, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status409Conflict, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status422UnprocessableEntity, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status502BadGateway, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status503ServiceUnavailable, Type = typeof(ProblemDetails))]
[ProducesResponseType(StatusCodes.Status504GatewayTimeout, Type = typeof(ProblemDetails))]
public sealed class CardsController : ControllerBase
{
    /// <summary>Header carrying the person inside the partner platform who started the action.</summary>
    public const string InitiatingUserHeader = "X-Initiating-User";

    private const string InitiatingUserPattern = @"^(?!\s*$)[^\p{C}]+$";

    private readonly ICardControlService _cardControl;

    public CardsController(ICardControlService cardControl) => _cardControl = cardControl;

    /// <summary>Locks a card so that it declines further authorisations.</summary>
    /// <remarks>
    /// The card is identified by its encrypted PAN. The request is refused unless the partner is
    /// entitled to <c>corporateId</c> and the card really belongs to that corporate.
    /// </remarks>
    /// <param name="request">The encrypted PAN and the corporate the card belongs to.</param>
    /// <param name="initiatingUser">
    /// Value of the <c>X-Initiating-User</c> header: the person who started the action. Recorded in
    /// the card platform's audit trail.
    /// </param>
    /// <param name="cancellationToken">Cancelled if the caller abandons the request.</param>
    /// <response code="200">The card was locked.</response>
    /// <response code="409">The card is already locked.</response>
    /// <response code="422">The card is cancelled, so its lock state cannot change.</response>
    [HttpPost("lock")]
    [ProducesResponseType(StatusCodes.Status200OK, Type = typeof(CardControlResponse))]
    public Task<CardControlResponse> LockAsync(
        [FromBody] CardControlRequest request,
        [FromHeader(Name = InitiatingUserHeader)]
        [Required(AllowEmptyStrings = false, ErrorMessage = "The 'X-Initiating-User' header is required.")]
        [StringLength(128, MinimumLength = 1, ErrorMessage = "The 'X-Initiating-User' header must be 1 to 128 characters.")]
        [RegularExpression(InitiatingUserPattern, ErrorMessage = "The 'X-Initiating-User' header must not be blank or contain control characters.")]
        string initiatingUser,
        CancellationToken cancellationToken) =>
        ExecuteAsync(CardOperation.Lock, request, initiatingUser, cancellationToken);

    /// <summary>Unlocks a locked card, returning it to active use.</summary>
    /// <remarks>
    /// The card is identified by its encrypted PAN. The request is refused unless the partner is
    /// entitled to <c>corporateId</c> and the card really belongs to that corporate.
    /// </remarks>
    /// <param name="request">The encrypted PAN and the corporate the card belongs to.</param>
    /// <param name="initiatingUser">
    /// Value of the <c>X-Initiating-User</c> header: the person who started the action. Recorded in
    /// the card platform's audit trail.
    /// </param>
    /// <param name="cancellationToken">Cancelled if the caller abandons the request.</param>
    /// <response code="200">The card was unlocked.</response>
    /// <response code="409">The card is not locked.</response>
    /// <response code="422">The card is cancelled, so its lock state cannot change.</response>
    [HttpPost("unlock")]
    [ProducesResponseType(StatusCodes.Status200OK, Type = typeof(CardControlResponse))]
    public Task<CardControlResponse> UnlockAsync(
        [FromBody] CardControlRequest request,
        [FromHeader(Name = InitiatingUserHeader)]
        [Required(AllowEmptyStrings = false, ErrorMessage = "The 'X-Initiating-User' header is required.")]
        [StringLength(128, MinimumLength = 1, ErrorMessage = "The 'X-Initiating-User' header must be 1 to 128 characters.")]
        [RegularExpression(InitiatingUserPattern, ErrorMessage = "The 'X-Initiating-User' header must not be blank or contain control characters.")]
        string initiatingUser,
        CancellationToken cancellationToken) =>
        ExecuteAsync(CardOperation.Unlock, request, initiatingUser, cancellationToken);

    private async Task<CardControlResponse> ExecuteAsync(
        CardOperation operation,
        CardControlRequest request,
        string initiatingUser,
        CancellationToken cancellationToken)
    {
        // Model validation has already rejected missing or malformed values by the time we get here.
        var user = initiatingUser.Trim();

        var card = await _cardControl.ExecuteAsync(
            new CardControlCommand(operation, request.EncryptedPan!, request.CorporateId!, user),
            cancellationToken);

        return ToResponse(operation, card, user);
    }

    private static CardControlResponse ToResponse(CardOperation operation, CardDetails card, string initiatingUser) =>
        new(
            operation.ToString(),
            card.CardToken,
            card.CorporateId,
            card.CardholderName,
            card.MaskedPan,
            card.Status,
            card.UpdatedAt,
            initiatingUser);
}
