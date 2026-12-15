namespace CardControl.Api.Services;

/// <summary>The card control operations this API exposes.</summary>
public enum CardOperation
{
    /// <summary>Lock the card so it declines further authorisations.</summary>
    Lock,

    /// <summary>Return a locked card to active use.</summary>
    Unlock,
}
