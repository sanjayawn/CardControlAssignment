namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Structural checks on a decrypted PAN. Deliberately format-only: the tokenisation service is the
/// authority on whether a card number is valid (it also applies the Luhn check).
/// </summary>
public static class PanFormat
{
    public const int MinDigits = 12;
    public const int MaxDigits = 19;

    /// <summary>
    /// True when the payload is 12-19 ASCII digits. Checked before the PAN leaves this process so that
    /// obviously wrong payloads (for example a JWE that decrypted to arbitrary bytes) never reach a
    /// downstream service.
    /// </summary>
    public static bool IsWellFormed(ReadOnlySpan<byte> utf8Pan)
    {
        if (utf8Pan.Length is < MinDigits or > MaxDigits)
        {
            return false;
        }

        foreach (var b in utf8Pan)
        {
            if (b is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        return true;
    }
}
