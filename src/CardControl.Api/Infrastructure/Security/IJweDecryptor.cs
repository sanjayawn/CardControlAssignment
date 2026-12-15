namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Decrypts the compact JWE the partner uses to carry a PAN.
/// </summary>
public interface IJweDecryptor
{
    /// <summary>
    /// Decrypts a compact JWE and returns its payload. Synchronous by design: this is CPU-bound
    /// cryptography with no I/O, so wrapping it in a task would add scheduling cost for nothing.
    /// </summary>
    /// <exception cref="Contracts.CardControlException">
    /// For malformed, unsupported, unknown-key or undecryptable input. The caller never learns which
    /// key-dependent step failed.
    /// </exception>
    SensitiveBuffer Decrypt(string compactJwe);
}
