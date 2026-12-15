using System.Security.Cryptography;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Supplies the bank's private key for a key identifier taken from a JWE protected header.
/// </summary>
public interface IJweKeyProvider
{
    /// <summary>
    /// Creates an <see cref="RSA"/> instance holding the private key named by <paramref name="keyId"/>.
    /// The caller owns and must dispose the returned instance.
    /// </summary>
    /// <exception cref="Contracts.CardControlException">
    /// <c>UnknownEncryptionKey</c> when the key identifier is not one this API holds.
    /// </exception>
    RSA CreateDecryptionKey(string keyId);
}
