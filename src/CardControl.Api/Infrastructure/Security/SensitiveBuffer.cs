using System.Security.Cryptography;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Owns a short-lived buffer of sensitive bytes (a decrypted PAN) and zeroes it on disposal.
/// </summary>
/// <remarks>
/// The PAN is deliberately never turned into a <see cref="string"/>: strings are immutable, so they
/// cannot be wiped and may survive in managed memory until collected. Keeping the PAN in a buffer we
/// own lets us bound its lifetime to the request.
/// </remarks>
public sealed class SensitiveBuffer : IDisposable
{
    private byte[]? _bytes;

    /// <summary>Takes ownership of <paramref name="bytes"/>; the caller must not use it afterwards.</summary>
    public SensitiveBuffer(byte[] bytes) => _bytes = bytes ?? throw new ArgumentNullException(nameof(bytes));

    public ReadOnlySpan<byte> Span => Bytes;

    public int Length => Bytes.Length;

    private byte[] Bytes => _bytes ?? throw new ObjectDisposedException(nameof(SensitiveBuffer));

    public void Dispose()
    {
        if (_bytes is null)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_bytes);
        _bytes = null;
    }
}
