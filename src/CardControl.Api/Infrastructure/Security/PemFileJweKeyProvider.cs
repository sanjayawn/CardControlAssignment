using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using CardControl.Api.Configuration;
using CardControl.Api.Contracts;
using Microsoft.Extensions.Options;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// Loads the bank's private key once from a PKCS#8 PEM file on disk and hands out a fresh
/// <see cref="RSA"/> instance per decryption.
/// </summary>
/// <remarks>
/// <para>
/// A fresh instance per call is deliberate: <see cref="RSA"/> implementations are not documented as
/// thread-safe, and importing an already-parsed key is cheap compared with serialising every request
/// behind a lock.
/// </para>
/// <para>
/// In production the key would live in a key vault or HSM and this provider would be replaced rather
/// than extended - which is why <see cref="IJweKeyProvider"/> exists as a seam.
/// </para>
/// </remarks>
public sealed class PemFileJweKeyProvider : IJweKeyProvider, IDisposable
{
    private readonly string _keyId;
    private readonly int _keySizeBits;
    private byte[]? _pkcs8PrivateKey;

    public PemFileJweKeyProvider(
        IOptions<JweOptions> options,
        IHostEnvironment environment,
        ILogger<PemFileJweKeyProvider> logger)
    {
        var settings = options.Value;
        _keyId = settings.KeyId;

        var path = Path.IsPathRooted(settings.PrivateKeyPath)
            ? settings.PrivateKeyPath
            : Path.GetFullPath(Path.Combine(environment.ContentRootPath, settings.PrivateKeyPath));

        if (!File.Exists(path))
        {
            throw new InvalidOperationException(
                $"The JWE private key was not found at '{path}'. Generate the development key pair with " +
                "'dotnet run starter/tools/jwe-tool.cs -- keygen' or point Jwe:PrivateKeyPath at the key.");
        }

        using var rsa = RSA.Create();
        ImportFromPemFile(rsa, path);

        if (rsa.KeySize < settings.MinimumKeySizeBits)
        {
            throw new InvalidOperationException(
                $"The JWE private key is {rsa.KeySize} bits; at least {settings.MinimumKeySizeBits} bits are required.");
        }

        _keySizeBits = rsa.KeySize;
        _pkcs8PrivateKey = rsa.ExportPkcs8PrivateKey();

        // The key id and size are safe to log; the key material itself never is.
        logger.LogInformation(
            "Loaded JWE decryption key {KeyId} ({KeySizeBits}-bit RSA) from {KeyPath}",
            _keyId, _keySizeBits, path);
    }

    public RSA CreateDecryptionKey(string keyId)
    {
        if (!string.Equals(keyId, _keyId, StringComparison.Ordinal))
        {
            throw CardControlException.UnknownEncryptionKey();
        }

        var pkcs8 = _pkcs8PrivateKey ?? throw new ObjectDisposedException(nameof(PemFileJweKeyProvider));

        var rsa = RSA.Create();
        try
        {
            rsa.ImportPkcs8PrivateKey(pkcs8, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (_pkcs8PrivateKey is null)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_pkcs8PrivateKey);
        _pkcs8PrivateKey = null;
    }

    /// <summary>
    /// Reads the PEM as bytes and wipes every intermediate copy. <see cref="File.ReadAllText(string)"/>
    /// would leave the private key in an immutable string we cannot clear.
    /// </summary>
    private static void ImportFromPemFile(RSA rsa, string path)
    {
        var bytes = File.ReadAllBytes(path);
        var chars = ArrayPool<char>.Shared.Rent(Encoding.UTF8.GetMaxCharCount(bytes.Length));
        try
        {
            var count = Encoding.UTF8.GetChars(bytes, chars);
            rsa.ImportFromPem(chars.AsSpan(0, count));
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException($"The JWE private key at '{path}' is not a valid PEM-encoded RSA key.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            ArrayPool<char>.Shared.Return(chars, clearArray: true);
        }
    }
}
