using System.Buffers;

namespace CardControl.Api.Infrastructure.Security;

/// <summary>
/// An <see cref="IBufferWriter{T}"/> over a pooled array that is zeroed when returned to the pool.
/// Used to build request bodies that contain a PAN without leaving copies behind.
/// </summary>
public sealed class ScratchBufferWriter : IBufferWriter<byte>, IDisposable
{
    private byte[]? _buffer;
    private int _written;

    public ScratchBufferWriter(int initialCapacity = 256) =>
        _buffer = ArrayPool<byte>.Shared.Rent(initialCapacity);

    public ReadOnlySpan<byte> WrittenSpan => Buffer.AsSpan(0, _written);

    private byte[] Buffer => _buffer ?? throw new ObjectDisposedException(nameof(ScratchBufferWriter));

    public void Advance(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(count, Buffer.Length - _written);
        _written += count;
    }

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        EnsureCapacity(sizeHint);
        return Buffer.AsMemory(_written);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        EnsureCapacity(sizeHint);
        return Buffer.AsSpan(_written);
    }

    /// <summary>Copies the written bytes into a freshly allocated array.</summary>
    public byte[] ToArray() => WrittenSpan.ToArray();

    public void Dispose()
    {
        if (_buffer is null)
        {
            return;
        }

        ArrayPool<byte>.Shared.Return(_buffer, clearArray: true);
        _buffer = null;
        _written = 0;
    }

    private void EnsureCapacity(int sizeHint)
    {
        var required = Math.Max(sizeHint, 1);
        var buffer = Buffer;
        if (buffer.Length - _written >= required)
        {
            return;
        }

        var grown = ArrayPool<byte>.Shared.Rent(Math.Max(buffer.Length * 2, _written + required));
        buffer.AsSpan(0, _written).CopyTo(grown);
        ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        _buffer = grown;
    }
}
