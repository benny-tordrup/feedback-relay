using System.Security.Cryptography;
using BennyTordrup.FeedbackRelay.Security;

namespace BennyTordrup.FeedbackRelay.Abstractions;

public sealed class PqcOutboxKeyRing : IDisposable
{
    private readonly Lock _syncRoot = new();
    private readonly IMLKem768Provider _mlKem;
    private readonly byte[] _mlKemPublicKey;
    private readonly byte[] _x25519PrivateKey;
    private readonly byte[] _x25519PublicKey;
    private bool _disposed;

    public PqcOutboxKeyRing(IMLKem768Provider mlKem, byte[] x25519PrivateKey)
    {
        ArgumentNullException.ThrowIfNull(mlKem);
        ArgumentNullException.ThrowIfNull(x25519PrivateKey);

        var clonedPrivateKey = (byte[])x25519PrivateKey.Clone();
        try
        {
            _x25519PublicKey = CrossPlatformHybridEncryptor.DeriveX25519PublicKey(clonedPrivateKey);
            _mlKemPublicKey = mlKem.ExportEncapsulationKey();
            _mlKem = mlKem;
            _x25519PrivateKey = clonedPrivateKey;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(clonedPrivateKey);
            throw;
        }
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return CrossPlatformHybridEncryptor.Encrypt(plaintext, _mlKemPublicKey, _x25519PublicKey, associatedData);
        }
    }

    public byte[] Decrypt(ReadOnlySpan<byte> envelope, ReadOnlySpan<byte> associatedData = default)
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return CrossPlatformHybridEncryptor.Decrypt(envelope, _mlKem, _x25519PrivateKey, associatedData);
        }
    }

    public void Dispose()
    {
        lock (_syncRoot)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            CryptographicOperations.ZeroMemory(_x25519PrivateKey);
            _mlKem.Dispose();
        }
    }
}

public interface IPqcOutboxKeyProvider
{
    bool IsEnabled { get; }
    ValueTask<PqcOutboxKeyRing?> GetKeyRingAsync(CancellationToken cancellationToken = default);
}
