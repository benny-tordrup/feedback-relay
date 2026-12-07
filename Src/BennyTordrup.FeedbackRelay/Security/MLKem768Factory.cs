using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace BennyTordrup.FeedbackRelay.Security;

/// <summary>
/// Uses native .NET 10 <see cref="MLKem"/> (Windows CNG / OpenSSL 3.5+) when supported by the host OS,
/// and automatically falls back to BouncyCastle managed ML-KEM-768 on Linux hosts with OpenSSL &lt; 3.5,
/// macOS, Android, and iOS.
/// </summary>
public static class MLKem768Factory
{
    public const int PrivateSeedSizeBytes = 64;

    public static IMLKem768Provider CreateNew() =>
        MLKem.IsSupported ? new NativeMLKem768Provider() : new ManagedMLKem768Provider();

    public static IMLKem768Provider FromEncapsulationKey(ReadOnlySpan<byte> publicKey) =>
        MLKem.IsSupported
            ? new NativeMLKem768Provider(publicKey)
            : new ManagedMLKem768Provider(publicKey);

    public static IMLKem768Provider FromPrivateSeed(ReadOnlySpan<byte> privateSeed) =>
        MLKem.IsSupported
            ? NativeMLKem768Provider.FromPrivateSeed(privateSeed)
            : ManagedMLKem768Provider.FromPrivateSeed(privateSeed);
}

internal sealed class NativeMLKem768Provider : IMLKem768Provider
{
    private readonly Lock _syncRoot = new();
    private readonly MLKem _mlKem;
    private bool _disposed;

    public NativeMLKem768Provider() =>
        _mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

    public NativeMLKem768Provider(ReadOnlySpan<byte> publicKey) =>
        _mlKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, publicKey);

    private NativeMLKem768Provider(MLKem mlKem) => _mlKem = mlKem;

    public static NativeMLKem768Provider FromPrivateSeed(ReadOnlySpan<byte> privateSeed)
    {
        if (privateSeed.Length != MLKem768Factory.PrivateSeedSizeBytes)
        {
            throw new ArgumentException($"ML-KEM-768 private seed must be exactly {MLKem768Factory.PrivateSeedSizeBytes} bytes.", nameof(privateSeed));
        }

        return new NativeMLKem768Provider(MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, privateSeed));
    }

    public byte[] ExportEncapsulationKey()
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _mlKem.ExportEncapsulationKey();
        }
    }

    public byte[] ExportPrivateSeed()
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _mlKem.ExportPrivateSeed();
        }
    }

    public void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret)
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _mlKem.Encapsulate(out ciphertext, out sharedSecret);
        }
    }

    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        lock (_syncRoot)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var sharedSecret = new byte[MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes];
            _mlKem.Decapsulate(ciphertext, sharedSecret);
            return sharedSecret;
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
            _mlKem.Dispose();
        }
    }
}

internal sealed class ManagedMLKem768Provider : IMLKem768Provider
{
    private readonly MLKemPublicKeyParameters _publicKey;
    private readonly MLKemPrivateKeyParameters? _privateKey;

    public ManagedMLKem768Provider()
    {
        var keyGen = new MLKemKeyPairGenerator();
        keyGen.Init(new MLKemKeyGenerationParameters(new SecureRandom(), MLKemParameters.ml_kem_768));
        var pair = keyGen.GenerateKeyPair();
        _publicKey = (MLKemPublicKeyParameters)pair.Public;
        _privateKey = (MLKemPrivateKeyParameters)pair.Private;
    }

    public ManagedMLKem768Provider(ReadOnlySpan<byte> publicKey)
    {
        _publicKey = MLKemPublicKeyParameters.FromEncoding(
            MLKemParameters.ml_kem_768,
            publicKey.ToArray());
    }

    private ManagedMLKem768Provider(MLKemPrivateKeyParameters privateKey)
    {
        _privateKey = privateKey;
        _publicKey = privateKey.GetPublicKey();
    }

    public static ManagedMLKem768Provider FromPrivateSeed(ReadOnlySpan<byte> privateSeed)
    {
        if (privateSeed.Length != MLKem768Factory.PrivateSeedSizeBytes)
        {
            throw new ArgumentException($"ML-KEM-768 private seed must be exactly {MLKem768Factory.PrivateSeedSizeBytes} bytes.", nameof(privateSeed));
        }

        var seedCopy = privateSeed.ToArray();
        try
        {
            var privateKey = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, seedCopy);
            return new ManagedMLKem768Provider(privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    public byte[] ExportEncapsulationKey() => _publicKey.GetEncoded();

    public byte[] ExportPrivateSeed()
    {
        if (_privateKey is null)
        {
            throw new InvalidOperationException("Private key is required to export private seed.");
        }

        return _privateKey.GetSeed();
    }

    public void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret)
    {
        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(_publicKey);
        ciphertext = new byte[encapsulator.EncapsulationLength];
        sharedSecret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
    }

    public byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
    {
        if (_privateKey is null)
        {
            throw new InvalidOperationException("Private key is required for decapsulation.");
        }

        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(_privateKey);
        if (ciphertext.Length != decapsulator.EncapsulationLength)
        {
            throw new ArgumentException(
                $"ML-KEM-768 ciphertext must be exactly {decapsulator.EncapsulationLength} bytes.",
                nameof(ciphertext));
        }

        var sharedSecret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(ciphertext.ToArray(), 0, ciphertext.Length, sharedSecret, 0, sharedSecret.Length);
        return sharedSecret;
    }

    public void Dispose() { }
}
