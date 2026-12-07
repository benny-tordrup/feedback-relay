using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Parameters;

namespace BennyTordrup.FeedbackRelay.Security;

/// <summary>
/// Cross-platform hybrid post-quantum envelope encryption combining ML-KEM-768 (FIPS 203),
/// X25519 (RFC 7748), HKDF-SHA384 (RFC 5869 / CNSA 2.0), and AES-256-GCM (NIST SP 800-38D).
/// </summary>
public static class CrossPlatformHybridEncryptor
{
    public const int X25519KeySizeBytes = 32;
    public const int EnvelopeOverheadEstimateBytes = 1200;

    private const int AesKeySize = 32; // 256-bit
    private const int NonceSize = 12;  // 96-bit
    private const int TagSize = 16;    // 128-bit
    private const int ExpectedMlKemCiphertextLength = 1088;

    private static ReadOnlySpan<byte> MagicHeader => "PQC1"u8;

    public static bool IsHybridEnvelope(ReadOnlySpan<byte> data) =>
        data.Length >= MagicHeader.Length && data[..MagicHeader.Length].SequenceEqual(MagicHeader);

    public static (byte[] PrivateKey, byte[] PublicKey) GenerateX25519KeyPair()
    {
        var privateKey = RandomNumberGenerator.GetBytes(X25519KeySizeBytes);
        var publicKey = DeriveX25519PublicKey(privateKey);
        return (privateKey, publicKey);
    }

    public static byte[] DeriveX25519PublicKey(ReadOnlySpan<byte> privateKeyBytes)
    {
        if (privateKeyBytes.Length != X25519KeySizeBytes)
        {
            throw new ArgumentException($"X25519 private key must be exactly {X25519KeySizeBytes} bytes.", nameof(privateKeyBytes));
        }

        var priv = new X25519PrivateKeyParameters(privateKeyBytes);
        return priv.GeneratePublicKey().GetEncoded();
    }

    public static byte[] Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> recipientMlKemPub,
        ReadOnlySpan<byte> recipientX25519Pub,
        ReadOnlySpan<byte> associatedData = default)
    {
        using var mlKem = MLKem768Factory.FromEncapsulationKey(recipientMlKemPub);
        return EncryptCore(plaintext, mlKem, recipientX25519Pub, associatedData);
    }

    internal static byte[] EncryptCore(
        ReadOnlySpan<byte> plaintext,
        IMLKem768Provider recipientMlKem,
        ReadOnlySpan<byte> recipientX25519Pub,
        ReadOnlySpan<byte> associatedData = default)
    {
        if (recipientX25519Pub.Length != X25519KeySizeBytes)
        {
            throw new ArgumentException($"X25519 public key must be exactly {X25519KeySizeBytes} bytes.", nameof(recipientX25519Pub));
        }

        var recipientX25519Params = new X25519PublicKeyParameters(recipientX25519Pub);
        var ssX25519 = new byte[X25519KeySizeBytes];
        byte[]? ssMlKem = null;
        var aesKey = new byte[AesKeySize];
        Span<byte> ephemeralPrivBytes = stackalloc byte[X25519KeySizeBytes];

        try
        {
            RandomNumberGenerator.Fill(ephemeralPrivBytes);
            var ephemeralPriv = new X25519PrivateKeyParameters(ephemeralPrivBytes);
            var ephemeralPub = ephemeralPriv.GeneratePublicKey().GetEncoded();

            ComputeX25519SharedSecret(ephemeralPriv, recipientX25519Params, ssX25519);
            recipientMlKem.Encapsulate(out var kemCiphertext, out ssMlKem);

            DeriveHybridKey(ssMlKem, ssX25519, kemCiphertext, ephemeralPub, recipientX25519Pub, aesKey);

            var nonce = RandomNumberGenerator.GetBytes(NonceSize);
            var ciphertext = new byte[plaintext.Length];
            var tag = new byte[TagSize];

            using var aesGcm = new AesGcm(aesKey, TagSize);
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

            return PackEnvelope(kemCiphertext, ephemeralPub, nonce, tag, ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ephemeralPrivBytes);
            CryptographicOperations.ZeroMemory(ssX25519);
            if (ssMlKem is not null)
            {
                CryptographicOperations.ZeroMemory(ssMlKem);
            }

            CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    public static byte[] Decrypt(
        ReadOnlySpan<byte> envelope,
        IMLKem768Provider recipientMlKemPrivate,
        ReadOnlySpan<byte> recipientX25519Private,
        ReadOnlySpan<byte> associatedData = default)
    {
        ArgumentNullException.ThrowIfNull(recipientMlKemPrivate);
        if (recipientX25519Private.Length != X25519KeySizeBytes)
        {
            throw new ArgumentException($"X25519 private key must be exactly {X25519KeySizeBytes} bytes.", nameof(recipientX25519Private));
        }

        UnpackEnvelope(
            envelope,
            out var kemCiphertext,
            out var ephemeralX25519Pub,
            out var nonce,
            out var tag,
            out var ciphertext);

        var recipientPrivParams = new X25519PrivateKeyParameters(recipientX25519Private);
        var recipientPub = recipientPrivParams.GeneratePublicKey().GetEncoded();
        var ephemeralPubParams = new X25519PublicKeyParameters(ephemeralX25519Pub);

        var ssX25519 = new byte[X25519KeySizeBytes];
        byte[]? ssMlKem = null;
        var aesKey = new byte[AesKeySize];

        try
        {
            ComputeX25519SharedSecret(recipientPrivParams, ephemeralPubParams, ssX25519);
            ssMlKem = recipientMlKemPrivate.Decapsulate(kemCiphertext);

            DeriveHybridKey(ssMlKem, ssX25519, kemCiphertext, ephemeralX25519Pub, recipientPub, aesKey);

            var plaintext = new byte[ciphertext.Length];
            using var aesGcm = new AesGcm(aesKey, TagSize);
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);

            return plaintext;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ssX25519);
            if (ssMlKem is not null)
            {
                CryptographicOperations.ZeroMemory(ssMlKem);
            }

            CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    private static void ComputeX25519SharedSecret(
        X25519PrivateKeyParameters privateKey,
        X25519PublicKeyParameters publicKey,
        byte[] sharedSecret)
    {
        try
        {
            var agreement = new X25519Agreement();
            agreement.Init(privateKey);
            agreement.CalculateAgreement(publicKey, sharedSecret, 0);
        }
        catch (InvalidOperationException ex)
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw new CryptographicException("X25519 key agreement produced an invalid shared secret.", ex);
        }

        // RFC 7748 §6.1: abort if the shared secret is all-zero (low-order Curve25519 point).
        if (IsAllZeroConstantTime(sharedSecret))
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            throw new CryptographicException("X25519 key agreement produced an all-zero shared secret.");
        }
    }

    private static bool IsAllZeroConstantTime(ReadOnlySpan<byte> buffer)
    {
        byte diff = 0;
        for (var i = 0; i < buffer.Length; i++)
        {
            diff |= buffer[i];
        }

        return diff == 0;
    }

    private static void DeriveHybridKey(
        ReadOnlySpan<byte> ssMlKem,
        ReadOnlySpan<byte> ssX25519,
        ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> ephemeralX25519Pub,
        ReadOnlySpan<byte> recipientX25519Pub,
        Span<byte> destinationKey)
    {
        var totalLength = ssMlKem.Length + ssX25519.Length + kemCiphertext.Length +
                          ephemeralX25519Pub.Length + recipientX25519Pub.Length;

        var ikm = new byte[totalLength];
        try
        {
            var offset = 0;
            ssMlKem.CopyTo(ikm.AsSpan(offset)); offset += ssMlKem.Length;
            ssX25519.CopyTo(ikm.AsSpan(offset)); offset += ssX25519.Length;
            kemCiphertext.CopyTo(ikm.AsSpan(offset)); offset += kemCiphertext.Length;
            ephemeralX25519Pub.CopyTo(ikm.AsSpan(offset)); offset += ephemeralX25519Pub.Length;
            recipientX25519Pub.CopyTo(ikm.AsSpan(offset));

            HKDF.DeriveKey(
                HashAlgorithmName.SHA384,
                ikm: ikm,
                output: destinationKey,
                salt: default,
                info: "Hybrid-MLKEM768-X25519-AES256GCM-v1"u8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
        }
    }

    private static byte[] PackEnvelope(
        ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> ephemeralPub,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> ciphertext)
    {
        var totalSize = MagicHeader.Length + 4 + kemCiphertext.Length + 4 + ephemeralPub.Length +
                        nonce.Length + tag.Length + ciphertext.Length;

        var result = new byte[totalSize];
        var span = result.AsSpan();
        var offset = 0;

        MagicHeader.CopyTo(span.Slice(offset, MagicHeader.Length));
        offset += MagicHeader.Length;

        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(offset, 4), kemCiphertext.Length);
        offset += 4;
        kemCiphertext.CopyTo(span.Slice(offset));
        offset += kemCiphertext.Length;

        BinaryPrimitives.WriteInt32LittleEndian(span.Slice(offset, 4), ephemeralPub.Length);
        offset += 4;
        ephemeralPub.CopyTo(span.Slice(offset));
        offset += ephemeralPub.Length;

        nonce.CopyTo(span.Slice(offset));
        offset += nonce.Length;

        tag.CopyTo(span.Slice(offset));
        offset += tag.Length;

        ciphertext.CopyTo(span.Slice(offset));
        return result;
    }

    private static void UnpackEnvelope(
        ReadOnlySpan<byte> envelope,
        out ReadOnlySpan<byte> kemCiphertext,
        out ReadOnlySpan<byte> ephemeralPub,
        out ReadOnlySpan<byte> nonce,
        out ReadOnlySpan<byte> tag,
        out ReadOnlySpan<byte> ciphertext)
    {
        var minHeaderSize = MagicHeader.Length + 4 + ExpectedMlKemCiphertextLength + 4 + X25519KeySizeBytes + NonceSize + TagSize;
        if (envelope.Length < minHeaderSize || !IsHybridEnvelope(envelope))
        {
            throw new CryptographicException("Invalid or truncated PQC hybrid envelope.");
        }

        var offset = MagicHeader.Length;
        var kemLen = BinaryPrimitives.ReadInt32LittleEndian(envelope.Slice(offset, 4));
        offset += 4;
        if (kemLen != ExpectedMlKemCiphertextLength || offset + kemLen + 4 > envelope.Length)
        {
            throw new CryptographicException("Invalid ML-KEM-768 ciphertext length in PQC hybrid envelope.");
        }

        kemCiphertext = envelope.Slice(offset, kemLen);
        offset += kemLen;

        var ephLen = BinaryPrimitives.ReadInt32LittleEndian(envelope.Slice(offset, 4));
        offset += 4;
        if (ephLen != X25519KeySizeBytes || offset + ephLen + NonceSize + TagSize > envelope.Length)
        {
            throw new CryptographicException("Invalid X25519 public key length in PQC hybrid envelope.");
        }

        ephemeralPub = envelope.Slice(offset, ephLen);
        offset += ephLen;

        nonce = envelope.Slice(offset, NonceSize);
        offset += NonceSize;

        tag = envelope.Slice(offset, TagSize);
        offset += TagSize;

        ciphertext = envelope.Slice(offset);
    }
}
