using System.IO.Compression;
using System.Text.Json;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Security;

namespace BennyTordrup.FeedbackRelay.Models;

public sealed record QueuedGitHubIssueMessage(
    string Owner,
    string Repo,
    string ProjectSlug,
    string Title,
    string Body,
    string[] Labels,
    DateTimeOffset EnqueuedAtUtc)
{
    // Raw binary ceiling before Base64 so Base64 stays strictly below Azure Storage Queue's 64 KB limit.
    public const int MaxCompressedBytes = 45 * 1024;
    private const int MaxDecompressedBytes = 256 * 1024;

    private static ReadOnlySpan<byte> OutboxEnvelopeAad => "BennyTordrup.FeedbackRelay.Outbox.v1"u8;

    public byte[] ToCompressedEnvelope(int maxBytes = MaxCompressedBytes)
    {
        var candidate = this;
        var compressed = CompressJson(candidate);
        if (compressed.Length <= maxBytes)
        {
            return compressed;
        }

        const string suffix = "\n...[truncated for durable queue limit]";
        var originalBody = Body;
        var trimmedLength = Math.Min(originalBody.Length, Math.Max(1024, originalBody.Length / 2));
        while (compressed.Length > maxBytes && trimmedLength >= 512)
        {
            var safeLength = Math.Min(trimmedLength, originalBody.Length);
            if (safeLength > 0 && safeLength < originalBody.Length && char.IsHighSurrogate(originalBody[safeLength - 1]))
            {
                safeLength--;
            }

            candidate = this with { Body = string.Concat(originalBody.AsSpan(0, safeLength), suffix) };
            compressed = CompressJson(candidate);
            trimmedLength /= 2;
        }

        if (compressed.Length > maxBytes)
        {
            candidate = this with { Body = suffix };
            compressed = CompressJson(candidate);
        }

        if (compressed.Length > maxBytes)
        {
            throw new InvalidOperationException(
                $"Compressed queue envelope ({compressed.Length} bytes) exceeds maximum allowed size ({maxBytes} bytes).");
        }

        return compressed;
    }

    public static QueuedGitHubIssueMessage FromCompressedEnvelope(ReadOnlySpan<byte> compressedBytes)
    {
        using var input = new MemoryStream(compressedBytes.ToArray());
        using var gzip = new GZipStream(input, CompressionMode.Decompress);
        using var decompressed = new MemoryStream();
        var buffer = new byte[8192];
        var totalRead = 0;

        while (true)
        {
            var remaining = MaxDecompressedBytes - totalRead + 1;
            var bytesRead = gzip.Read(buffer, 0, Math.Min(buffer.Length, remaining));
            if (bytesRead == 0)
            {
                break;
            }

            totalRead += bytesRead;
            if (totalRead > MaxDecompressedBytes)
            {
                throw new InvalidDataException($"Decompressed queue envelope exceeds maximum allowed size ({MaxDecompressedBytes} bytes).");
            }

            decompressed.Write(buffer, 0, bytesRead);
        }

        decompressed.Position = 0;
        return JsonSerializer.Deserialize<QueuedGitHubIssueMessage>(decompressed)
               ?? throw new InvalidDataException("Queue envelope deserialized to null.");
    }

    public async Task<byte[]> EncodeForOutboxAsync(IPqcOutboxKeyProvider? keyProvider, CancellationToken cancellationToken = default)
    {
        var keyRing = keyProvider is { IsEnabled: true }
            ? await keyProvider.GetKeyRingAsync(cancellationToken).ConfigureAwait(false)
            : null;

        if (keyRing is null)
        {
            return ToCompressedEnvelope();
        }

        var compressed = ToCompressedEnvelope(MaxCompressedBytes - CrossPlatformHybridEncryptor.EnvelopeOverheadEstimateBytes);
        return keyRing.Encrypt(compressed, OutboxEnvelopeAad);
    }

    public static async Task<QueuedGitHubIssueMessage> DecodeFromOutboxAsync(
        byte[] payload,
        IPqcOutboxKeyProvider? keyProvider,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);

        if (!CrossPlatformHybridEncryptor.IsHybridEnvelope(payload))
        {
            return FromCompressedEnvelope(payload);
        }

        var keyRing = keyProvider is { IsEnabled: true }
            ? await keyProvider.GetKeyRingAsync(cancellationToken).ConfigureAwait(false)
            : null;

        if (keyRing is null)
        {
            throw new InvalidOperationException("Received a PQC-encrypted outbox envelope, but PQC_OUTBOX_ENABLED is not enabled.");
        }

        var decryptedGzip = keyRing.Decrypt(payload, OutboxEnvelopeAad);

        return FromCompressedEnvelope(decryptedGzip);
    }

    private static byte[] CompressJson(QueuedGitHubIssueMessage msg)
    {
        var utf8 = JsonSerializer.SerializeToUtf8Bytes(msg);
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            gzip.Write(utf8);
        }

        return output.ToArray();
    }
}
