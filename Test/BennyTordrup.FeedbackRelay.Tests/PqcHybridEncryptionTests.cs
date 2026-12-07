using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Functions;
using BennyTordrup.FeedbackRelay.Models;
using BennyTordrup.FeedbackRelay.Security;
using BennyTordrup.FeedbackRelay.Services;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace BennyTordrup.FeedbackRelay.Tests;

public sealed class PqcHybridEncryptionTests
{
    [Fact]
    public void CrossPlatformHybridEncryptor_EncryptAndDecrypt_RoundTripsWithAad()
    {
        using var mlKem = MLKem768Factory.CreateNew();
        var (x25519Priv, x25519Pub) = CrossPlatformHybridEncryptor.GenerateX25519KeyPair();
        var plaintext = "Post-quantum protected feedback payload with ÆØÅ and 🚀"u8.ToArray();
        var aad = "BennyTordrup.FeedbackRelay.Outbox.v1"u8;

        var envelope = CrossPlatformHybridEncryptor.Encrypt(plaintext, mlKem.ExportEncapsulationKey(), x25519Pub, aad);
        Assert.True(CrossPlatformHybridEncryptor.IsHybridEnvelope(envelope));

        var decrypted = CrossPlatformHybridEncryptor.Decrypt(envelope, mlKem, x25519Priv, aad);
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void MLKem768Providers_NativeAndManaged_AreFullyInteroperableViaFips203Seed()
    {
        using var managed = new ManagedMLKem768Provider();
        var seed = managed.ExportPrivateSeed();
        Assert.Equal(MLKem768Factory.PrivateSeedSizeBytes, seed.Length);

        var (x25519Priv, x25519Pub) = CrossPlatformHybridEncryptor.GenerateX25519KeyPair();
        var plaintext = "Interoperability verification payload"u8.ToArray();
        var aad = "interop-aad"u8;

        if (MLKem.IsSupported)
        {
            using var native = NativeMLKem768Provider.FromPrivateSeed(seed);
            Assert.Equal(managed.ExportEncapsulationKey(), native.ExportEncapsulationKey());

            // Encrypt with Native ML-KEM-768, decrypt with Managed BouncyCastle ML-KEM-768
            var envFromNative = CrossPlatformHybridEncryptor.EncryptCore(plaintext, native, x25519Pub, aad);
            var decByManaged = CrossPlatformHybridEncryptor.Decrypt(envFromNative, managed, x25519Priv, aad);
            Assert.Equal(plaintext, decByManaged);

            // Encrypt with Managed BouncyCastle ML-KEM-768, decrypt with Native ML-KEM-768
            var envFromManaged = CrossPlatformHybridEncryptor.EncryptCore(plaintext, managed, x25519Pub, aad);
            var decByNative = CrossPlatformHybridEncryptor.Decrypt(envFromManaged, native, x25519Priv, aad);
            Assert.Equal(plaintext, decByNative);
        }
        else
        {
            using var managedFromSeed = ManagedMLKem768Provider.FromPrivateSeed(seed);
            Assert.Equal(managed.ExportEncapsulationKey(), managedFromSeed.ExportEncapsulationKey());

            var env = CrossPlatformHybridEncryptor.EncryptCore(plaintext, managed, x25519Pub, aad);
            var dec = CrossPlatformHybridEncryptor.Decrypt(env, managedFromSeed, x25519Priv, aad);
            Assert.Equal(plaintext, dec);
        }
    }

    [Fact]
    public void CrossPlatformHybridEncryptor_TamperedCiphertextOrWrongAad_ThrowsCryptographicException()
    {
        using var mlKem = MLKem768Factory.CreateNew();
        var (x25519Priv, x25519Pub) = CrossPlatformHybridEncryptor.GenerateX25519KeyPair();
        var plaintext = "Sensitive diagnostic payload"u8.ToArray();
        var aad = "BennyTordrup.FeedbackRelay.Outbox.v1"u8.ToArray();

        var envelope = CrossPlatformHybridEncryptor.Encrypt(plaintext, mlKem.ExportEncapsulationKey(), x25519Pub, aad);

        // Wrong AAD must fail GCM tag verification
        Assert.ThrowsAny<CryptographicException>(() =>
            CrossPlatformHybridEncryptor.Decrypt(envelope, mlKem, x25519Priv, "wrong-aad"u8));

        // Flipping last ciphertext byte must fail GCM tag verification
        var tampered = (byte[])envelope.Clone();
        tampered[^1] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() =>
            CrossPlatformHybridEncryptor.Decrypt(tampered, mlKem, x25519Priv, aad));

        // Truncated envelope must throw CryptographicException
        Assert.Throws<CryptographicException>(() =>
            CrossPlatformHybridEncryptor.Decrypt(envelope.AsSpan(0, 16), mlKem, x25519Priv, aad));

        // Low-order / all-zero X25519 ephemeral public key must be rejected per RFC 7748 §6.1
        var lowOrderEnvelope = (byte[])envelope.Clone();
        // Header (4) + kemLen (4) + kemCiphertext (1088) + ephLen (4) = offset 1100
        Array.Clear(lowOrderEnvelope, 4 + 4 + 1088 + 4, CrossPlatformHybridEncryptor.X25519KeySizeBytes);
        Assert.Throws<CryptographicException>(() =>
            CrossPlatformHybridEncryptor.Decrypt(lowOrderEnvelope, mlKem, x25519Priv, aad));
    }

    [Fact]
    public async Task PqcOutboxKeyRing_SupportsEmptyPlaintext_ConcurrentDecrypt_AndThrowsAfterDispose()
    {
        var keyRing = CreateTestKeyRing();
        var aad = "BennyTordrup.FeedbackRelay.Outbox.v1"u8.ToArray();

        // Empty plaintext round-trip
        var emptyEnvelope = keyRing.Encrypt([], aad);
        Assert.Empty(keyRing.Decrypt(emptyEnvelope, aad));

        // Concurrent Encrypt/Decrypt calls sharing the same key ring
        var payload = "Concurrent PQC payload"u8.ToArray();
        var envelope = keyRing.Encrypt(payload, aad);
        var tasks = Enumerable.Range(0, 16)
            .Select(_ => Task.Run(() => keyRing.Decrypt(envelope, aad), TestContext.Current.CancellationToken))
            .ToArray();
        var results = await Task.WhenAll(tasks);
        Assert.All(results, decrypted => Assert.Equal(payload, decrypted));

        // Post-Dispose calls must throw ObjectDisposedException
        keyRing.Dispose();
        Assert.Throws<ObjectDisposedException>(() => keyRing.Encrypt(payload, aad));
        Assert.Throws<ObjectDisposedException>(() => keyRing.Decrypt(envelope, aad));
    }

    [Fact]
    public async Task QueuedGitHubIssueMessage_PqcOutboxEncodeDecode_StaysUnder45KbAndSupportsLegacyGzip()
    {
        using var keyRing = CreateTestKeyRing();
        var keyProvider = new StaticPqcOutboxKeyProvider(keyRing, isEnabled: true);

        var rng = new Random(98765);
        var chars = new char[FeedbackRelayProcessor.MaxBodyLength];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)rng.Next(33, 126);
        }

        var message = new QueuedGitHubIssueMessage(
            "benny-tordrup",
            "releases",
            "mdviewer",
            "[MarkdownViewer] PQC Outbox Test",
            new string(chars),
            ["project:mdviewer", "type:bug"],
            new DateTimeOffset(2026, 12, 7, 11, 0, 0, TimeSpan.Zero));

        // PQC-encrypted outbox payload stays within Azure Storage Queue's 45 KB raw ceiling
        var encrypted = await message.EncodeForOutboxAsync(keyProvider, TestContext.Current.CancellationToken);
        Assert.True(CrossPlatformHybridEncryptor.IsHybridEnvelope(encrypted));
        Assert.True(encrypted.Length <= QueuedGitHubIssueMessage.MaxCompressedBytes);

        var decoded = await QueuedGitHubIssueMessage.DecodeFromOutboxAsync(encrypted, keyProvider, TestContext.Current.CancellationToken);
        Assert.Equal(message.Title, decoded.Title);
        Assert.Equal(message.ProjectSlug, decoded.ProjectSlug);
        Assert.Equal(message.Labels, decoded.Labels);

        // Legacy unencrypted GZip envelope still decodes cleanly even when PQC is enabled
        var legacyGzip = message.ToCompressedEnvelope();
        Assert.False(CrossPlatformHybridEncryptor.IsHybridEnvelope(legacyGzip));
        var decodedLegacy = await QueuedGitHubIssueMessage.DecodeFromOutboxAsync(legacyGzip, keyProvider, TestContext.Current.CancellationToken);
        Assert.Equal(message.Title, decodedLegacy.Title);

        // PQC-encrypted envelope with disabled key provider must throw rather than silently failing
        var disabledProvider = new StaticPqcOutboxKeyProvider(null, isEnabled: false);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            QueuedGitHubIssueMessage.DecodeFromOutboxAsync(encrypted, disabledProvider, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task FeedbackOutboxDrainFunction_DecryptsPqcEnvelopeAndDeliversToGitHub()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();
        using var keyRing = CreateTestKeyRing();
        var keyProvider = new StaticPqcOutboxKeyProvider(keyRing, isEnabled: true);

        string? postedIssueBody = null;
        using var httpClient = new HttpClient(new DelegateHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new { token = "ghs_pqc_test", expires_at = DateTimeOffset.UtcNow.AddHours(1) }),
                        Encoding.UTF8,
                        "application/json")
                };
            }

            postedIssueBody = await req.Content!.ReadAsStringAsync(ct).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(new { id = 1L, number = 321, html_url = "https://github.com/benny-tordrup/releases/issues/321" }),
                    Encoding.UTF8,
                    "application/json")
            };
        }));

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["GITHUB_APP_ID"] = "111",
                ["GITHUB_INSTALLATION_ID"] = "222"
            })
            .Build();

        using var processor = new FeedbackRelayProcessor(
            httpClient,
            config,
            new StaticPemProvider(pem),
            new NoOpOutboxQueue(),
            TimeProvider.System,
            TimeSpan.Zero);

        var drainFunction = new FeedbackOutboxDrainFunction(processor, keyProvider);
        var message = new QueuedGitHubIssueMessage(
            "benny-tordrup",
            "releases",
            "mdviewer",
            "[MarkdownViewer] PQC Protected Issue",
            "### Application / Project\n\nMarkdownViewer",
            ["project:mdviewer", "type:enhancement"],
            DateTimeOffset.UtcNow);

        var pqcEnvelope = await message.EncodeForOutboxAsync(keyProvider, TestContext.Current.CancellationToken);
        await drainFunction.RunAsync(pqcEnvelope, TestContext.Current.CancellationToken);

        Assert.NotNull(postedIssueBody);
        using var doc = JsonDocument.Parse(postedIssueBody);
        Assert.Equal("[MarkdownViewer] PQC Protected Issue", doc.RootElement.GetProperty("title").GetString());
    }

    [Fact]
    public async Task FeedbackRelayProcessor_DecryptsPqc1IngressPayload_AndRejectsTamperedOrDisabled()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();
        using var keyRing = CreateTestKeyRing();
        var enabledProvider = new StaticPqcOutboxKeyProvider(keyRing, isEnabled: true);
        var disabledProvider = new StaticPqcOutboxKeyProvider(null, isEnabled: false);

        string? postedIssueBody = null;
        using var httpClient = new HttpClient(new DelegateHandler(async (req, ct) =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return new HttpResponseMessage(HttpStatusCode.Created)
                {
                    Content = new StringContent(
                        JsonSerializer.Serialize(new { token = "ghs_ingress_pqc", expires_at = DateTimeOffset.UtcNow.AddHours(1) }),
                        Encoding.UTF8,
                        "application/json")
                };
            }

            postedIssueBody = await req.Content!.ReadAsStringAsync(ct).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent(
                    JsonSerializer.Serialize(new { id = 2L, number = 654, html_url = "https://github.com/benny-tordrup/releases/issues/654" }),
                    Encoding.UTF8,
                    "application/json")
            };
        }));

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RELAY_ENABLED"] = "true",
                ["GITHUB_APP_ID"] = "111",
                ["GITHUB_INSTALLATION_ID"] = "222",
                ["ALLOWED_PROJECTS"] = "mdviewer"
            })
            .Build();

        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            projectSlug = "mdviewer",
            title = "[MarkdownViewer] Encrypted Windows 10 Fallback",
            body = "### Application / Project\n\nMarkdownViewer",
            labels = new[] { "project:mdviewer", "type:bug" }
        });
        var encrypted = keyRing.Encrypt(jsonBytes, FeedbackRelayProcessor.IngressEnvelopeAad);

        // 1. Happy path: PQC-enabled relay decrypts ingress payload and posts to GitHub
        using var processor = new FeedbackRelayProcessor(
            httpClient,
            config,
            new StaticPemProvider(pem),
            new NoOpOutboxQueue(),
            TimeProvider.System,
            TimeSpan.Zero,
            pqcKeyProvider: enabledProvider);

        using var validStream = new MemoryStream(encrypted);
        var ok = await processor.ProcessAsync(
            new RelayIncomingRequest("203.0.113.10", null, encrypted.Length, validStream, "pqc1"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, ok.StatusCode);
        Assert.Equal(654, ok.IssueNumber);
        Assert.NotNull(postedIssueBody);
        using var doc = JsonDocument.Parse(postedIssueBody);
        Assert.Equal("[MarkdownViewer] Encrypted Windows 10 Fallback", doc.RootElement.GetProperty("title").GetString());

        // 2. Tampered PQC envelope -> 400 BadRequest (permanent)
        var tampered = (byte[])encrypted.Clone();
        tampered[^1] ^= 0xFF;
        using var tamperedStream = new MemoryStream(tampered);
        var bad = await processor.ProcessAsync(
            new RelayIncomingRequest("203.0.113.11", null, tampered.Length, tamperedStream, "pqc1"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.True(bad.Permanent);

        // 3. PQC disabled on relay -> 400 BadRequest (permanent)
        using var disabledProcessor = new FeedbackRelayProcessor(
            httpClient,
            config,
            new StaticPemProvider(pem),
            new NoOpOutboxQueue(),
            TimeProvider.System,
            TimeSpan.Zero,
            pqcKeyProvider: disabledProvider);

        using var disabledStream = new MemoryStream(encrypted);
        var disabled = await disabledProcessor.ProcessAsync(
            new RelayIncomingRequest("203.0.113.12", null, encrypted.Length, disabledStream, "pqc1"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, disabled.StatusCode);
        Assert.True(disabled.Permanent);
    }

    private static PqcOutboxKeyRing CreateTestKeyRing()
    {
        var mlKem = MLKem768Factory.CreateNew();
        var (x25519Priv, _) = CrossPlatformHybridEncryptor.GenerateX25519KeyPair();
        return new PqcOutboxKeyRing(mlKem, x25519Priv);
    }

    private sealed class StaticPqcOutboxKeyProvider(PqcOutboxKeyRing? keyRing, bool isEnabled) : IPqcOutboxKeyProvider
    {
        public bool IsEnabled => isEnabled;
        public ValueTask<PqcOutboxKeyRing?> GetKeyRingAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(keyRing);
    }

    private sealed class StaticPemProvider(string pem) : IGitHubAppPrivateKeyProvider
    {
        public ValueTask<string> GetPrivateKeyPemAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(pem);
    }

    private sealed class NoOpOutboxQueue : IRelayOutboxQueue
    {
        public Task EnqueueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }
}
