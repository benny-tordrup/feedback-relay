using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Core.Serialization;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Functions;
using BennyTordrup.FeedbackRelay.Models;
using BennyTordrup.FeedbackRelay.Services;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace BennyTordrup.FeedbackRelay.Tests;

public sealed class FeedbackRelayProcessorTests : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly string _pem;
    private readonly FakeTimeProvider _timeProvider = new(new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.Zero));
    private readonly List<IDisposable> _disposables = [];

    public FeedbackRelayProcessorTests()
    {
        _pem = _rsa.ExportPkcs8PrivateKeyPem();
    }

    public void Dispose()
    {
        foreach (var disposable in _disposables)
        {
            disposable.Dispose();
        }

        _rsa.Dispose();
    }

    [Theory]
    [InlineData("false")]
    [InlineData("FALSE")]
    [InlineData("0")]
    public async Task ProcessAsync_WhenRelayDisabled_Returns503WithRetryAfterAndNoUpstreamCalls(string disabledValue)
    {
        var handler = new RecordingHttpMessageHandler(_ => throw new InvalidOperationException("Should not call GitHub."));
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?> { ["RELAY_ENABLED"] = disabledValue });

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, result.StatusCode);
        Assert.False(result.Succeeded);
        Assert.False(result.Permanent);
        Assert.Equal(300, result.RetryAfterSeconds);
        Assert.Empty(handler.Requests);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WithClientKeyRotation_RejectsInvalidAndAcceptsBothConfiguredKeys()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?>
            {
                ["BENNY_TORDRUP_RELAY_CLIENT_KEYS"] = "key-old-123, key-new-456"
            });

        var missingKey = await processor.ProcessAsync(CreateIncomingRequest(clientKey: null), TestContext.Current.CancellationToken);
        var wrongKey = await processor.ProcessAsync(CreateIncomingRequest(clientKey: "wrong-key"), TestContext.Current.CancellationToken);
        var oldKey = await processor.ProcessAsync(CreateIncomingRequest(clientKey: "key-old-123"), TestContext.Current.CancellationToken);
        var newKey = await processor.ProcessAsync(CreateIncomingRequest(clientKey: "key-new-456"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, missingKey.StatusCode);
        Assert.True(missingKey.Permanent);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongKey.StatusCode);
        Assert.True(wrongKey.Permanent);
        Assert.Equal(HttpStatusCode.Created, oldKey.StatusCode);
        Assert.True(oldKey.Succeeded);
        Assert.Equal(HttpStatusCode.Created, newKey.StatusCode);
        Assert.True(newKey.Succeeded);
    }

    [Fact]
    public async Task ProcessAsync_WhenPluralClientKeysIsEmptyString_FallsBackToSingularClientKey()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?>
            {
                ["BENNY_TORDRUP_RELAY_CLIENT_KEYS"] = "",
                ["BENNY_TORDRUP_RELAY_CLIENT_KEY"] = "fallback-secret-key"
            });

        var rejected = await processor.ProcessAsync(CreateIncomingRequest(clientKey: null), TestContext.Current.CancellationToken);
        var accepted = await processor.ProcessAsync(CreateIncomingRequest(clientKey: "fallback-secret-key"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
        Assert.True(rejected.Permanent);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
        Assert.True(accepted.Succeeded);
    }

    [Fact]
    public async Task ProcessAsync_WhenIpExceedsHourlyLimit_Returns429AndResetsAfterOneHour()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?> { ["MAX_REQUESTS_PER_IP_PER_HOUR"] = "2" });

        var first = await processor.ProcessAsync(CreateIncomingRequest(callerIp: "203.0.113.10"), TestContext.Current.CancellationToken);
        var second = await processor.ProcessAsync(CreateIncomingRequest(callerIp: "203.0.113.10"), TestContext.Current.CancellationToken);
        var third = await processor.ProcessAsync(CreateIncomingRequest(callerIp: "203.0.113.10"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.Equal(HttpStatusCode.Created, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.False(third.Permanent);
        Assert.NotNull(third.RetryAfterSeconds);
        Assert.InRange(third.RetryAfterSeconds.Value, 1, 3600);

        _timeProvider.Advance(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(1));

        var afterReset = await processor.ProcessAsync(CreateIncomingRequest(callerIp: "203.0.113.10"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, afterReset.StatusCode);
    }

    [Fact]
    public async Task ProcessAsync_WithDisallowedProjectSlug_Returns403Permanent()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?> { ["ALLOWED_PROJECTS"] = "mdviewer,lektieplanner" });

        var result = await processor.ProcessAsync(
            CreateIncomingRequest(projectSlug: "unknown-app"),
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Forbidden, result.StatusCode);
        Assert.False(result.Succeeded);
        Assert.True(result.Permanent);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task ProcessAsync_ValidatesPayloadSizeJsonBoundsAndFiltersLabelsAgainstSpoofing()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        // Oversized Content-Length header
        using var emptyStream = new MemoryStream("{}"u8.ToArray());
        var oversizedHeader = await processor.ProcessAsync(
            new RelayIncomingRequest("198.51.100.1", null, FeedbackRelayProcessor.MaxPayloadBytes + 1, emptyStream),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, oversizedHeader.StatusCode);
        Assert.True(oversizedHeader.Permanent);

        // Oversized non-seekable stream with null Content-Length
        var hugeBytes = new byte[FeedbackRelayProcessor.MaxPayloadBytes + 128];
        Array.Fill(hugeBytes, (byte)'a');
        using var nonSeekable = new NonSeekableStream(hugeBytes);
        var oversizedStream = await processor.ProcessAsync(
            new RelayIncomingRequest("198.51.100.2", null, null, nonSeekable),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, oversizedStream.StatusCode);
        Assert.True(oversizedStream.Permanent);

        // Malformed JSON
        using var badJsonStream = new MemoryStream("not-json{"u8.ToArray());
        var badJson = await processor.ProcessAsync(
            new RelayIncomingRequest("198.51.100.3", null, null, badJsonStream),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, badJson.StatusCode);
        Assert.True(badJson.Permanent);

        // Overlong title
        var longTitle = await processor.ProcessAsync(
            CreateIncomingRequest(callerIp: "198.51.100.4", title: new string('x', FeedbackRelayProcessor.MaxTitleLength + 1)),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, longTitle.StatusCode);
        Assert.True(longTitle.Permanent);

        // Label filtering: only matching project:{slug} and type:* (<= 50 chars) survive, deduplicated, max 6
        var validWithMixedLabels = await processor.ProcessAsync(
            CreateIncomingRequest(
                callerIp: "198.51.100.5",
                projectSlug: "mdviewer",
                labels:
                [
                    "project:mdviewer",
                    "PROJECT:MDVIEWER",
                    "project:bestoframework",
                    "type:bug",
                    "admin",
                    "security",
                    "type:" + new string('z', 50),
                    "type:enhancement"
                ]),
            TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.Created, validWithMixedLabels.StatusCode);

        var issueRequest = handler.Requests.Last();
        using var doc = JsonDocument.Parse(issueRequest.Body!);
        var sentLabels = doc.RootElement.GetProperty("labels").EnumerateArray().Select(e => e.GetString()).ToArray();
        Assert.Equal(["project:mdviewer", "type:bug", "type:enhancement"], sentLabels);
    }

    [Fact]
    public void CreateGitHubAppJwt_ProducesValidRs256TokenVerifiableWithPublicKey()
    {
        var now = new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
        var jwt = FeedbackRelayProcessor.CreateGitHubAppJwt("123456", _pem, now);

        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);

        var headerJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[0]));
        var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
        var signature = Base64UrlDecode(parts[2]);

        using var headerDoc = JsonDocument.Parse(headerJson);
        using var payloadDoc = JsonDocument.Parse(payloadJson);

        Assert.Equal("RS256", headerDoc.RootElement.GetProperty("alg").GetString());
        Assert.Equal("JWT", headerDoc.RootElement.GetProperty("typ").GetString());
        Assert.Equal("123456", payloadDoc.RootElement.GetProperty("iss").GetString());
        Assert.Equal(now.ToUnixTimeSeconds() - 60, payloadDoc.RootElement.GetProperty("iat").GetInt64());
        Assert.Equal(now.ToUnixTimeSeconds() + 540, payloadDoc.RootElement.GetProperty("exp").GetInt64());

        var signingInput = Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}");
        Assert.True(_rsa.VerifyData(signingInput, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task ProcessAsync_WhenGitHubCreatesIssue_Returns201AndCachesInstallationToken()
    {
        var tokenMints = 0;
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                tokenMints++;
                return CreateTokenResponse($"ghs_token_{tokenMints}", _timeProvider.GetUtcNow().AddHours(1));
            }

            return CreateIssueCreatedResponse(42, "https://github.com/benny-tordrup/releases/issues/42");
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var first = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);
        var second = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, first.StatusCode);
        Assert.True(first.Succeeded);
        Assert.False(first.Queued);
        Assert.Equal(42, first.IssueNumber);
        Assert.Equal("https://github.com/benny-tordrup/releases/issues/42", first.IssueUrl);
        Assert.Equal(HttpStatusCode.Created, second.StatusCode);
        Assert.Equal(1, tokenMints);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WhenGitHubReturns401OnIssueCreate_RefreshesTokenAndRetriesOnce()
    {
        var tokenMints = 0;
        var issueAttempts = 0;
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                tokenMints++;
                return CreateTokenResponse($"ghs_token_{tokenMints}", _timeProvider.GetUtcNow().AddHours(1));
            }

            issueAttempts++;
            if (issueAttempts == 1)
            {
                Assert.Equal("ghs_token_1", req.Headers.Authorization?.Parameter);
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }

            Assert.Equal("ghs_token_2", req.Headers.Authorization?.Parameter);
            return CreateIssueCreatedResponse(77, "https://github.com/benny-tordrup/releases/issues/77");
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, result.StatusCode);
        Assert.Equal(77, result.IssueNumber);
        Assert.Equal(2, tokenMints);
        Assert.Equal(2, issueAttempts);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WhenGitHubHasTransient503ThenRecovers_RetriesOnceInlineAndReturns201()
    {
        var issueAttempts = 0;
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            issueAttempts++;
            if (issueAttempts == 1)
            {
                var resp = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
                resp.Headers.Add("X-GitHub-Request-Id", "REQ-503-TEST");
                return resp;
            }

            return CreateIssueCreatedResponse(88, "https://github.com/benny-tordrup/releases/issues/88");
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, result.StatusCode);
        Assert.Equal(88, result.IssueNumber);
        Assert.Equal(2, issueAttempts);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WhenGitHubThrowsHttpRequestExceptionOnce_RetriesOnceInlineAndReturns201()
    {
        var issueAttempts = 0;
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            issueAttempts++;
            if (issueAttempts == 1)
            {
                throw new HttpRequestException("Simulated transient socket reset.");
            }

            return CreateIssueCreatedResponse(89, "https://github.com/benny-tordrup/releases/issues/89");
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, result.StatusCode);
        Assert.Equal(89, result.IssueNumber);
        Assert.Equal(2, issueAttempts);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WhenKeyVaultPrivateKeyProviderThrowsTransiently_QueuesToOutboxAndReturns202()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            privateKeyProvider: new FailingPrivateKeyProvider());

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Accepted, result.StatusCode);
        Assert.True(result.Succeeded);
        Assert.True(result.Queued);
        Assert.Single(outbox.Messages);
    }

    [Theory]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.OK)]
    public async Task ProcessAsync_WhenGitHubFailsPersistentlyOrReturnsNon201_QueuesToOutboxAndReturns202(HttpStatusCode upstreamStatus)
    {
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            return new HttpResponseMessage(upstreamStatus)
            {
                Content = new StringContent("{}", Encoding.UTF8, "application/json")
            };
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Accepted, result.StatusCode);
        Assert.True(result.Succeeded);
        Assert.True(result.Queued);
        Assert.Null(result.IssueNumber);
        var queued = Assert.Single(outbox.Messages);
        Assert.Equal("benny-tordrup", queued.Owner);
        Assert.Equal("releases", queued.Repo);
        Assert.Equal("mdviewer", queued.ProjectSlug);
    }

    [Fact]
    public async Task ProcessAsync_WhenGitHubReturns422_Returns400PermanentWithoutQueueing()
    {
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            return new HttpResponseMessage(HttpStatusCode.UnprocessableEntity);
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, result.StatusCode);
        Assert.False(result.Succeeded);
        Assert.True(result.Permanent);
        Assert.Empty(outbox.Messages);
    }

    [Fact]
    public async Task ProcessAsync_WhenBothGitHubAndOutboxQueueFail_Returns503Retryable()
    {
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        });
        var failingOutbox = new FailingRelayOutboxQueue();
        using var processor = CreateProcessor(handler, failingOutbox);

        var result = await processor.ProcessAsync(CreateIncomingRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, result.StatusCode);
        Assert.False(result.Succeeded);
        Assert.False(result.Permanent);
        Assert.Equal(300, result.RetryAfterSeconds);
    }

    [Fact]
    public void QueuedGitHubIssueMessage_CompressedEnvelopeStaysUnder45KbEvenFor65000CharHighEntropyBody()
    {
        // High-entropy random ASCII characters resist GZip compression to stress the 45 KB ceiling.
        var rng = new Random(12345);
        var chars = new char[FeedbackRelayProcessor.MaxBodyLength];
        for (var i = 0; i < chars.Length; i++)
        {
            chars[i] = (char)rng.Next(33, 126);
        }

        var message = new QueuedGitHubIssueMessage(
            "benny-tordrup",
            "releases",
            "mdviewer",
            "[MarkdownViewer] Large report",
            new string(chars),
            ["project:mdviewer", "type:bug"],
            _timeProvider.GetUtcNow());

        var compressed = message.ToCompressedEnvelope();
        Assert.True(compressed.Length <= QueuedGitHubIssueMessage.MaxCompressedBytes);

        var roundTripped = QueuedGitHubIssueMessage.FromCompressedEnvelope(compressed);
        Assert.Equal(message.Owner, roundTripped.Owner);
        Assert.Equal(message.Repo, roundTripped.Repo);
        Assert.Equal(message.ProjectSlug, roundTripped.ProjectSlug);
        Assert.Equal(message.Title, roundTripped.Title);
        Assert.Equal(message.Labels, roundTripped.Labels);
        Assert.NotEmpty(roundTripped.Body);
    }

    [Fact]
    public async Task DeliverQueuedIssueAsync_AndDrainFunction_DeliverOn201_DropOn422_ThrowOn503()
    {
        var mode = HttpStatusCode.Created;
        var handler = new RecordingHttpMessageHandler(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_token_1", _timeProvider.GetUtcNow().AddHours(1));
            }

            return mode == HttpStatusCode.Created
                ? CreateIssueCreatedResponse(105, "https://github.com/benny-tordrup/releases/issues/105")
                : new HttpResponseMessage(mode);
        });
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);
        var drainFunction = new FeedbackOutboxDrainFunction(processor);

        var queued = new QueuedGitHubIssueMessage(
            "benny-tordrup",
            "releases",
            "mdviewer",
            "[MarkdownViewer] Queued issue",
            "### Application / Project\n\nMarkdownViewer",
            ["project:mdviewer", "type:bug"],
            _timeProvider.GetUtcNow());

        // End-to-end via FeedbackOutboxDrainFunction on 201 Created
        await drainFunction.RunAsync(queued.ToCompressedEnvelope(), TestContext.Current.CancellationToken);

        // 422 UnprocessableEntity -> drops without throwing
        mode = HttpStatusCode.UnprocessableEntity;
        await processor.DeliverQueuedIssueAsync(queued, TestContext.Current.CancellationToken);

        // 503 ServiceUnavailable -> throws so Azure Functions retries / dead-letters to poison queue
        mode = HttpStatusCode.ServiceUnavailable;
        await Assert.ThrowsAsync<HttpRequestException>(() =>
            processor.DeliverQueuedIssueAsync(queued, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task FeedbackSubmissionRelayFunction_StampsRelaySignatureAndRetryAfterHeaders()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(
            handler,
            outbox,
            new Dictionary<string, string?> { ["RELAY_ENABLED"] = "false" });
        var function = new FeedbackSubmissionRelayFunction(processor);

        var context = CreateFunctionContext();
        var req = new TestHttpRequestData(context, CreatePayloadBytes());
        req.Headers.Add("X-Forwarded-For", "198.51.100.42, 203.0.113.99:54321");

        var response = await function.RunAsync(req, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.True(response.Headers.TryGetValues(FeedbackSubmissionRelayFunction.RelaySignatureHeaderName, out var sigValues));
        Assert.Equal("1", Assert.Single(sigValues));
        Assert.True(response.Headers.TryGetValues("Retry-After", out var retryValues));
        Assert.Equal("300", Assert.Single(retryValues));
    }

    [Fact]
    public async Task FeedbackSubmissionRelayFunction_On201_SerializesExpectedJsonBody()
    {
        var handler = CreateStandardGitHubHandler();
        var outbox = new InMemoryRelayOutboxQueue();
        using var processor = CreateProcessor(handler, outbox);
        var function = new FeedbackSubmissionRelayFunction(processor);

        var context = CreateFunctionContext();
        var req = new TestHttpRequestData(context, CreatePayloadBytes());
        req.Headers.Add("X-Azure-ClientIP", "203.0.113.7");

        var response = await function.RunAsync(req, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.True(response.Headers.TryGetValues(FeedbackSubmissionRelayFunction.RelaySignatureHeaderName, out var sigValues));
        Assert.Equal("1", Assert.Single(sigValues));

        response.Body.Position = 0;
        using var json = await JsonDocument.ParseAsync(response.Body, cancellationToken: TestContext.Current.CancellationToken);
        Assert.True(json.RootElement.GetProperty("succeeded").GetBoolean());
        Assert.False(json.RootElement.GetProperty("queued").GetBoolean());
        Assert.Equal(42, json.RootElement.GetProperty("issueNumber").GetInt32());
        Assert.Equal("https://github.com/benny-tordrup/releases/issues/42", json.RootElement.GetProperty("issueUrl").GetString());
    }

    [Fact]
    public void ResolveCallerIp_PrefersAzureClientIp_UsesRightmostForwardedIpAndStripsPort()
    {
        var headers1 = new HttpHeadersCollection();
        headers1.Add("X-Azure-ClientIP", "203.0.113.5");
        headers1.Add("X-Forwarded-For", "198.51.100.1, 198.51.100.2:443");
        Assert.Equal("203.0.113.5", FeedbackSubmissionRelayFunction.ResolveCallerIp(headers1));

        var headers2 = new HttpHeadersCollection();
        headers2.Add("X-Forwarded-For", "198.51.100.99, 203.0.113.42:54321");
        Assert.Equal("203.0.113.42", FeedbackSubmissionRelayFunction.ResolveCallerIp(headers2));

        var headers3 = new HttpHeadersCollection();
        headers3.Add("X-Forwarded-For", "[2001:db8::1]:12345");
        Assert.Equal("2001:db8::1", FeedbackSubmissionRelayFunction.ResolveCallerIp(headers3));

        var headers4 = new HttpHeadersCollection();
        headers4.Add("X-Forwarded-For", "not-an-ip-spoofed-value");
        Assert.Equal("unknown", FeedbackSubmissionRelayFunction.ResolveCallerIp(headers4));
    }

    private FeedbackRelayProcessor CreateProcessor(
        HttpMessageHandler handler,
        IRelayOutboxQueue outboxQueue,
        IDictionary<string, string?>? overrides = null,
        IGitHubAppPrivateKeyProvider? privateKeyProvider = null)
    {
        var settings = new Dictionary<string, string?>
        {
            ["RELAY_ENABLED"] = "true",
            ["GITHUB_APP_ID"] = "999001",
            ["GITHUB_INSTALLATION_ID"] = "888002",
            ["INTAKE_REPO_OWNER"] = "benny-tordrup",
            ["INTAKE_REPO_NAME"] = "releases",
            ["ALLOWED_PROJECTS"] = "mdviewer,lektieplanner,bestoframework",
            ["MAX_REQUESTS_PER_IP_PER_HOUR"] = "20"
        };

        if (overrides is not null)
        {
            foreach (var kvp in overrides)
            {
                settings[kvp.Key] = kvp.Value;
            }
        }

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(settings)
            .Build();

        var httpClient = new HttpClient(handler);
        _disposables.Add(httpClient);

        return new FeedbackRelayProcessor(
            httpClient,
            config,
            privateKeyProvider ?? new StaticPemPrivateKeyProvider(_pem),
            outboxQueue,
            _timeProvider,
            TimeSpan.Zero);
    }

    private RecordingHttpMessageHandler CreateStandardGitHubHandler() =>
        new(req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/access_tokens", StringComparison.Ordinal))
            {
                return CreateTokenResponse("ghs_default_token", _timeProvider.GetUtcNow().AddHours(1));
            }

            return CreateIssueCreatedResponse(42, "https://github.com/benny-tordrup/releases/issues/42");
        });

    private static HttpResponseMessage CreateTokenResponse(string token, DateTimeOffset expiresAt) =>
        new(HttpStatusCode.Created)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(new { token, expires_at = expiresAt }),
                Encoding.UTF8,
                "application/json")
        };

    private static HttpResponseMessage CreateIssueCreatedResponse(int number, string htmlUrl) =>
        new(HttpStatusCode.Created)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(new { id = 123456L, number, html_url = htmlUrl, state = "open" }),
                Encoding.UTF8,
                "application/json")
        };

    private static byte[] CreatePayloadBytes(
        string projectSlug = "mdviewer",
        string title = "[MarkdownViewer] Split View",
        string body = "### Application / Project\n\nMarkdownViewer",
        string[]? labels = null) =>
        JsonSerializer.SerializeToUtf8Bytes(new
        {
            projectSlug,
            title,
            body,
            labels = labels ?? ["project:mdviewer", "type:enhancement"]
        });

    private RelayIncomingRequest CreateIncomingRequest(
        string callerIp = "198.51.100.1",
        string? clientKey = null,
        string projectSlug = "mdviewer",
        string title = "[MarkdownViewer] Split View",
        string body = "### Application / Project\n\nMarkdownViewer",
        string[]? labels = null)
    {
        var bytes = CreatePayloadBytes(projectSlug, title, body, labels);
        var stream = new MemoryStream(bytes);
        _disposables.Add(stream);
        return new RelayIncomingRequest(callerIp, clientKey, bytes.Length, stream);
    }

    private static byte[] Base64UrlDecode(string input)
    {
        var padded = input.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            _ => padded
        };
        return Convert.FromBase64String(padded);
    }

    private FunctionContext CreateFunctionContext()
    {
        var services = new ServiceCollection();
        services.AddOptions<WorkerOptions>().Configure(o => o.Serializer = new JsonObjectSerializer());
        var provider = services.BuildServiceProvider();
        _disposables.Add(provider);
        return new TestFunctionContext(provider);
    }

    private sealed class StaticPemPrivateKeyProvider(string pem) : IGitHubAppPrivateKeyProvider
    {
        public ValueTask<string> GetPrivateKeyPemAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(pem);
    }

    private sealed class FailingPrivateKeyProvider : IGitHubAppPrivateKeyProvider
    {
        public ValueTask<string> GetPrivateKeyPemAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromException<string>(new InvalidOperationException("Simulated Key Vault outage."));
    }

    private sealed class InMemoryRelayOutboxQueue : IRelayOutboxQueue
    {
        public List<QueuedGitHubIssueMessage> Messages { get; } = [];

        public Task EnqueueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default)
        {
            Messages.Add(message);
            return Task.CompletedTask;
        }
    }

    private sealed class FailingRelayOutboxQueue : IRelayOutboxQueue
    {
        public Task EnqueueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default) =>
            Task.FromException(new InvalidOperationException("Simulated Azure Storage Queue outage."));
    }

    private sealed class FakeTimeProvider(DateTimeOffset initialUtc) : TimeProvider
    {
        private DateTimeOffset _utcNow = initialUtc;

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
    }

    private sealed record RecordedHttpRequest(HttpMethod Method, Uri? Uri, string? Body);

    private sealed class RecordingHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public List<RecordedHttpRequest> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is not null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : null;
            Requests.Add(new RecordedHttpRequest(request.Method, request.RequestUri, body));
            return responder(request);
        }
    }

    private sealed class NonSeekableStream(byte[] data) : Stream
    {
        private int _position;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var remaining = data.Length - _position;
            if (remaining <= 0)
            {
                return 0;
            }

            var toCopy = Math.Min(count, remaining);
            Buffer.BlockCopy(data, _position, buffer, offset, toCopy);
            _position += toCopy;
            return toCopy;
        }

        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class TestFunctionContext(IServiceProvider instanceServices) : FunctionContext
    {
        public override string InvocationId => Guid.NewGuid().ToString("N");
        public override string FunctionId => "SubmitFeedbackIssue";
        public override TraceContext TraceContext => null!;
        public override BindingContext BindingContext => null!;
        public override RetryContext RetryContext => null!;
        public override IServiceProvider InstanceServices { get; set; } = instanceServices;
        public override FunctionDefinition FunctionDefinition => null!;
        public override IDictionary<object, object> Items { get; set; } = new Dictionary<object, object>();
        public override IInvocationFeatures Features => null!;
    }

    private sealed class TestHttpRequestData(FunctionContext functionContext, byte[] body) : HttpRequestData(functionContext)
    {
        public override Stream Body { get; } = new MemoryStream(body);
        public override HttpHeadersCollection Headers { get; } = [];
        public override IReadOnlyCollection<IHttpCookie> Cookies => [];
        public override Uri Url => new("https://localhost/api/feedback/submit");
        public override IEnumerable<ClaimsIdentity> Identities => [];
        public override string Method => "POST";

        public override HttpResponseData CreateResponse() => new TestHttpResponseData(FunctionContext);
    }

    private sealed class TestHttpResponseData(FunctionContext functionContext) : HttpResponseData(functionContext)
    {
        public override HttpStatusCode StatusCode { get; set; }
        public override HttpHeadersCollection Headers { get; set; } = [];
        public override Stream Body { get; set; } = new MemoryStream();
        public override HttpCookies Cookies => null!;
    }
}
