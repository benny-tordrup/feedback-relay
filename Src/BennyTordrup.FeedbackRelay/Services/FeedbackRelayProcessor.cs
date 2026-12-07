using System.Buffers;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Models;
using BennyTordrup.FeedbackRelay.Security;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace BennyTordrup.FeedbackRelay.Services;

public sealed record RelayIncomingRequest(
    string CallerIp,
    string? ProvidedClientKey,
    long? ContentLength,
    Stream BodyStream,
    string? PayloadEncryption = null);

public sealed record RelayProcessResult(
    HttpStatusCode StatusCode,
    bool Succeeded,
    bool Queued = false,
    int? IssueNumber = null,
    string? IssueUrl = null,
    string? Error = null,
    bool Permanent = false,
    int? RetryAfterSeconds = null);

public sealed class FeedbackRelayProcessor : IDisposable
{
    public const int MaxPayloadBytes = 96 * 1024;
    public const int MaxTitleLength = 256;
    public const int MaxBodyLength = 65_000;
    public const int MaxLabelLength = 50;

    private const int IpWindowPruneThreshold = 4096;

    private static readonly JsonSerializerOptions RelaySerializerOptions = new(JsonSerializerDefaults.Web);

    private readonly ConcurrentDictionary<string, IpRateWindow> _ipWindow = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _tokenGate = new(1, 1);
    private readonly HttpClient _httpClient;
    private readonly IConfiguration _configuration;
    private readonly IGitHubAppPrivateKeyProvider _privateKeyProvider;
    private readonly IRelayOutboxQueue _outboxQueue;
    private readonly IPqcOutboxKeyProvider? _pqcKeyProvider;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _transientRetryDelay;
    private readonly ILogger? _logger;
    private CachedInstallationToken? _cachedToken;
    private int _isPruning;

    internal static ReadOnlySpan<byte> IngressEnvelopeAad => "BennyTordrup.FeedbackRelay.Ingress.v1"u8;

    public FeedbackRelayProcessor(
        HttpClient httpClient,
        IConfiguration configuration,
        IGitHubAppPrivateKeyProvider privateKeyProvider,
        IRelayOutboxQueue outboxQueue,
        TimeProvider? timeProvider = null,
        TimeSpan? transientRetryDelay = null,
        ILogger<FeedbackRelayProcessor>? logger = null,
        IPqcOutboxKeyProvider? pqcKeyProvider = null)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(privateKeyProvider);
        ArgumentNullException.ThrowIfNull(outboxQueue);

        _httpClient = httpClient;
        _configuration = configuration;
        _privateKeyProvider = privateKeyProvider;
        _outboxQueue = outboxQueue;
        _pqcKeyProvider = pqcKeyProvider;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _transientRetryDelay = transientRetryDelay ?? TimeSpan.FromMilliseconds(800);
        _logger = logger;
    }

    public async Task<RelayProcessResult> ProcessAsync(RelayIncomingRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var relayEnabledRaw = _configuration["RELAY_ENABLED"];
        if (string.Equals(relayEnabledRaw, "false", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(relayEnabledRaw, "0", StringComparison.Ordinal))
        {
            return Failure(
                HttpStatusCode.ServiceUnavailable,
                "Feedback intake is temporarily paused for maintenance.",
                permanent: false,
                retryAfterSeconds: 300);
        }

        var configuredKeysRaw = FirstNonWhiteSpace(
            _configuration["BENNY_TORDRUP_RELAY_CLIENT_KEYS"],
            _configuration["BENNY_TORDRUP_RELAY_CLIENT_KEY"]);
        if (configuredKeysRaw is not null &&
            !MatchesAnyClientKey(request.ProvidedClientKey, configuredKeysRaw))
        {
            return Failure(HttpStatusCode.Unauthorized, "Invalid client key.", permanent: true);
        }

        var maxPerHour = int.TryParse(
            _configuration["MAX_REQUESTS_PER_IP_PER_HOUR"],
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out var parsedLimit) && parsedLimit > 0
            ? parsedLimit
            : 20;

        if (!TryAllowIpRequest(string.IsNullOrWhiteSpace(request.CallerIp) ? "unknown" : request.CallerIp, maxPerHour, out var retryAfterSeconds))
        {
            return Failure(
                HttpStatusCode.TooManyRequests,
                "Hourly feedback rate limit exceeded.",
                permanent: false,
                retryAfterSeconds: retryAfterSeconds);
        }

        if (request.ContentLength is > MaxPayloadBytes ||
            (request.BodyStream.CanSeek && request.BodyStream.Length > MaxPayloadBytes))
        {
            return Failure(HttpStatusCode.BadRequest, "Payload exceeds maximum allowed size.", permanent: true);
        }

        var initialCapacity = request.ContentLength is > 0 and <= MaxPayloadBytes
            ? (int)request.ContentLength.Value
            : 0;
        var rawBody = await ReadBoundedBytesAsync(request.BodyStream, MaxPayloadBytes, initialCapacity, cancellationToken).ConfigureAwait(false);
        if (rawBody is null)
        {
            return Failure(HttpStatusCode.BadRequest, "Payload exceeds maximum allowed size.", permanent: true);
        }

        if (string.Equals(request.PayloadEncryption, "pqc1", StringComparison.OrdinalIgnoreCase) ||
            CrossPlatformHybridEncryptor.IsHybridEnvelope(rawBody))
        {
            if (_pqcKeyProvider is not { IsEnabled: true })
            {
                return Failure(HttpStatusCode.BadRequest, "PQC payload encryption is not enabled on this relay.", permanent: true);
            }

            PqcOutboxKeyRing? keyRing;
            try
            {
                keyRing = await _pqcKeyProvider.GetKeyRingAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger?.LogError(ex, "Failed to retrieve PQC key ring from Key Vault while decrypting ingress payload.");
                return Failure(
                    HttpStatusCode.ServiceUnavailable,
                    "PQC key material is temporarily unavailable.",
                    permanent: false,
                    retryAfterSeconds: 300);
            }

            if (keyRing is null)
            {
                return Failure(HttpStatusCode.BadRequest, "PQC payload encryption is not enabled on this relay.", permanent: true);
            }

            try
            {
                rawBody = keyRing.Decrypt(rawBody, IngressEnvelopeAad);
            }
            catch (CryptographicException)
            {
                return Failure(HttpStatusCode.BadRequest, "Invalid PQC-encrypted payload.", permanent: true);
            }
        }

        RelayIssueRequest? payload;
        try
        {
            payload = JsonSerializer.Deserialize<RelayIssueRequest>(rawBody, RelaySerializerOptions);
        }
        catch (JsonException)
        {
            return Failure(HttpStatusCode.BadRequest, "Malformed JSON payload.", permanent: true);
        }

        var allowedProjects = ParseAllowedProjects(_configuration["ALLOWED_PROJECTS"]);
        if (payload is null ||
            string.IsNullOrWhiteSpace(payload.ProjectSlug) ||
            !allowedProjects.Contains(payload.ProjectSlug.Trim()))
        {
            return Failure(HttpStatusCode.Forbidden, "Unknown or disallowed projectSlug.", permanent: true);
        }

        if (string.IsNullOrWhiteSpace(payload.Title) || payload.Title.Length > MaxTitleLength ||
            string.IsNullOrWhiteSpace(payload.Body) || payload.Body.Length > MaxBodyLength)
        {
            return Failure(HttpStatusCode.BadRequest, "Title or body length is out of bounds.", permanent: true);
        }

        var normalizedSlug = payload.ProjectSlug.Trim();
        var expectedProjectLabel = $"project:{normalizedSlug}";
        var safeLabels = (payload.Labels ?? [])
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Select(l => l.Trim())
            .Where(l => l.Length <= MaxLabelLength &&
                        (string.Equals(l, expectedProjectLabel, StringComparison.OrdinalIgnoreCase) ||
                         l.StartsWith("type:", StringComparison.OrdinalIgnoreCase)))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .ToArray();

        var owner = FirstNonWhiteSpace(_configuration["INTAKE_REPO_OWNER"], "benny-tordrup")!;
        var repo = FirstNonWhiteSpace(_configuration["INTAKE_REPO_NAME"], "releases")!;
        var normalizedTitle = payload.Title.Trim();

        var upstream = await TryCreateGitHubIssueWithRetryAsync(
            owner,
            repo,
            normalizedTitle,
            payload.Body,
            safeLabels,
            cancellationToken).ConfigureAwait(false);

        if (upstream.Kind == GitHubUpstreamOutcomeKind.Created)
        {
            return new RelayProcessResult(
                HttpStatusCode.Created,
                Succeeded: true,
                Queued: false,
                IssueNumber: upstream.IssueNumber,
                IssueUrl: upstream.IssueUrl);
        }

        if (upstream.Kind == GitHubUpstreamOutcomeKind.PermanentValidationError)
        {
            return Failure(HttpStatusCode.BadRequest, upstream.ErrorMessage ?? "GitHub rejected the issue payload.", permanent: true);
        }

        try
        {
            await _outboxQueue.EnqueueAsync(
                new QueuedGitHubIssueMessage(
                    owner,
                    repo,
                    normalizedSlug,
                    normalizedTitle,
                    payload.Body,
                    safeLabels,
                    _timeProvider.GetUtcNow()),
                cancellationToken).ConfigureAwait(false);

            _logger?.LogWarning(
                "GitHub upstream failed ({Error}); durably queued issue for {ProjectSlug} into feedback-outbox.",
                upstream.ErrorMessage,
                normalizedSlug);

            return new RelayProcessResult(HttpStatusCode.Accepted, Succeeded: true, Queued: true);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogCritical(ex, "Both GitHub upstream and Azure Storage Queue outbox failed for {ProjectSlug}.", normalizedSlug);
            return Failure(
                HttpStatusCode.ServiceUnavailable,
                "Relay upstream and queue storage are temporarily unavailable.",
                permanent: false,
                retryAfterSeconds: 300);
        }
    }

    public async Task DeliverQueuedIssueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);

        var outcome = await TryCreateGitHubIssueWithRetryAsync(
            message.Owner,
            message.Repo,
            message.Title,
            message.Body,
            message.Labels,
            cancellationToken).ConfigureAwait(false);

        if (outcome.Kind == GitHubUpstreamOutcomeKind.Created)
        {
            _logger?.LogInformation("Delivered queued feedback issue #{IssueNumber} for {ProjectSlug}.", outcome.IssueNumber, message.ProjectSlug);
            return;
        }

        if (outcome.Kind == GitHubUpstreamOutcomeKind.PermanentValidationError)
        {
            _logger?.LogError("Dropping queued issue for {ProjectSlug} due to permanent GitHub validation rejection: {Error}", message.ProjectSlug, outcome.ErrorMessage);
            return;
        }

        throw new HttpRequestException($"Deferred GitHub delivery failed for {message.ProjectSlug}: {outcome.ErrorMessage}");
    }

    private static async Task<byte[]?> ReadBoundedBytesAsync(
        Stream stream,
        int maxBytes,
        int initialCapacity,
        CancellationToken cancellationToken)
    {
        using var buffer = initialCapacity > 0 ? new MemoryStream(initialCapacity) : new MemoryStream();
        var chunk = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            var totalRead = 0;
            while (true)
            {
                var remaining = maxBytes - totalRead + 1;
                var toRead = Math.Min(chunk.Length, remaining);
                var bytesRead = await stream.ReadAsync(chunk.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    break;
                }

                totalRead += bytesRead;
                if (totalRead > maxBytes)
                {
                    return null;
                }

                buffer.Write(chunk, 0, bytesRead);
            }

            return buffer.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }
    }

    private async Task<GitHubUpstreamOutcome> TryCreateGitHubIssueWithRetryAsync(
        string owner,
        string repo,
        string title,
        string body,
        string[] labels,
        CancellationToken cancellationToken)
    {
        var refreshedTokenOn401 = false;
        var retriedTransient = false;
        var escapedOwner = Uri.EscapeDataString(owner.Trim());
        var escapedRepo = Uri.EscapeDataString(repo.Trim());

        while (true)
        {
            try
            {
                var token = await GetOrMintInstallationTokenAsync(repo.Trim(), cancellationToken).ConfigureAwait(false);
                using var ghReq = new HttpRequestMessage(HttpMethod.Post, $"https://api.github.com/repos/{escapedOwner}/{escapedRepo}/issues");
                ghReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                ghReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                ghReq.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
                ghReq.Headers.UserAgent.ParseAdd("benny-tordrup-feedback-relay/1.0");
                ghReq.Content = new StringContent(
                    JsonSerializer.Serialize(new { title, body, labels }),
                    Encoding.UTF8,
                    "application/json");

                using var ghResp = await _httpClient.SendAsync(ghReq, cancellationToken).ConfigureAwait(false);

                if (ghResp.StatusCode == HttpStatusCode.Created)
                {
                    await using var responseStream = await ghResp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                    using var ghJson = await JsonDocument.ParseAsync(responseStream, cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (ghJson.RootElement.TryGetProperty("number", out var numProp) &&
                        numProp.TryGetInt32(out var issueNumber) &&
                        issueNumber > 0 &&
                        ghJson.RootElement.TryGetProperty("html_url", out var urlProp) &&
                        urlProp.GetString() is { Length: > 0 } issueUrl)
                    {
                        return new GitHubUpstreamOutcome(GitHubUpstreamOutcomeKind.Created, issueNumber, issueUrl, null);
                    }

                    return new GitHubUpstreamOutcome(GitHubUpstreamOutcomeKind.TransientError, null, null, "GitHub 201 response missed expected number/html_url fields.");
                }

                var requestId = ghResp.Headers.TryGetValues("X-GitHub-Request-Id", out var requestIds)
                    ? requestIds.FirstOrDefault()
                    : null;

                if (ghResp.StatusCode == HttpStatusCode.Unauthorized && !refreshedTokenOn401)
                {
                    _logger?.LogWarning(
                        "GitHub returned HTTP 401 (X-GitHub-Request-Id: {RequestId}); refreshing cached installation token and retrying once.",
                        requestId ?? "none");
                    refreshedTokenOn401 = true;
                    await InvalidateInstallationTokenAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }

                if (ghResp.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.UnprocessableEntity)
                {
                    _logger?.LogWarning(
                        "GitHub rejected issue payload with HTTP {StatusCode} (X-GitHub-Request-Id: {RequestId}).",
                        (int)ghResp.StatusCode,
                        requestId ?? "none");
                    return new GitHubUpstreamOutcome(
                        GitHubUpstreamOutcomeKind.PermanentValidationError,
                        null,
                        null,
                        $"GitHub rejected payload with HTTP {(int)ghResp.StatusCode}.");
                }

                if (!retriedTransient && IsTransientGitHubStatus(ghResp.StatusCode))
                {
                    _logger?.LogWarning(
                        "GitHub returned transient HTTP {StatusCode} (X-GitHub-Request-Id: {RequestId}); retrying once after {DelayMs} ms.",
                        (int)ghResp.StatusCode,
                        requestId ?? "none",
                        (int)_transientRetryDelay.TotalMilliseconds);
                    retriedTransient = true;
                    if (_transientRetryDelay > TimeSpan.Zero)
                    {
                        await Task.Delay(_transientRetryDelay, _timeProvider, cancellationToken).ConfigureAwait(false);
                    }

                    continue;
                }

                return new GitHubUpstreamOutcome(
                    GitHubUpstreamOutcomeKind.TransientError,
                    null,
                    null,
                    $"GitHub returned HTTP {(int)ghResp.StatusCode}.");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (!retriedTransient)
                {
                    _logger?.LogWarning(
                        ex,
                        "GitHub upstream call failed transiently; retrying once after {DelayMs} ms.",
                        (int)_transientRetryDelay.TotalMilliseconds);
                    retriedTransient = true;
                    if (_transientRetryDelay > TimeSpan.Zero)
                    {
                        await Task.Delay(_transientRetryDelay, _timeProvider, cancellationToken).ConfigureAwait(false);
                    }

                    continue;
                }

                return new GitHubUpstreamOutcome(GitHubUpstreamOutcomeKind.TransientError, null, null, ex.Message);
            }
        }
    }

    private static bool IsTransientGitHubStatus(HttpStatusCode status) =>
        status is HttpStatusCode.RequestTimeout
            or HttpStatusCode.TooManyRequests
            or HttpStatusCode.InternalServerError
            or HttpStatusCode.BadGateway
            or HttpStatusCode.ServiceUnavailable
            or HttpStatusCode.GatewayTimeout;

    private async Task InvalidateInstallationTokenAsync(CancellationToken cancellationToken)
    {
        await _tokenGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Volatile.Write(ref _cachedToken, null);
        }
        finally
        {
            _tokenGate.Release();
        }
    }

    internal static string CreateGitHubAppJwt(string appId, string rsaPem, DateTimeOffset nowUtc)
    {
        var now = nowUtc.ToUnixTimeSeconds();
        var header = Base64Url.EncodeToString("""{"alg":"RS256","typ":"JWT"}"""u8);
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            iat = now - 60,
            exp = now + 540,
            iss = appId.Trim()
        });
        var payload = Base64Url.EncodeToString(payloadBytes);
        var signingInput = $"{header}.{payload}";

        using var rsa = RSA.Create();
        rsa.ImportFromPem(rsaPem);
        var signature = rsa.SignData(
            Encoding.ASCII.GetBytes(signingInput),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        return $"{signingInput}.{Base64Url.EncodeToString(signature)}";
    }

    private static string? FirstNonWhiteSpace(string? first, string? fallback)
    {
        if (!string.IsNullOrWhiteSpace(first))
        {
            return first.Trim();
        }

        return !string.IsNullOrWhiteSpace(fallback) ? fallback.Trim() : null;
    }

    private static RelayProcessResult Failure(
        HttpStatusCode status,
        string error,
        bool permanent = false,
        int? retryAfterSeconds = null) =>
        new(status, Succeeded: false, Queued: false, Error: error, Permanent: permanent, RetryAfterSeconds: retryAfterSeconds);

    private static bool MatchesAnyClientKey(string? providedKey, string configuredKeysCsv)
    {
        if (string.IsNullOrWhiteSpace(providedKey))
        {
            return false;
        }

        var providedHash = SHA384.HashData(Encoding.UTF8.GetBytes(providedKey.Trim()));
        var matched = false;

        foreach (var candidate in configuredKeysCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var candidateHash = SHA384.HashData(Encoding.UTF8.GetBytes(candidate));
            matched |= CryptographicOperations.FixedTimeEquals(providedHash, candidateHash);
        }

        return matched;
    }

    private static HashSet<string> ParseAllowedProjects(string? rawCsv)
    {
        var source = string.IsNullOrWhiteSpace(rawCsv) ? "mdviewer,lektieplanner,bestoframework" : rawCsv;
        return source
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private async Task<string> GetOrMintInstallationTokenAsync(string repo, CancellationToken cancellationToken)
    {
        var now = _timeProvider.GetUtcNow();
        var cached = Volatile.Read(ref _cachedToken);
        if (cached is not null &&
            string.Equals(cached.Repo, repo, StringComparison.OrdinalIgnoreCase) &&
            now.AddMinutes(5) < cached.ExpiresAtUtc)
        {
            return cached.Token;
        }

        await _tokenGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            now = _timeProvider.GetUtcNow();
            cached = Volatile.Read(ref _cachedToken);
            if (cached is not null &&
                string.Equals(cached.Repo, repo, StringComparison.OrdinalIgnoreCase) &&
                now.AddMinutes(5) < cached.ExpiresAtUtc)
            {
                return cached.Token;
            }

            var pem = await _privateKeyProvider.GetPrivateKeyPemAsync(cancellationToken).ConfigureAwait(false);
            var appId = FirstNonWhiteSpace(_configuration["GITHUB_APP_ID"], null)
                ?? throw new InvalidOperationException("GITHUB_APP_ID is not configured.");
            var installationId = FirstNonWhiteSpace(_configuration["GITHUB_INSTALLATION_ID"], null)
                ?? throw new InvalidOperationException("GITHUB_INSTALLATION_ID is not configured.");
            var jwt = CreateGitHubAppJwt(appId, pem, now);

            using var ghReq = new HttpRequestMessage(
                HttpMethod.Post,
                $"https://api.github.com/app/installations/{Uri.EscapeDataString(installationId)}/access_tokens");
            ghReq.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            ghReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
            ghReq.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            ghReq.Headers.UserAgent.ParseAdd("benny-tordrup-feedback-relay/1.0");
            ghReq.Content = new StringContent(
                JsonSerializer.Serialize(new { repositories = new[] { repo }, permissions = new { issues = "write" } }),
                Encoding.UTF8,
                "application/json");

            using var ghResp = await _httpClient.SendAsync(ghReq, cancellationToken).ConfigureAwait(false);
            if (ghResp.StatusCode != HttpStatusCode.Created)
            {
                throw new HttpRequestException($"GitHub installation token minting returned HTTP {(int)ghResp.StatusCode}.");
            }

            await using var responseStream = await ghResp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var ghJson = await JsonDocument.ParseAsync(responseStream, cancellationToken: cancellationToken).ConfigureAwait(false);

            if (!ghJson.RootElement.TryGetProperty("token", out var tokenProp) ||
                tokenProp.GetString() is not { Length: > 0 } token ||
                !ghJson.RootElement.TryGetProperty("expires_at", out var expiresProp) ||
                !expiresProp.TryGetDateTimeOffset(out var expiresAtUtc))
            {
                throw new InvalidOperationException("GitHub installation token response did not contain valid token/expires_at fields.");
            }

            Volatile.Write(ref _cachedToken, new CachedInstallationToken(token, expiresAtUtc, repo));
            return token;
        }
        finally
        {
            _tokenGate.Release();
        }
    }

    private bool TryAllowIpRequest(string ip, int maxPerHour, out int retryAfterSeconds)
    {
        var now = _timeProvider.GetUtcNow();
        var cutoff = now.AddHours(-1);

        if (_ipWindow.Count > IpWindowPruneThreshold &&
            Interlocked.CompareExchange(ref _isPruning, 1, 0) == 0)
        {
            try
            {
                PruneStaleIpWindows(cutoff);
            }
            finally
            {
                Volatile.Write(ref _isPruning, 0);
            }
        }

        while (true)
        {
            var window = _ipWindow.GetOrAdd(ip, _ => new IpRateWindow());
            lock (window.SyncRoot)
            {
                if (window.Removed)
                {
                    continue;
                }

                while (window.Timestamps.Count > 0 && window.Timestamps.Peek() < cutoff)
                {
                    window.Timestamps.Dequeue();
                }

                if (window.Timestamps.Count >= maxPerHour)
                {
                    var oldest = window.Timestamps.Peek();
                    retryAfterSeconds = Math.Clamp((int)Math.Ceiling((oldest.AddHours(1) - now).TotalSeconds), 1, 3600);
                    return false;
                }

                window.Timestamps.Enqueue(now);
                retryAfterSeconds = 0;
                return true;
            }
        }
    }

    private void PruneStaleIpWindows(DateTimeOffset cutoff)
    {
        foreach (var kvp in _ipWindow)
        {
            var window = kvp.Value;
            lock (window.SyncRoot)
            {
                if (window.Removed)
                {
                    continue;
                }

                while (window.Timestamps.Count > 0 && window.Timestamps.Peek() < cutoff)
                {
                    window.Timestamps.Dequeue();
                }

                if (window.Timestamps.Count == 0)
                {
                    window.Removed = true;
                    _ipWindow.TryRemove(KeyValuePair.Create(kvp.Key, window));
                }
            }
        }
    }

    public void Dispose() => _tokenGate.Dispose();

    private sealed record CachedInstallationToken(string Token, DateTimeOffset ExpiresAtUtc, string Repo);

    private sealed class IpRateWindow
    {
        public Lock SyncRoot { get; } = new();
        public Queue<DateTimeOffset> Timestamps { get; } = new();
        public bool Removed { get; set; }
    }

    private enum GitHubUpstreamOutcomeKind
    {
        Created,
        TransientError,
        PermanentValidationError
    }

    private sealed record GitHubUpstreamOutcome(
        GitHubUpstreamOutcomeKind Kind,
        int? IssueNumber,
        string? IssueUrl,
        string? ErrorMessage);

    private sealed record RelayIssueRequest(
        [property: JsonPropertyName("projectSlug")] string? ProjectSlug,
        [property: JsonPropertyName("title")] string? Title,
        [property: JsonPropertyName("body")] string? Body,
        [property: JsonPropertyName("labels")] string[]? Labels);
}
