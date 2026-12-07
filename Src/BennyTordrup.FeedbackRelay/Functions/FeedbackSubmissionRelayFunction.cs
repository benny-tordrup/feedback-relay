using System.Globalization;
using System.Net;
using BennyTordrup.FeedbackRelay.Services;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace BennyTordrup.FeedbackRelay.Functions;

public sealed class FeedbackSubmissionRelayFunction(FeedbackRelayProcessor processor)
{
    public const string ClientKeyHeaderName = "X-Benny-Tordrup-Client-Key";
    public const string RelaySignatureHeaderName = "X-Benny-Tordrup-Relay";
    public const string PayloadEncryptionHeaderName = "X-Benny-Tordrup-Payload-Encryption";

    [Function("SubmitFeedbackIssue")]
    public async Task<HttpResponseData> RunAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/submit")] HttpRequestData req,
        CancellationToken cancellationToken)
    {
        var callerIp = ResolveCallerIp(req.Headers);
        var providedKey = req.Headers.TryGetValues(ClientKeyHeaderName, out var keys)
            ? keys.FirstOrDefault()
            : null;
        var contentLength = req.Headers.TryGetValues("Content-Length", out var clVals) &&
                            long.TryParse(clVals.FirstOrDefault(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedLen)
            ? parsedLen
            : (long?)null;
        var payloadEncryption = req.Headers.TryGetValues(PayloadEncryptionHeaderName, out var encVals)
            ? encVals.FirstOrDefault()
            : null;

        var result = await processor.ProcessAsync(
            new RelayIncomingRequest(callerIp, providedKey, contentLength, req.Body, payloadEncryption),
            cancellationToken).ConfigureAwait(false);

        var response = req.CreateResponse(result.StatusCode);
        response.Headers.Add(RelaySignatureHeaderName, "1");
        if (result.RetryAfterSeconds is > 0)
        {
            response.Headers.Add("Retry-After", result.RetryAfterSeconds.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (result.Succeeded)
        {
            await response.WriteAsJsonAsync(
                new { succeeded = true, queued = result.Queued, issueNumber = result.IssueNumber, issueUrl = result.IssueUrl },
                cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await response.WriteAsJsonAsync(
                new { succeeded = false, permanent = result.Permanent, error = result.Error },
                cancellationToken).ConfigureAwait(false);
        }

        return response;
    }

    internal static string ResolveCallerIp(HttpHeadersCollection headers)
    {
        if (headers.TryGetValues("X-Azure-ClientIP", out var azureIps) &&
            TryNormalizeIp(azureIps.FirstOrDefault(), out var azureIp))
        {
            return azureIp;
        }

        if (headers.TryGetValues("X-Forwarded-For", out var xffValues))
        {
            // Azure App Service / Functions appends the immediate peer IP (often with :port) on the right.
            var lastHeader = xffValues.LastOrDefault();
            if (!string.IsNullOrWhiteSpace(lastHeader))
            {
                var rightmost = lastHeader.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
                if (TryNormalizeIp(rightmost, out var normalized))
                {
                    return normalized;
                }
            }
        }

        return "unknown";
    }

    private static bool TryNormalizeIp(string? raw, out string normalized)
    {
        normalized = "unknown";
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 64)
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (IPEndPoint.TryParse(trimmed, out var endPoint))
        {
            normalized = endPoint.Address.ToString();
            return true;
        }

        if (IPAddress.TryParse(trimmed, out var address))
        {
            normalized = address.ToString();
            return true;
        }

        return false;
    }
}
