using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Models;
using BennyTordrup.FeedbackRelay.Services;
using Microsoft.Azure.Functions.Worker;

namespace BennyTordrup.FeedbackRelay.Functions;

public sealed class FeedbackOutboxDrainFunction(
    FeedbackRelayProcessor processor,
    IPqcOutboxKeyProvider? pqcKeyProvider = null)
{
    [Function("DrainFeedbackOutbox")]
    public async Task RunAsync(
        [QueueTrigger(AzureStorageRelayOutboxQueue.DefaultQueueName, Connection = "AzureWebJobsStorage")] byte[] compressedPayload,
        CancellationToken cancellationToken)
    {
        var message = await QueuedGitHubIssueMessage.DecodeFromOutboxAsync(
            compressedPayload,
            pqcKeyProvider,
            cancellationToken).ConfigureAwait(false);

        await processor.DeliverQueuedIssueAsync(message, cancellationToken).ConfigureAwait(false);
    }
}
