using Azure.Storage.Queues;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Models;
using Microsoft.Extensions.Configuration;

namespace BennyTordrup.FeedbackRelay.Services;

public sealed class AzureStorageRelayOutboxQueue : IRelayOutboxQueue
{
    public const string DefaultQueueName = "feedback-outbox";
    private readonly QueueClient _queueClient;
    private readonly IPqcOutboxKeyProvider? _pqcKeyProvider;
    private volatile bool _ensuredCreated;

    public AzureStorageRelayOutboxQueue(IConfiguration configuration, IPqcOutboxKeyProvider? pqcKeyProvider = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        var connectionString = configuration["AzureWebJobsStorage"];
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException("AzureWebJobsStorage is not configured.");
        }

        _pqcKeyProvider = pqcKeyProvider;

        // Base64 encoding is required so Azure Functions [QueueTrigger] binds byte[] cleanly.
        _queueClient = new QueueClient(
            connectionString,
            DefaultQueueName,
            new QueueClientOptions { MessageEncoding = QueueMessageEncoding.Base64 });
    }

    public async Task EnqueueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);

        if (!_ensuredCreated)
        {
            await _queueClient.CreateIfNotExistsAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            _ensuredCreated = true;
        }

        var encodedBytes = await message.EncodeForOutboxAsync(_pqcKeyProvider, cancellationToken).ConfigureAwait(false);
        await _queueClient.SendMessageAsync(new BinaryData(encodedBytes), cancellationToken: cancellationToken).ConfigureAwait(false);
    }
}
