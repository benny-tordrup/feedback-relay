using BennyTordrup.FeedbackRelay.Models;

namespace BennyTordrup.FeedbackRelay.Abstractions;

public interface IRelayOutboxQueue
{
    Task EnqueueAsync(QueuedGitHubIssueMessage message, CancellationToken cancellationToken = default);
}
