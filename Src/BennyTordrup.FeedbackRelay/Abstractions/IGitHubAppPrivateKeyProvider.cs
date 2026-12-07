namespace BennyTordrup.FeedbackRelay.Abstractions;

public interface IGitHubAppPrivateKeyProvider
{
    ValueTask<string> GetPrivateKeyPemAsync(CancellationToken cancellationToken = default);
}
