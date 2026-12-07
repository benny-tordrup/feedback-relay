using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using BennyTordrup.FeedbackRelay.Abstractions;
using Microsoft.Extensions.Configuration;

namespace BennyTordrup.FeedbackRelay.Services;

public sealed class KeyVaultGitHubAppPrivateKeyProvider(IConfiguration configuration) : IGitHubAppPrivateKeyProvider, IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private volatile string? _cachedPem;

    public async ValueTask<string> GetPrivateKeyPemAsync(CancellationToken cancellationToken = default)
    {
        var cached = _cachedPem;
        if (cached is not null)
        {
            return cached;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cached = _cachedPem;
            if (cached is not null)
            {
                return cached;
            }

            var kvUriRaw = configuration["KEY_VAULT_URI"];
            if (string.IsNullOrWhiteSpace(kvUriRaw) ||
                !Uri.TryCreate(kvUriRaw.Trim(), UriKind.Absolute, out var kvUri) ||
                !string.Equals(kvUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("KEY_VAULT_URI must be a valid HTTPS URI.");
            }

            var secretName = configuration["KEY_VAULT_PEM_SECRET_NAME"];
            if (string.IsNullOrWhiteSpace(secretName))
            {
                secretName = "github-app-private-key-pem";
            }

            var client = new SecretClient(kvUri, new DefaultAzureCredential());
            var secret = await client.GetSecretAsync(secretName, cancellationToken: cancellationToken).ConfigureAwait(false);
            var pemValue = secret.Value.Value;
            if (string.IsNullOrWhiteSpace(pemValue))
            {
                throw new InvalidOperationException($"Key Vault secret '{secretName}' is empty.");
            }

            _cachedPem = pemValue;
            return pemValue;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose() => _gate.Dispose();
}
