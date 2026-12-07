using System.Security.Cryptography;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Security;
using Microsoft.Extensions.Configuration;

namespace BennyTordrup.FeedbackRelay.Services;

public sealed class KeyVaultPqcOutboxKeyProvider(IConfiguration configuration) : IPqcOutboxKeyProvider, IDisposable
{
    public const string DefaultMlKemSecretName = "pqc-outbox-mlkem768-seed";
    public const string DefaultX25519SecretName = "pqc-outbox-x25519-key";

    private readonly SemaphoreSlim _gate = new(1, 1);
    private PqcOutboxKeyRing? _cachedKeyRing;
    private int _disposed;

    public bool IsEnabled
    {
        get
        {
            var raw = configuration["PQC_OUTBOX_ENABLED"];
            return string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(raw, "1", StringComparison.Ordinal);
        }
    }

    public async ValueTask<PqcOutboxKeyRing?> GetKeyRingAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (!IsEnabled)
        {
            return null;
        }

        var cached = Volatile.Read(ref _cachedKeyRing);
        if (cached is not null)
        {
            return cached;
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            cached = Volatile.Read(ref _cachedKeyRing);
            if (cached is not null)
            {
                return cached;
            }

            var kvUriRaw = configuration["KEY_VAULT_URI"];
            if (string.IsNullOrWhiteSpace(kvUriRaw) ||
                !Uri.TryCreate(kvUriRaw.Trim(), UriKind.Absolute, out var kvUri) ||
                !string.Equals(kvUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("KEY_VAULT_URI must be a valid HTTPS URI when PQC_OUTBOX_ENABLED is true.");
            }

            var mlKemSecretName = configuration["KEY_VAULT_PQC_MLKEM_SECRET_NAME"];
            if (string.IsNullOrWhiteSpace(mlKemSecretName))
            {
                mlKemSecretName = DefaultMlKemSecretName;
            }

            var x25519SecretName = configuration["KEY_VAULT_PQC_X25519_SECRET_NAME"];
            if (string.IsNullOrWhiteSpace(x25519SecretName))
            {
                x25519SecretName = DefaultX25519SecretName;
            }

            var client = new SecretClient(kvUri, new DefaultAzureCredential());
            var mlKemTask = client.GetSecretAsync(mlKemSecretName, cancellationToken: cancellationToken);
            var x25519Task = client.GetSecretAsync(x25519SecretName, cancellationToken: cancellationToken);
            await Task.WhenAll(mlKemTask, x25519Task).ConfigureAwait(false);

            byte[]? mlKemSeed = null;
            byte[]? x25519PrivateKey = null;
            IMLKem768Provider? mlKem = null;
            try
            {
                mlKemSeed = Convert.FromBase64String(mlKemTask.Result.Value.Value.Trim());
                x25519PrivateKey = Convert.FromBase64String(x25519Task.Result.Value.Value.Trim());
                mlKem = MLKem768Factory.FromPrivateSeed(mlKemSeed);
                var keyRing = new PqcOutboxKeyRing(mlKem, x25519PrivateKey);
                mlKem = null; // Ownership transferred to keyRing
                Volatile.Write(ref _cachedKeyRing, keyRing);
                return keyRing;
            }
            catch
            {
                mlKem?.Dispose();
                throw;
            }
            finally
            {
                if (mlKemSeed is not null)
                {
                    CryptographicOperations.ZeroMemory(mlKemSeed);
                }

                if (x25519PrivateKey is not null)
                {
                    CryptographicOperations.ZeroMemory(x25519PrivateKey);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Interlocked.Exchange(ref _cachedKeyRing, null)?.Dispose();
        _gate.Dispose();
    }
}
