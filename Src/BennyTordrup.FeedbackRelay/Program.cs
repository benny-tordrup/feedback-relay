using System.Security.Authentication;
using BennyTordrup.FeedbackRelay.Abstractions;
using BennyTordrup.FeedbackRelay.Services;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

using var host = new HostBuilder()
    .ConfigureFunctionsWorkerDefaults()
    .ConfigureServices(services =>
    {
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton<HttpClient>(_ => new HttpClient(new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(15),
            SslOptions =
            {
                // Require TLS 1.3 so OS-supported hybrid post-quantum key exchange (X25519MLKEM768) is negotiated without TLS 1.2 downgrade.
                EnabledSslProtocols = SslProtocols.Tls13
            }
        })
        {
            Timeout = TimeSpan.FromSeconds(15)
        });
        services.AddSingleton<IGitHubAppPrivateKeyProvider, KeyVaultGitHubAppPrivateKeyProvider>();
        services.AddSingleton<IPqcOutboxKeyProvider, KeyVaultPqcOutboxKeyProvider>();
        services.AddSingleton<IRelayOutboxQueue, AzureStorageRelayOutboxQueue>();
        services.AddSingleton<FeedbackRelayProcessor>();
    })
    .Build();

await host.RunAsync().ConfigureAwait(false);
