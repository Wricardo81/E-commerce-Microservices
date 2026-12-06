using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SalesService.Auth;

public static class AuthServiceCollectionExtensions
{
    public static IServiceCollection AddCredentialValidation(
        this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        // Share one KDF concurrency budget per service provider.
        services.AddSingleton<AuthenticationKdfConcurrencyLimiter>();

        services.AddSingleton<CredentialValidator>(provider =>
        {
            var configuration =
                provider.GetRequiredService<IConfiguration>();

            return new CredentialValidator(
                configuration["Auth:Email"],
                configuration["Auth:PasswordHash"],
                provider.GetRequiredService<AuthenticationKdfConcurrencyLimiter>());
        });

        services.AddSingleton<AuthenticationService>();
        services.AddSingleton<AuthenticationPermitCoordinator>();

        services.AddSingleton<JwtTokenIssuer>(provider =>
            new JwtTokenIssuer(
                provider.GetRequiredService<IConfiguration>(),
                provider.GetRequiredService<AuthenticationService>(),
                TimeProvider.System));

        return services;
    }
}
