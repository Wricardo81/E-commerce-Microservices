using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationServiceDependencyInjectionTests
{
    private const string TestEmail = "auth-di@example.invalid";
    private const string OtherEmail = "other-di@example.invalid";

    private const string TestPassword =
        "Synthetic-DI-Test-Password-2026!";

    private static readonly string ValidHash =
        CreateSyntheticHash();

    private static string CreateSyntheticHash()
    {
        var options = Options.Create(
            new PasswordHasherOptions
            {
                CompatibilityMode =
                    PasswordHasherCompatibilityMode.IdentityV3,

                IterationCount =
                    PasswordHashPolicy.IterationCount
            });

        var hasher = new PasswordHasher<string>(options);

        return hasher.HashPassword(
            TestEmail,
            TestPassword);
    }

    private static IConfigurationRoot CreateConfiguration(
        string? email,
        string? hash)
    {
        return new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["Auth:Email"] = email,
                    ["Auth:PasswordHash"] = hash
                })
            .Build();
    }

    private static ServiceProvider CreateProvider(
        IConfiguration configuration)
    {
        var services = new ServiceCollection();

        services.AddSingleton<IConfiguration>(
            configuration);

        services.AddCredentialValidation();

        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true
            });
    }

    [Fact]
    public void AuthDi_RegistrationUsesSingleton()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        var descriptor = Assert.Single(
            services,
            item => item.ServiceType ==
                typeof(AuthenticationService));

        Assert.Equal(
            ServiceLifetime.Singleton,
            descriptor.Lifetime);

        Assert.Equal(
            typeof(AuthenticationService),
            descriptor.ImplementationType);
    }

    [Fact]
    public void AuthDi_ValidatorRegistrationRemainsSingleton()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        var descriptor = Assert.Single(
            services,
            item => item.ServiceType ==
                typeof(CredentialValidator));

        Assert.Equal(
            ServiceLifetime.Singleton,
            descriptor.Lifetime);
    }

    [Fact]
    public void AuthDi_RepeatedResolutionReturnsSameInstance()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var first = provider
            .GetRequiredService<AuthenticationService>();

        var second = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Same(first, second);
    }

    [Fact]
    public void AuthDi_DifferentScopesShareSingleton()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        using var firstScope = provider.CreateScope();
        using var secondScope = provider.CreateScope();

        var first = firstScope.ServiceProvider
            .GetRequiredService<AuthenticationService>();

        var second = secondScope.ServiceProvider
            .GetRequiredService<AuthenticationService>();

        Assert.Same(first, second);
    }

    [Fact]
    public void AuthDi_RootAndScopeShareSingleton()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        using var scope = provider.CreateScope();

        var rootService = provider
            .GetRequiredService<AuthenticationService>();

        var scopedService = scope.ServiceProvider
            .GetRequiredService<AuthenticationService>();

        Assert.Same(rootService, scopedService);
    }

    [Fact]
    public void AuthDi_ProviderResolvesBothServices()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var validator = provider
            .GetRequiredService<CredentialValidator>();

        var authentication = provider
            .GetRequiredService<AuthenticationService>();

        Assert.True(validator.IsConfigured);
        Assert.NotNull(authentication);
    }

    [Fact]
    public void AuthDi_MissingConfigurationIsUnavailable()
    {
        using var provider = CreateProvider(
            CreateConfiguration(null, null));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));
    }

    [Fact]
    public void AuthDi_MalformedHashIsUnavailable()
    {
        using var provider = CreateProvider(
            CreateConfiguration(
                TestEmail,
                "synthetic-invalid-hash"));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));
    }

    [Fact]
    public void AuthDi_MissingConfigurationDependencyFailsResolution()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        using var provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true
            });

        Assert.Throws<InvalidOperationException>(
            () => provider
                .GetRequiredService<AuthenticationService>());
    }

    [Fact]
    public void AuthDi_ValidCredentialsAreAccepted()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));
    }

    [Fact]
    public void AuthDi_WrongPasswordIsRejected()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(
                new LoginRequest(
                    TestEmail,
                    "Synthetic-Wrong-Password!")));
    }

    [Fact]
    public void AuthDi_WrongIdentityIsRejected()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(
                new LoginRequest(
                    OtherEmail,
                    TestPassword)));
    }

    [Fact]
    public void AuthDi_NullRequestIsRejected()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        var service = provider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(null));
    }

    [Fact]
    public void AuthDi_ResolvedSingletonKeepsOriginalConfiguration()
    {
        var configuration =
            CreateConfiguration(TestEmail, ValidHash);

        using var provider = CreateProvider(configuration);

        var service = provider
            .GetRequiredService<AuthenticationService>();

        configuration["Auth:Email"] = OtherEmail;
        configuration["Auth:PasswordHash"] = "";

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(
                new LoginRequest(OtherEmail, TestPassword)));
    }

    [Fact]
    public void AuthDi_IndependentProvidersHaveIndependentInstances()
    {
        using var firstProvider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        using var secondProvider = CreateProvider(
            CreateConfiguration(OtherEmail, ValidHash));

        var first = firstProvider
            .GetRequiredService<AuthenticationService>();

        var second = secondProvider
            .GetRequiredService<AuthenticationService>();

        Assert.NotSame(first, second);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            first.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            second.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            second.Authenticate(
                new LoginRequest(OtherEmail, TestPassword)));
    }

    [Fact]
    public void AuthDi_SuccessDoesNotLeakAcrossScopes()
    {
        using var provider = CreateProvider(
            CreateConfiguration(TestEmail, ValidHash));

        using var firstScope = provider.CreateScope();
        using var secondScope = provider.CreateScope();

        var first = firstScope.ServiceProvider
            .GetRequiredService<AuthenticationService>();

        var second = secondScope.ServiceProvider
            .GetRequiredService<AuthenticationService>();

        Assert.Same(first, second);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            first.Authenticate(
                new LoginRequest(TestEmail, TestPassword)));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            second.Authenticate(
                new LoginRequest(
                    TestEmail,
                    "Synthetic-Wrong-Password!")));
    }
}
