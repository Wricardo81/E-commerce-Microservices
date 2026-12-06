using System;
using System.Collections.Generic;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationKdfIntegrationTests
{
    private const string Email = "kdf-test@example.invalid";
    private const string Password = "Synthetic-Test-Password-Only-2026";

    private static readonly Lazy<string> TestHash = new(() =>
    {
        var hasher = new PasswordHasher<string>(
            Options.Create(new PasswordHasherOptions
            {
                CompatibilityMode =
                    PasswordHasherCompatibilityMode.IdentityV3,
                IterationCount = PasswordHashPolicy.IterationCount
            }));

        return hasher.HashPassword(Email, Password);
    });

    private static LoginRequest ValidRequest()
    {
        return new LoginRequest(Email, Password);
    }

    private static CredentialValidator CreateValidator(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        return new CredentialValidator(
            Email, TestHash.Value, limiter);
    }

    private static AuthenticationKdfConcurrencyLimiter.Lease Hold(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        return limiter.TryAcquire()
            ?? throw new InvalidOperationException(
                "Expected an available test permit.");
    }

    private static ServiceProvider CreateProvider()
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["Auth:Email"] = Email,
                    ["Auth:PasswordHash"] = TestHash.Value
                })
            .Build();

        var services = new ServiceCollection();

        services.AddSingleton<IConfiguration>(configuration);
        services.AddCredentialValidation();

        return services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true
            });
    }

    // Group 1: Authentication contract.

    [Fact]
    public void AuthKdfIntegration_Contract_ValidCredentials()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            validator.ValidateWithOutcome(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_Contract_WrongPassword()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest(Email, "incorrect-test-password")));
    }

    [Fact]
    public void AuthKdfIntegration_Contract_WrongEmail()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest("other@example.invalid", Password)));
    }

    [Fact]
    public void AuthKdfIntegration_Contract_EmailCaseInsensitive()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            validator.ValidateWithOutcome(
                new LoginRequest(Email.ToUpperInvariant(), Password)));
    }

    [Fact]
    public void AuthKdfIntegration_Contract_ServicePropagatesSuccess()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var service = new AuthenticationService(
            CreateValidator(limiter));

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));
    }

    // Group 2: Structural validation precedes KDF acquisition.

    [Fact]
    public void AuthKdfIntegration_Input_NullRequest()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(null));

        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Input_BlankEmail()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest(" ", Password)));
    }

    [Fact]
    public void AuthKdfIntegration_Input_BlankPassword()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest(Email, " ")));
    }

    [Fact]
    public void AuthKdfIntegration_Input_OversizedEmail()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest(new string('a', 255), Password)));
    }

    [Fact]
    public void AuthKdfIntegration_Input_OversizedPassword()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            validator.ValidateWithOutcome(
                new LoginRequest(Email, new string('a', 1025))));
    }

    // Group 3: Saturation.

    [Fact]
    public void AuthKdfIntegration_Saturation_ValidCredentials()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            validator.ValidateWithOutcome(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_Saturation_WrongPassword()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            validator.ValidateWithOutcome(
                new LoginRequest(Email, "wrong-test-password")));
    }

    [Fact]
    public void AuthKdfIntegration_Saturation_WrongEmail()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            validator.ValidateWithOutcome(
                new LoginRequest("other@example.invalid", Password)));
    }

    [Fact]
    public void AuthKdfIntegration_Saturation_BooleanContract()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.False(validator.Validate(ValidRequest()));
        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Saturation_ServicePropagates()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var service = new AuthenticationService(
            CreateValidator(limiter));

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            service.Authenticate(ValidRequest()));
    }

    // Group 4: Permit release and recovery.

    [Fact]
    public void AuthKdfIntegration_Recovery_SuccessReleasesPermit()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.True(validator.Validate(ValidRequest()));
        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Recovery_WrongPasswordReleasesPermit()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.False(validator.Validate(
            new LoginRequest(Email, "wrong-test-password")));

        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Recovery_WrongEmailReleasesPermit()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        Assert.False(validator.Validate(
            new LoginRequest("other@example.invalid", Password)));

        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Recovery_OneFreePermitIsEnough()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            validator.ValidateWithOutcome(ValidRequest()));

        second.Dispose();

        Assert.True(validator.Validate(ValidRequest()));
        Assert.Equal(1, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Recovery_RepeatedValidation()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var validator = CreateValidator(limiter);

        for (var index = 0; index < 3; index++)
        {
            Assert.True(validator.Validate(ValidRequest()));
            Assert.Equal(2, limiter.AvailablePermits);
        }
    }

    // Group 5: Dependency injection and shared permits.

    [Fact]
    public void AuthKdfIntegration_DI_LimiterIsSingleton()
    {
        using var provider = CreateProvider();

        Assert.Same(
            provider.GetRequiredService<AuthenticationKdfConcurrencyLimiter>(),
            provider.GetRequiredService<AuthenticationKdfConcurrencyLimiter>());
    }

    [Fact]
    public void AuthKdfIntegration_DI_LimiterSharedAcrossScopes()
    {
        using var provider = CreateProvider();
        using var first = provider.CreateScope();
        using var second = provider.CreateScope();

        Assert.Same(
            first.ServiceProvider
                .GetRequiredService<AuthenticationKdfConcurrencyLimiter>(),
            second.ServiceProvider
                .GetRequiredService<AuthenticationKdfConcurrencyLimiter>());
    }

    [Fact]
    public void AuthKdfIntegration_DI_ValidatorUsesRegisteredLimiter()
    {
        using var provider = CreateProvider();

        var limiter = provider
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        var validator = provider
            .GetRequiredService<CredentialValidator>();

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            validator.ValidateWithOutcome(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_DI_ServiceUsesRegisteredLimiter()
    {
        using var provider = CreateProvider();

        var limiter = provider
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        var service = provider
            .GetRequiredService<AuthenticationService>();

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_DI_ServiceRecoversAfterRelease()
    {
        using var provider = CreateProvider();

        var limiter = provider
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        var service = provider
            .GetRequiredService<AuthenticationService>();

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            service.Authenticate(ValidRequest()));

        second.Dispose();

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));

        Assert.Equal(1, limiter.AvailablePermits);
    }

    // Group 6: Isolation and compatibility.

    [Fact]
    public void AuthKdfIntegration_Isolation_SeparateProviders()
    {
        using var firstProvider = CreateProvider();
        using var secondProvider = CreateProvider();

        var firstLimiter = firstProvider
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        var secondLimiter = secondProvider
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        Assert.NotSame(firstLimiter, secondLimiter);

        using var first = Hold(firstLimiter);
        using var second = Hold(firstLimiter);

        var service = secondProvider
            .GetRequiredService<AuthenticationService>();

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));

        Assert.Equal(2, secondLimiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfIntegration_Isolation_ExplicitSharedLimiter()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var firstValidator = CreateValidator(limiter);
        var secondValidator = CreateValidator(limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            firstValidator.ValidateWithOutcome(ValidRequest()));

        Assert.Equal(
            AuthenticationOutcome.Saturated,
            secondValidator.ValidateWithOutcome(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_Isolation_UnconfiguredPrecedesSaturation()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        var validator = new CredentialValidator(
            null, null, limiter);

        using var first = Hold(limiter);
        using var second = Hold(limiter);

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            validator.ValidateWithOutcome(ValidRequest()));
    }

    [Fact]
    public void AuthKdfIntegration_Isolation_NullLimiterRejected()
    {
        Assert.Throws<ArgumentNullException>((Action)(() =>
        {
            _ = new CredentialValidator(
                Email, TestHash.Value, null!);
        }));
    }

    [Fact]
    public void AuthKdfIntegration_Isolation_LegacyConstructorWorks()
    {
        var validator = new CredentialValidator(
            Email, TestHash.Value);

        Assert.True(validator.Validate(ValidRequest()));
    }
}
