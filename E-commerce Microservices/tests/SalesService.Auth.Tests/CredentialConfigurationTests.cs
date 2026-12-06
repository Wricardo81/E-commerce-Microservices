using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class CredentialConfigurationTests
{
    private const string Email = "configuration@example.test";
    private const string OtherEmail = "other@example.test";

    private static readonly string Password =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    private static readonly string ValidHash = CreateHash();

    private static string CreateHash(
        PasswordHasherCompatibilityMode mode =
            PasswordHasherCompatibilityMode.IdentityV3)
    {
        var options = Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode = mode,
            IterationCount = PasswordHashPolicy.IterationCount
        });

        return new PasswordHasher<string>(options)
            .HashPassword(Email, Password);
    }

    private static IConfigurationRoot CreateConfiguration(
        string? email = null,
        string? hash = null)
    {
        var values = new Dictionary<string, string?>();

        if (email is not null)
            values["Auth:Email"] = email;

        if (hash is not null)
            values["Auth:PasswordHash"] = hash;

        return new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();
    }

    private static ServiceProvider CreateProvider(
        IConfiguration configuration)
    {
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

    private static void AssertRejected(
        IConfiguration configuration)
    {
        using var provider = CreateProvider(configuration);

        var validator =
            provider.GetRequiredService<CredentialValidator>();

        Assert.False(validator.IsConfigured);

        Assert.False(
            validator.Validate(new LoginRequest(Email, Password)));
    }

    [Fact]
    public void Configuration_RegistrationUsesSingleton()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        var descriptor = Assert.Single(
            services,
            item => item.ServiceType == typeof(CredentialValidator));

        Assert.Equal(ServiceLifetime.Singleton, descriptor.Lifetime);
        Assert.NotNull(descriptor.ImplementationFactory);
    }

    [Fact]
    public void Configuration_ExtensionReturnsSameCollection()
    {
        var services = new ServiceCollection();

        Assert.Same(
            services,
            services.AddCredentialValidation());
    }

    [Fact]
    public void Configuration_NullCollectionIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
        {
            AuthServiceCollectionExtensions
                .AddCredentialValidation(null!);
        });
    }

    [Fact]
    public void Configuration_RepeatedResolutionReturnsSameInstance()
    {
        using var provider = CreateProvider(
            CreateConfiguration(Email, ValidHash));

        var first =
            provider.GetRequiredService<CredentialValidator>();

        var second =
            provider.GetRequiredService<CredentialValidator>();

        Assert.Same(first, second);
        Assert.True(first.IsConfigured);
    }

    [Fact]
    public void Configuration_DifferentScopesShareSingleton()
    {
        using var provider = CreateProvider(
            CreateConfiguration(Email, ValidHash));

        using var firstScope = provider.CreateScope();
        using var secondScope = provider.CreateScope();

        var root =
            provider.GetRequiredService<CredentialValidator>();

        var first = firstScope.ServiceProvider
            .GetRequiredService<CredentialValidator>();

        var second = secondScope.ServiceProvider
            .GetRequiredService<CredentialValidator>();

        Assert.Same(root, first);
        Assert.Same(first, second);
    }

    [Fact]
    public void Configuration_MissingSettingsAreRejected()
    {
        AssertRejected(CreateConfiguration());
    }

    [Fact]
    public void Configuration_EmptySettingsAreRejected()
    {
        AssertRejected(CreateConfiguration("", ""));
    }

    [Fact]
    public void Configuration_MissingEmailIsRejected()
    {
        AssertRejected(CreateConfiguration(hash: ValidHash));
    }

    [Fact]
    public void Configuration_MissingHashIsRejected()
    {
        AssertRejected(CreateConfiguration(email: Email));
    }

    [Fact]
    public void Configuration_MalformedHashIsRejected()
    {
        AssertRejected(
            CreateConfiguration(Email, "invalid-hash"));
    }

    [Fact]
    public void Configuration_LegacyHashIsRejected()
    {
        var legacyHash = CreateHash(
            PasswordHasherCompatibilityMode.IdentityV2);

        AssertRejected(
            CreateConfiguration(Email, legacyHash));
    }

    [Fact]
    public void Configuration_ValidSettingsAuthenticate()
    {
        using var provider = CreateProvider(
            CreateConfiguration(Email, ValidHash));

        var validator =
            provider.GetRequiredService<CredentialValidator>();

        Assert.True(validator.IsConfigured);

        Assert.True(
            validator.Validate(new LoginRequest(Email, Password)));
    }

    [Fact]
    public void Configuration_WrongPasswordIsRejected()
    {
        using var provider = CreateProvider(
            CreateConfiguration(Email, ValidHash));

        var validator =
            provider.GetRequiredService<CredentialValidator>();

        Assert.True(validator.IsConfigured);

        Assert.False(
            validator.Validate(
                new LoginRequest(Email, Password + "-wrong")));
    }

    [Fact]
    public void Configuration_WrongIdentityIsRejected()
    {
        using var provider = CreateProvider(
            CreateConfiguration(Email, ValidHash));

        var validator =
            provider.GetRequiredService<CredentialValidator>();

        Assert.True(validator.IsConfigured);

        Assert.False(
            validator.Validate(
                new LoginRequest(OtherEmail, Password)));
    }

    [Fact]
    public void Configuration_EnvironmentVariablesOverrideDefaults()
    {
        var prefix =
            "ECOMMERCE_AUTH_TEST_" +
            Guid.NewGuid().ToString("N") + "_";

        var emailVariable = prefix + "Auth__Email";
        var hashVariable = prefix + "Auth__PasswordHash";

        try
        {
            Environment.SetEnvironmentVariable(
                emailVariable, Email);

            Environment.SetEnvironmentVariable(
                hashVariable, ValidHash);

            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(
                    new Dictionary<string, string?>
                    {
                        ["Auth:Email"] = "",
                        ["Auth:PasswordHash"] = ""
                    })
                .AddEnvironmentVariables(prefix)
                .Build();

            Assert.Equal(Email, configuration["Auth:Email"]);

            Assert.Equal(
                ValidHash,
                configuration["Auth:PasswordHash"]);

            using var provider = CreateProvider(configuration);

            var validator =
                provider.GetRequiredService<CredentialValidator>();

            Assert.True(validator.IsConfigured);

            Assert.True(
                validator.Validate(
                    new LoginRequest(Email, Password)));
        }
        finally
        {
            Environment.SetEnvironmentVariable(
                emailVariable, null);

            Environment.SetEnvironmentVariable(
                hashVariable, null);
        }
    }

    [Fact]
    public void Configuration_ResolvedSingletonRemainsImmutable()
    {
        var configuration =
            CreateConfiguration(Email, ValidHash);

        using var provider = CreateProvider(configuration);

        var original =
            provider.GetRequiredService<CredentialValidator>();

        configuration["Auth:Email"] = OtherEmail;
        configuration["Auth:PasswordHash"] = "";

        var current =
            provider.GetRequiredService<CredentialValidator>();

        Assert.Same(original, current);
        Assert.True(current.IsConfigured);

        Assert.True(
            current.Validate(new LoginRequest(Email, Password)));

        Assert.False(
            current.Validate(
                new LoginRequest(OtherEmail, Password)));
    }

    [Fact]
    public void Configuration_NewProviderCapturesNewSettings()
    {
        var configuration =
            CreateConfiguration(Email, ValidHash);

        using var firstProvider =
            CreateProvider(configuration);

        var first =
            firstProvider.GetRequiredService<CredentialValidator>();

        configuration["Auth:Email"] = OtherEmail;

        using var secondProvider =
            CreateProvider(configuration);

        var second =
            secondProvider.GetRequiredService<CredentialValidator>();

        Assert.NotSame(first, second);
        Assert.True(first.IsConfigured);
        Assert.True(second.IsConfigured);

        Assert.True(
            first.Validate(new LoginRequest(Email, Password)));

        Assert.False(
            second.Validate(new LoginRequest(Email, Password)));

        Assert.True(
            second.Validate(
                new LoginRequest(OtherEmail, Password)));
    }

    [Fact]
    public void Configuration_FirstResolutionCapturesCurrentSettings()
    {
        var configuration = CreateConfiguration();

        using var provider = CreateProvider(configuration);

        configuration["Auth:Email"] = Email;
        configuration["Auth:PasswordHash"] = ValidHash;

        var validator =
            provider.GetRequiredService<CredentialValidator>();

        Assert.True(validator.IsConfigured);

        Assert.True(
            validator.Validate(new LoginRequest(Email, Password)));
    }
}
