using System;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationServiceTests
{
    private const string Email = "auth-test@example.invalid";

    private static readonly string Password =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    private static readonly string ValidHash =
        CreateHash(Password);

    private static string CreateHash(string password)
    {
        var options = Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode =
                PasswordHasherCompatibilityMode.IdentityV3,
            IterationCount = PasswordHashPolicy.IterationCount
        });

        var hasher = new PasswordHasher<string>(options);

        return hasher.HashPassword(Email, password);
    }

    private static AuthenticationService CreateService(
        string? email,
        string? hash)
    {
        return new AuthenticationService(
            new CredentialValidator(email, hash));
    }

    private static AuthenticationService CreateConfiguredService()
    {
        return CreateService(Email, ValidHash);
    }

    private static LoginRequest ValidRequest()
    {
        return new LoginRequest(Email, Password);
    }

    [Fact]
    public void Authentication_DefaultOutcomeIsUnavailable()
    {
        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            default(AuthenticationOutcome));
    }

    [Fact]
    public void Authentication_OutcomeValuesAreExplicit()
    {
        Assert.Equal(0, (int)AuthenticationOutcome.Unavailable);
        Assert.Equal(1, (int)AuthenticationOutcome.InvalidCredentials);
        Assert.Equal(2, (int)AuthenticationOutcome.Authenticated);
        Assert.Equal(3, (int)AuthenticationOutcome.Saturated);

        Assert.Equal(
            4,
            Enum.GetValues<AuthenticationOutcome>().Length);
    }

    [Fact]
    public void Authentication_NullValidatorIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
        {
            _ = new AuthenticationService(null!);
        });
    }

    [Fact]
    public void Authentication_MissingConfigurationIsUnavailable()
    {
        var service = CreateService(null, null);

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_EmptyConfigurationIsUnavailable()
    {
        var service = CreateService("", "");

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_MissingEmailIsUnavailable()
    {
        var service = CreateService(null, ValidHash);

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_MissingHashIsUnavailable()
    {
        var service = CreateService(Email, null);

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_MalformedHashIsUnavailable()
    {
        var service = CreateService(Email, "invalid-hash");

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_UnavailablePrecedesNullRequest()
    {
        var service = CreateService(null, null);

        Assert.Equal(
            AuthenticationOutcome.Unavailable,
            service.Authenticate(null));
    }

    [Fact]
    public void Authentication_ValidCredentialsAreAccepted()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));
    }

    [Fact]
    public void Authentication_EmailComparisonIgnoresCase()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            Email.ToUpperInvariant(),
            Password);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_EmailWhitespaceIsTrimmed()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            "  " + Email + "  ",
            Password);

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_NullRequestIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(null));
    }

    [Fact]
    public void Authentication_NullEmailIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(new LoginRequest(null, Password)));
    }

    [Fact]
    public void Authentication_NullPasswordIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(new LoginRequest(Email, null)));
    }

    [Fact]
    public void Authentication_EmptyEmailIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(new LoginRequest("", Password)));
    }

    [Fact]
    public void Authentication_EmptyPasswordIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(new LoginRequest(Email, "")));
    }

    [Fact]
    public void Authentication_WhitespaceEmailIsRejected()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(new LoginRequest("   ", Password)));
    }

    [Fact]
    public void Authentication_WrongEmailIsRejected()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            "different@example.invalid",
            Password);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_WrongPasswordIsRejected()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            Email,
            Password + "-incorrect");

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_OversizedEmailIsRejected()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            new string('a', 255),
            Password);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_OversizedPasswordIsRejected()
    {
        var service = CreateConfiguredService();

        var request = new LoginRequest(
            Email,
            new string('a', 1025));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(request));
    }

    [Fact]
    public void Authentication_SuccessDoesNotAuthorizeNextInvalidRequest()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(
                new LoginRequest(Email, Password + "-incorrect")));
    }

    [Fact]
    public void Authentication_RejectionDoesNotPreventNextValidRequest()
    {
        var service = CreateConfiguredService();

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials,
            service.Authenticate(
                new LoginRequest(Email, Password + "-incorrect")));

        Assert.Equal(
            AuthenticationOutcome.Authenticated,
            service.Authenticate(ValidRequest()));
    }
}
