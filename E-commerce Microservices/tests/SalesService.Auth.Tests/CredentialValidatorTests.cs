using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class CredentialValidatorTests
{
    private const string Email = "test@example.invalid";

    private static readonly string Password =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    private static readonly string WrongPassword =
        Password + "-incorrect";

    private static readonly string PasswordHash =
        new PasswordHasher<string>(
            Options.Create(new PasswordHasherOptions
            {
                CompatibilityMode =
                    PasswordHasherCompatibilityMode.IdentityV3,
                IterationCount = 210_000
            }))
            .HashPassword(Email, Password);

    private static CredentialValidator CreateValidator()
        => new(Email, PasswordHash);

    [Fact]
    public void ValidCredentials_AreAccepted()
    {
        Assert.True(CreateValidator().Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void WrongPassword_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(Email, WrongPassword)));
    }

    [Fact]
    public void WrongEmail_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest("other@example.invalid", Password)));
    }

    [Fact]
    public void UppercaseEmail_IsAccepted()
    {
        Assert.True(CreateValidator().Validate(
            new LoginRequest(Email.ToUpperInvariant(), Password)));
    }

    [Fact]
    public void EmailWithOuterWhitespace_IsAccepted()
    {
        Assert.True(CreateValidator().Validate(
            new LoginRequest(" " + Email + " ", Password)));
    }

    [Fact]
    public void NullRequest_IsRejected()
    {
        Assert.False(CreateValidator().Validate(null));
    }

    [Fact]
    public void NullEmail_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(null, Password)));
    }

    [Fact]
    public void NullPassword_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(Email, null)));
    }

    [Fact]
    public void EmptyEmail_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(string.Empty, Password)));
    }

    [Fact]
    public void EmptyPassword_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(Email, string.Empty)));
    }

    [Fact]
    public void WhitespaceEmail_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest("   ", Password)));
    }

    [Fact]
    public void WhitespacePassword_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(Email, "   ")));
    }

    [Fact]
    public void OversizedEmail_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(new string('a', 255), Password)));
    }

    [Fact]
    public void OversizedPassword_IsRejected()
    {
        Assert.False(CreateValidator().Validate(
            new LoginRequest(Email, new string('a', 1025))));
    }

    [Fact]
    public void MissingConfiguredEmail_IsRejected()
    {
        var validator = new CredentialValidator(null, PasswordHash);

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void MissingConfiguredHash_IsRejected()
    {
        var validator = new CredentialValidator(Email, null);

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void MalformedHash_IsRejected()
    {
        var validator = new CredentialValidator(
            Email, "invalid-base64-hash!");

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void IdentityV3With210000Iterations_IsAccepted()
    {
        var options = Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode = PasswordHasherCompatibilityMode.IdentityV3,
            IterationCount = 210_000
        });

        var hasher = new PasswordHasher<string>(options);

        var hash = hasher.HashPassword(Email, Password);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, Password)));

        Assert.False(validator.Validate(
            new LoginRequest(Email, WrongPassword)));
    }
}
