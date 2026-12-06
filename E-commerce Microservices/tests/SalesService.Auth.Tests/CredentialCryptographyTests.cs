using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class CredentialCryptographyTests
{
    private const string Email = "crypto@example.invalid";

    private static readonly string Password =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    private static readonly PasswordHasher<string> Hasher =
        new(Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode =
                PasswordHasherCompatibilityMode.IdentityV3,
            IterationCount = 210_000
        }));

    private static readonly string PasswordHash =
        Hasher.HashPassword(Email, Password);

    [Fact]
    public void SamePassword_ProducesDifferentSaltedHashes()
    {
        var first = Hasher.HashPassword(Email, Password);
        var second = Hasher.HashPassword(Email, Password);

        Assert.NotEqual(first, second);

        Assert.True(new CredentialValidator(Email, first)
            .Validate(new LoginRequest(Email, Password)));

        Assert.True(new CredentialValidator(Email, second)
            .Validate(new LoginRequest(Email, Password)));
    }

    [Fact]
    public void HashForDifferentPassword_IsRejected()
    {
        var otherHash = Hasher.HashPassword(
            Email, Password + "-different");

        var validator = new CredentialValidator(
            Email, otherHash);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void TruncatedBase64Hash_IsRejected()
    {
        var bytes = Convert.FromBase64String(PasswordHash);

        var truncated = Convert.ToBase64String(
            bytes.AsSpan(0, 8));

        var validator = new CredentialValidator(
            Email, truncated);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void UnknownHashFormatMarker_IsRejected()
    {
        var bytes = Convert.FromBase64String(PasswordHash);

        bytes[0] = 0xFF;

        var invalidHash = Convert.ToBase64String(bytes);

        var validator = new CredentialValidator(
            Email, invalidHash);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void EmptyConfiguredHash_IsRejected()
    {
        var validator = new CredentialValidator(
            Email, string.Empty);

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void WhitespaceConfiguredHash_IsRejected()
    {
        var validator = new CredentialValidator(
            Email, "   ");

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void OversizedConfiguredEmail_IsRejected()
    {
        var oversizedEmail = new string('a', 255);

        var validator = new CredentialValidator(
            oversizedEmail, PasswordHash);

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(oversizedEmail, Password)));
    }

    [Fact]
    public void ConfiguredEmailWithOuterWhitespace_IsNormalized()
    {
        var validator = new CredentialValidator(
            " " + Email + " ", PasswordHash);

        Assert.True(validator.IsConfigured);

        Assert.True(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void PasswordWithOuterWhitespace_IsNotTrimmed()
    {
        var passwordWithSpaces = " " + Password + " ";

        var hash = Hasher.HashPassword(
            Email, passwordWithSpaces);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, passwordWithSpaces)));

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void PasswordCaseDifference_IsRejected()
    {
        var original = "Aa" + Password;
        var changed = "aa" + Password;

        var hash = Hasher.HashPassword(Email, original);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, original)));

        Assert.False(validator.Validate(
            new LoginRequest(Email, changed)));
    }

    [Fact]
    public void UnicodePassword_IsAccepted()
    {
        var unicodePassword =
            Password + "\u00E7\u00E3\u6F22\U0001F512";

        var hash = Hasher.HashPassword(
            Email, unicodePassword);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, unicodePassword)));

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void EmailAtMaximumLength_IsAccepted()
    {
        var email =
            new string('a', 64) + "@" +
            new string('b', 63) + "." +
            new string('c', 63) + "." +
            new string('d', 53) + ".invalid";

        Assert.Equal(254, email.Length);

        var hash = Hasher.HashPassword(email, Password);

        var validator = new CredentialValidator(email, hash);

        Assert.True(validator.IsConfigured);

        Assert.True(validator.Validate(
            new LoginRequest(email, Password)));
    }

    [Fact]
    public void PasswordAtMaximumLength_IsAccepted()
    {
        var password = Convert.ToHexString(
            RandomNumberGenerator.GetBytes(512));

        Assert.Equal(1024, password.Length);

        var hash = Hasher.HashPassword(Email, password);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, password)));

        Assert.False(validator.Validate(
            new LoginRequest(Email, password + "a")));
    }

    [Fact]
    public void GeneratorContextHash_IsAcceptedForConfiguredEmail()
    {
        var hash = Hasher.HashPassword(
            "local-demo-account", Password);

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.Validate(
            new LoginRequest(Email, Password)));

        Assert.False(validator.Validate(
            new LoginRequest("other@example.invalid", Password)));
    }
}
