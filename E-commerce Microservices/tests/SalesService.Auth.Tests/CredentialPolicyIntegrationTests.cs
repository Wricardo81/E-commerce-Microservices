using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class CredentialPolicyIntegrationTests
{
    private const string Email = "integration@example.invalid";

    private static readonly string Password =
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    private static string CreateHash(
        int iterations = 210_000,
        PasswordHasherCompatibilityMode mode =
            PasswordHasherCompatibilityMode.IdentityV3)
    {
        var options = Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode = mode,
            IterationCount = iterations
        });

        return new PasswordHasher<string>(options)
            .HashPassword(Email, Password);
    }

    private static readonly string ValidHash = CreateHash();

    private static string ChangeHeader(
        int offset,
        uint value)
    {
        var bytes = Convert.FromBase64String(ValidHash);

        BinaryPrimitives.WriteUInt32BigEndian(
            bytes.AsSpan(offset, 4),
            value);

        return Convert.ToBase64String(bytes);
    }

    private static void AssertRejectedConfiguration(string hash)
    {
        Assert.False(PasswordHashPolicy.IsSupported(hash));

        var validator = new CredentialValidator(Email, hash);

        Assert.False(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void IntegratedPolicy_CurrentHash_IsAccepted()
    {
        Assert.True(PasswordHashPolicy.IsSupported(ValidHash));

        var validator = new CredentialValidator(
            Email, ValidHash);

        Assert.True(validator.IsConfigured);

        Assert.True(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void IntegratedPolicy_LegitimateIdentityV2_IsRejected()
    {
        var hash = CreateHash(
            210_000,
            PasswordHasherCompatibilityMode.IdentityV2);

        AssertRejectedConfiguration(hash);
    }

    [Fact]
    public void IntegratedPolicy_LegitimateLowerIterations_IsRejected()
    {
        var hash = CreateHash(100_000);

        AssertRejectedConfiguration(hash);
    }

    [Fact]
    public void IntegratedPolicy_LegitimateHigherIterations_IsRejected()
    {
        var hash = CreateHash(220_000);

        AssertRejectedConfiguration(hash);
    }

    [Fact]
    public void IntegratedPolicy_ZeroIterations_IsRejected()
    {
        AssertRejectedConfiguration(
            ChangeHeader(5, 0));
    }

    [Fact]
    public void IntegratedPolicy_MaximumIterations_IsRejected()
    {
        AssertRejectedConfiguration(
            ChangeHeader(5, uint.MaxValue));
    }

    [Fact]
    public void IntegratedPolicy_UnsupportedPrf_IsRejected()
    {
        AssertRejectedConfiguration(
            ChangeHeader(1, 1));
    }

    [Fact]
    public void IntegratedPolicy_ManipulatedSaltLength_IsRejected()
    {
        AssertRejectedConfiguration(
            ChangeHeader(9, uint.MaxValue));
    }

    [Fact]
    public void IntegratedPolicy_UnknownMarker_IsRejected()
    {
        var bytes = Convert.FromBase64String(ValidHash);

        bytes[0] = 0xFF;

        AssertRejectedConfiguration(
            Convert.ToBase64String(bytes));
    }

    [Fact]
    public void IntegratedPolicy_NonCanonicalWhitespace_IsRejected()
    {
        AssertRejectedConfiguration(
            " " + ValidHash + " ");
    }

    [Fact]
    public void IntegratedPolicy_ModifiedSubkey_FailsAuthentication()
    {
        var bytes = Convert.FromBase64String(ValidHash);

        bytes[^1] ^= 0x01;

        var hash = Convert.ToBase64String(bytes);

        Assert.True(PasswordHashPolicy.IsSupported(hash));

        var validator = new CredentialValidator(Email, hash);

        Assert.True(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(Email, Password)));
    }

    [Fact]
    public void IntegratedPolicy_WrongIdentity_FailsAuthentication()
    {
        var validator = new CredentialValidator(
            Email, ValidHash);

        Assert.True(validator.IsConfigured);

        Assert.False(validator.Validate(
            new LoginRequest(
                "other@example.invalid",
                Password)));
    }
}
