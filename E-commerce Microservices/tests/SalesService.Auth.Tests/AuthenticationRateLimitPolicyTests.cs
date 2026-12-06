using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationRateLimitPolicyTests
{
    [Fact]
    public void AuthRatePolicy_NameMatchesExpectedValue()
    {
        Assert.Equal(
            "authentication-login",
            AuthenticationRateLimitPolicy.PolicyName);
    }

    [Fact]
    public void AuthRatePolicy_NameIsNotBlank()
    {
        Assert.False(
            string.IsNullOrWhiteSpace(
                AuthenticationRateLimitPolicy.PolicyName));
    }

    [Fact]
    public void AuthRatePolicy_PerIpLimitIsFive()
    {
        Assert.Equal(
            5,
            AuthenticationRateLimitPolicy.PerIpPermitLimit);
    }

    [Fact]
    public void AuthRatePolicy_GlobalLimitIsThirty()
    {
        Assert.Equal(
            30,
            AuthenticationRateLimitPolicy.GlobalPermitLimit);
    }

    [Fact]
    public void AuthRatePolicy_PerIpLimitIsPositive()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.PerIpPermitLimit > 0);
    }

    [Fact]
    public void AuthRatePolicy_GlobalLimitExceedsPerIpLimit()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.GlobalPermitLimit >
            AuthenticationRateLimitPolicy.PerIpPermitLimit);
    }

    [Fact]
    public void AuthRatePolicy_ConcurrentValidationLimitIsTwo()
    {
        Assert.Equal(
            2,
            AuthenticationRateLimitPolicy.ConcurrentValidationLimit);
    }

    [Fact]
    public void AuthRatePolicy_ConcurrencyLimitIsPositive()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.ConcurrentValidationLimit > 0);
    }

    [Fact]
    public void AuthRatePolicy_ConcurrencyDoesNotExceedPerIpLimit()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.ConcurrentValidationLimit <=
            AuthenticationRateLimitPolicy.PerIpPermitLimit);
    }

    [Fact]
    public void AuthRatePolicy_QueueIsDisabled()
    {
        Assert.Equal(
            0,
            AuthenticationRateLimitPolicy.QueueLimit);
    }

    [Fact]
    public void AuthRatePolicy_WindowIsSixtySeconds()
    {
        Assert.Equal(
            60,
            AuthenticationRateLimitPolicy.WindowSeconds);
    }

    [Fact]
    public void AuthRatePolicy_WindowEqualsOneMinute()
    {
        Assert.Equal(
            TimeSpan.FromMinutes(1),
            AuthenticationRateLimitPolicy.Window);
    }

    [Fact]
    public void AuthRatePolicy_WindowMatchesConfiguredSeconds()
    {
        Assert.Equal(
            TimeSpan.FromSeconds(
                AuthenticationRateLimitPolicy.WindowSeconds),
            AuthenticationRateLimitPolicy.Window);
    }

    [Fact]
    public void AuthRatePolicy_MaxTrackedPartitionsIs1024()
    {
        Assert.Equal(
            1_024,
            AuthenticationRateLimitPolicy.MaxTrackedIpPartitions);
    }

    [Fact]
    public void AuthRatePolicy_PartitionCapacityIsPositive()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.MaxTrackedIpPartitions > 0);
    }

    [Fact]
    public void AuthRatePolicy_MaxRequestBodyIs16384Bytes()
    {
        Assert.Equal(
            16_384L,
            AuthenticationRateLimitPolicy.MaxRequestBodyBytes);
    }

    [Fact]
    public void AuthRatePolicy_MaxRequestBodyIsPositive()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.MaxRequestBodyBytes > 0);
    }

    [Fact]
    public void AuthRatePolicy_MaxRequestBodyDoesNotExceed16KiB()
    {
        Assert.True(
            AuthenticationRateLimitPolicy.MaxRequestBodyBytes <=
            16L * 1024);
    }
}
