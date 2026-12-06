using System;
using System.Reflection;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitDecisionTests
{
    // Allowed decisions.

    [Fact]
    public void AuthPermit_AllowedReportsSuccess()
    {
        var decision = AuthenticationPermitDecision.Allowed(4);

        Assert.True(decision.IsAllowed);
    }

    [Fact]
    public void AuthPermit_AllowedPreservesRemainingPermits()
    {
        var decision = AuthenticationPermitDecision.Allowed(4);

        Assert.Equal(4, decision.RemainingPermits);
    }

    [Fact]
    public void AuthPermit_AllowedHasNoRetryAfter()
    {
        var decision = AuthenticationPermitDecision.Allowed(4);

        Assert.Null(decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_LastPermitRemainsAllowed()
    {
        var decision = AuthenticationPermitDecision.Allowed(0);

        Assert.True(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
        Assert.Null(decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_AllowedAcceptsOneRemainingPermit()
    {
        var decision = AuthenticationPermitDecision.Allowed(1);

        Assert.Equal(1, decision.RemainingPermits);
    }

    [Fact]
    public void AuthPermit_AllowedSupportsGlobalLimit()
    {
        var decision = AuthenticationPermitDecision.Allowed(
            AuthenticationRateLimitPolicy.GlobalPermitLimit - 1);

        Assert.Equal(29, decision.RemainingPermits);
    }

    [Fact]
    public void AuthPermit_AllowedRejectsNegativeRemainingPermits()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => AuthenticationPermitDecision.Allowed(-1));

        Assert.Equal("remainingPermits", exception.ParamName);
    }

    [Fact]
    public void AuthPermit_AllowedRejectsMinimumInteger()
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => AuthenticationPermitDecision.Allowed(int.MinValue));
    }

    // Rejected decisions.

    [Fact]
    public void AuthPermit_RejectedReportsFailure()
    {
        var decision = AuthenticationPermitDecision.Rejected(
            TimeSpan.FromSeconds(30));

        Assert.False(decision.IsAllowed);
    }

    [Fact]
    public void AuthPermit_RejectedHasNoRemainingPermits()
    {
        var decision = AuthenticationPermitDecision.Rejected(
            TimeSpan.FromSeconds(30));

        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthPermit_RejectedPreservesRetryAfter()
    {
        var delay = TimeSpan.FromSeconds(30);

        var decision = AuthenticationPermitDecision.Rejected(delay);

        Assert.Equal<TimeSpan?>(delay, decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_RejectedAcceptsOneTick()
    {
        var delay = TimeSpan.FromTicks(1);

        var decision = AuthenticationPermitDecision.Rejected(delay);

        Assert.Equal<TimeSpan?>(delay, decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_RejectedAcceptsFractionalSeconds()
    {
        var delay = TimeSpan.FromMilliseconds(250);

        var decision = AuthenticationPermitDecision.Rejected(delay);

        Assert.Equal<TimeSpan?>(delay, decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_RejectedAcceptsFullPolicyWindow()
    {
        var decision = AuthenticationPermitDecision.Rejected(
            AuthenticationRateLimitPolicy.Window);

        Assert.Equal<TimeSpan?>(
            TimeSpan.FromSeconds(60),
            decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_RejectedRejectsZeroDelay()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(
            () => AuthenticationPermitDecision.Rejected(TimeSpan.Zero));

        Assert.Equal("retryAfter", exception.ParamName);
    }

    [Fact]
    public void AuthPermit_RejectedRejectsNegativeDelay()
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            () => AuthenticationPermitDecision.Rejected(
                TimeSpan.FromTicks(-1)));
    }

    // Contract integrity.

    [Fact]
    public void AuthPermit_ContractIsSealed()
    {
        Assert.True(
            typeof(AuthenticationPermitDecision).IsSealed);
    }

    [Fact]
    public void AuthPermit_ContractHasNoPublicConstructor()
    {
        Assert.Empty(
            typeof(AuthenticationPermitDecision).GetConstructors());
    }

    [Fact]
    public void AuthPermit_IsAllowedHasNoSetter()
    {
        var property = typeof(AuthenticationPermitDecision)
            .GetProperty(nameof(AuthenticationPermitDecision.IsAllowed));

        Assert.NotNull(property);
        Assert.False(property.CanWrite);
    }

    [Fact]
    public void AuthPermit_RemainingPermitsHasNoSetter()
    {
        var property = typeof(AuthenticationPermitDecision)
            .GetProperty(
                nameof(AuthenticationPermitDecision.RemainingPermits));

        Assert.NotNull(property);
        Assert.False(property.CanWrite);
    }

    [Fact]
    public void AuthPermit_RetryAfterHasNoSetter()
    {
        var property = typeof(AuthenticationPermitDecision)
            .GetProperty(nameof(AuthenticationPermitDecision.RetryAfter));

        Assert.NotNull(property);
        Assert.False(property.CanWrite);
    }

    [Fact]
    public void AuthPermit_ContractHasOnlyThreePublicInstanceProperties()
    {
        var properties = typeof(AuthenticationPermitDecision)
            .GetProperties(
                BindingFlags.Public | BindingFlags.Instance);

        Assert.Equal(3, properties.Length);
    }

    [Fact]
    public void AuthPermit_AllowedSupportsMaximumInteger()
    {
        var decision = AuthenticationPermitDecision.Allowed(
            int.MaxValue);

        Assert.True(decision.IsAllowed);
        Assert.Equal(int.MaxValue, decision.RemainingPermits);
        Assert.Null(decision.RetryAfter);
    }

    [Fact]
    public void AuthPermit_IndependentDecisionsRemainConsistent()
    {
        var first = AuthenticationPermitDecision.Allowed(4);

        var second = AuthenticationPermitDecision.Allowed(0);

        var third = AuthenticationPermitDecision.Rejected(
            TimeSpan.FromSeconds(15));

        Assert.True(first.IsAllowed);
        Assert.Equal(4, first.RemainingPermits);
        Assert.Null(first.RetryAfter);

        Assert.True(second.IsAllowed);
        Assert.Equal(0, second.RemainingPermits);
        Assert.Null(second.RetryAfter);

        Assert.False(third.IsAllowed);
        Assert.Equal(0, third.RemainingPermits);

        Assert.Equal<TimeSpan?>(
            TimeSpan.FromSeconds(15),
            third.RetryAfter);
    }
}
