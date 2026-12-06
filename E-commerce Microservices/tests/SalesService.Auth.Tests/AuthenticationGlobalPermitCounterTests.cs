using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationGlobalPermitCounterTests
{
    private static int Limit =>
        AuthenticationRateLimitPolicy.GlobalPermitLimit;

    private static TimeSpan Window =>
        AuthenticationRateLimitPolicy.Window;

    private static AuthenticationGlobalPermitCounter Create()
    {
        return new AuthenticationGlobalPermitCounter(
            new ManualTimeProvider());
    }

    private static void Exhaust(
        AuthenticationGlobalPermitCounter counter)
    {
        for (int i = 0; i < Limit; i++)
        {
            Assert.True(counter.TryAcquire().IsAllowed);
        }
    }

    [Fact]
    public void AuthGlobal_Acquisition_InitialCapacityMatchesPolicy()
    {
        var counter = Create();

        Assert.Equal(Limit, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Acquisition_FirstRequestIsAllowed()
    {
        var counter = Create();

        Assert.True(counter.TryAcquire().IsAllowed);
    }

    [Fact]
    public void AuthGlobal_Acquisition_FirstRequestConsumesOnePermit()
    {
        var counter = Create();

        var decision = counter.TryAcquire();

        Assert.Equal(Limit - 1, decision.RemainingPermits);
        Assert.Equal(Limit - 1, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Acquisition_AllowedDecisionHasNoRetryAfter()
    {
        var counter = Create();

        Assert.Null(counter.TryAcquire().RetryAfter);
    }

    [Fact]
    public void AuthGlobal_Acquisition_TwoRequestsConsumeTwoPermits()
    {
        var counter = Create();

        counter.TryAcquire();
        counter.TryAcquire();

        Assert.Equal(Limit - 2, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Acquisition_AllPermitsAreAvailable()
    {
        var counter = Create();

        for (int i = 0; i < Limit; i++)
        {
            var decision = counter.TryAcquire();

            Assert.True(decision.IsAllowed);
            Assert.Null(decision.RetryAfter);
        }

        Assert.Equal(0, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Acquisition_RemainingDecreasesExactlyByOne()
    {
        var counter = Create();

        for (int i = 1; i <= Limit; i++)
        {
            var decision = counter.TryAcquire();

            Assert.Equal(Limit - i, decision.RemainingPermits);
        }
    }

    [Fact]
    public void AuthGlobal_Acquisition_LastPermitIsAllowed()
    {
        var counter = Create();

        for (int i = 0; i < Limit - 1; i++)
        {
            counter.TryAcquire();
        }

        Assert.True(counter.TryAcquire().IsAllowed);
    }

    [Fact]
    public void AuthGlobal_Acquisition_LastPermitReturnsZeroRemaining()
    {
        var counter = Create();

        for (int i = 0; i < Limit - 1; i++)
        {
            counter.TryAcquire();
        }

        var decision = counter.TryAcquire();

        Assert.True(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Acquisition_ReadingCapacityDoesNotConsume()
    {
        var counter = Create();

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(Limit, counter.RemainingPermits);
        }

        Assert.Equal(
            Limit - 1,
            counter.TryAcquire().RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Saturation_RequestAfterLimitIsRejected()
    {
        var counter = Create();

        Exhaust(counter);

        Assert.False(counter.TryAcquire().IsAllowed);
    }

    [Fact]
    public void AuthGlobal_Saturation_RejectionReturnsZeroRemaining()
    {
        var counter = Create();

        Exhaust(counter);

        Assert.Equal(0, counter.TryAcquire().RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Saturation_RejectionIncludesRetryAfter()
    {
        var counter = Create();

        Exhaust(counter);

        Assert.NotNull(counter.TryAcquire().RetryAfter);
    }

    [Fact]
    public void AuthGlobal_Saturation_RetryAfterIsPositive()
    {
        var counter = Create();

        Exhaust(counter);

        var retryAfter = counter.TryAcquire().RetryAfter;

        Assert.True(retryAfter.HasValue);
        Assert.True(
            retryAfter.GetValueOrDefault() > TimeSpan.Zero);
    }

    [Fact]
    public void AuthGlobal_Saturation_RetryAfterMatchesFullWindow()
    {
        var counter = Create();

        Exhaust(counter);

        Assert.Equal<TimeSpan?>(
            Window,
            counter.TryAcquire().RetryAfter);
    }

    [Fact]
    public void AuthGlobal_Saturation_RepeatedRequestsRemainRejected()
    {
        var counter = Create();

        Exhaust(counter);

        for (int i = 0; i < 100; i++)
        {
            Assert.False(counter.TryAcquire().IsAllowed);
        }
    }

    [Fact]
    public void AuthGlobal_Saturation_RemainingNeverBecomesNegative()
    {
        var counter = Create();

        for (int i = 0; i < Limit + 100; i++)
        {
            var decision = counter.TryAcquire();

            Assert.InRange(
                decision.RemainingPermits,
                0,
                Limit);

            Assert.InRange(
                counter.RemainingPermits,
                0,
                Limit);
        }
    }

    [Fact]
    public void AuthGlobal_Saturation_RejectionsDoNotIncreaseCapacity()
    {
        var counter = Create();

        Exhaust(counter);

        for (int i = 0; i < 50; i++)
        {
            counter.TryAcquire();

            Assert.Equal(0, counter.RemainingPermits);
        }
    }

    [Fact]
    public void AuthGlobal_Saturation_ExactlyPolicyLimitIsAccepted()
    {
        var counter = Create();

        int allowed = 0;

        for (int i = 0; i < Limit * 3; i++)
        {
            if (counter.TryAcquire().IsAllowed)
            {
                allowed++;
            }
        }

        Assert.Equal(Limit, allowed);
    }

    [Fact]
    public void AuthGlobal_Saturation_StableClockKeepsRetryAfterStable()
    {
        var counter = Create();

        Exhaust(counter);

        var first = counter.TryAcquire();

        for (int i = 0; i < 20; i++)
        {
            var next = counter.TryAcquire();

            Assert.Equal(first.RetryAfter, next.RetryAfter);
        }
    }

    [Fact]
    public void AuthGlobal_Isolation_SeparateInstancesStartFull()
    {
        var first = Create();
        var second = Create();

        Assert.Equal(Limit, first.RemainingPermits);
        Assert.Equal(Limit, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Isolation_ConsumptionDoesNotAffectAnotherInstance()
    {
        var first = Create();
        var second = Create();

        first.TryAcquire();

        Assert.Equal(Limit - 1, first.RemainingPermits);
        Assert.Equal(Limit, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Isolation_SaturationDoesNotBlockAnotherInstance()
    {
        var first = Create();
        var second = Create();

        Exhaust(first);

        Assert.False(first.TryAcquire().IsAllowed);
        Assert.True(second.TryAcquire().IsAllowed);
    }

    [Fact]
    public void AuthGlobal_Isolation_SharedClockDoesNotShareCounters()
    {
        var clock = new ManualTimeProvider();

        var first =
            new AuthenticationGlobalPermitCounter(clock);

        var second =
            new AuthenticationGlobalPermitCounter(clock);

        Exhaust(first);

        Assert.Equal(0, first.RemainingPermits);
        Assert.Equal(Limit, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Isolation_NewInstanceStartsWithFullCapacity()
    {
        var clock = new ManualTimeProvider();

        var first =
            new AuthenticationGlobalPermitCounter(clock);

        Exhaust(first);

        var second =
            new AuthenticationGlobalPermitCounter(clock);

        Assert.Equal(Limit, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Isolation_TwoInstancesHaveIndependentLimits()
    {
        var clock = new ManualTimeProvider();

        var first =
            new AuthenticationGlobalPermitCounter(clock);

        var second =
            new AuthenticationGlobalPermitCounter(clock);

        for (int i = 0; i < Limit; i++)
        {
            Assert.True(first.TryAcquire().IsAllowed);
            Assert.True(second.TryAcquire().IsAllowed);
        }

        Assert.False(first.TryAcquire().IsAllowed);
        Assert.False(second.TryAcquire().IsAllowed);
    }

    [Fact]
    public void AuthGlobal_Integrity_NullClockIsRejected()
    {
        Assert.Throws<ArgumentNullException>(
            () => new AuthenticationGlobalPermitCounter(null!));
    }

    [Fact]
    public void AuthGlobal_Integrity_DefaultConstructorUsesPolicyLimit()
    {
        var counter = new AuthenticationGlobalPermitCounter();

        Assert.Equal(Limit, counter.PermitLimit);
    }

    [Fact]
    public void AuthGlobal_Integrity_PermitLimitDoesNotChangeAfterConsumption()
    {
        var counter = Create();

        Exhaust(counter);

        Assert.Equal(Limit, counter.PermitLimit);
        Assert.Equal(0, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobal_Integrity_PreviousDecisionRemainsUnchanged()
    {
        var counter = Create();

        var first = counter.TryAcquire();

        for (int i = 1; i < Limit; i++)
        {
            counter.TryAcquire();
        }

        var rejected = counter.TryAcquire();

        Assert.True(first.IsAllowed);
        Assert.Equal(Limit - 1, first.RemainingPermits);
        Assert.Null(first.RetryAfter);

        Assert.False(rejected.IsAllowed);
        Assert.Equal(0, rejected.RemainingPermits);
    }
}
