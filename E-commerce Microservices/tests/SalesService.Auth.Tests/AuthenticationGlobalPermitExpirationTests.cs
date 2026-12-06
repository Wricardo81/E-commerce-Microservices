using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationGlobalPermitExpirationTests
{
    private static int Limit =>
        AuthenticationRateLimitPolicy.GlobalPermitLimit;

    private static TimeSpan Window =>
        AuthenticationRateLimitPolicy.Window;

    private static AuthenticationGlobalPermitCounter Create(
        out ManualTimeProvider clock)
    {
        clock = new ManualTimeProvider();

        return new AuthenticationGlobalPermitCounter(clock);
    }

    private static void Exhaust(
        AuthenticationGlobalPermitCounter counter)
    {
        for (int i = 0; i < Limit; i++)
        {
            Assert.True(counter.TryAcquire().IsAllowed);
        }

        Assert.Equal(0, counter.RemainingPermits);
    }

    private static void AssertFresh(
        AuthenticationPermitDecision decision)
    {
        Assert.True(decision.IsAllowed);
        Assert.Equal(Limit - 1, decision.RemainingPermits);
        Assert.Null(decision.RetryAfter);
    }

    private static void AssertRejected(
        AuthenticationPermitDecision decision,
        TimeSpan expected)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
        Assert.Equal<TimeSpan?>(expected, decision.RetryAfter);
    }

    [Fact]
    public void AuthGlobalTime_Expiration_ZeroAdvanceDoesNotRenew()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(TimeSpan.Zero);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Expiration_OneTickBeforeBoundaryRejects()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            counter.TryAcquire(),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthGlobalTime_Expiration_ExactBoundaryRenews()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Expiration_OneTickAfterBoundaryRenews()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window + TimeSpan.FromTicks(1));

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Expiration_HalfWindowDoesNotRenew()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var half = TimeSpan.FromTicks(Window.Ticks / 2);

        clock.Advance(half);

        AssertRejected(counter.TryAcquire(), Window - half);
    }

    [Fact]
    public void AuthGlobalTime_Expiration_LongIdlePeriodRenews()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(TimeSpan.FromHours(24));

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Expiration_PartialConsumptionDoesNotRenewEarly()
    {
        var counter = Create(out var clock);

        counter.TryAcquire();

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(Limit - 1, counter.RemainingPermits);
        Assert.Equal(
            Limit - 2,
            counter.TryAcquire().RemainingPermits);
    }

    [Fact]
    public void AuthGlobalTime_Expiration_PartialConsumptionRenewsAtBoundary()
    {
        var counter = Create(out var clock);

        counter.TryAcquire();
        counter.TryAcquire();

        clock.Advance(Window);

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Expiration_IncrementalAdvancesReachBoundary()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var half = TimeSpan.FromTicks(Window.Ticks / 2);

        clock.Advance(half);

        AssertRejected(counter.TryAcquire(), Window - half);

        clock.Advance(Window - half);

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Expiration_ConstructionDefinesInitialWindow()
    {
        var counter = Create(out var clock);

        clock.Advance(Window - TimeSpan.FromSeconds(1));

        Exhaust(counter);

        AssertRejected(
            counter.TryAcquire(),
            TimeSpan.FromSeconds(1));

        clock.Advance(TimeSpan.FromSeconds(1));

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Retry_FullWindowAtSaturation()
    {
        var counter = Create(out _);

        Exhaust(counter);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Retry_DecreasesAfterOneSecond()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(TimeSpan.FromSeconds(1));

        AssertRejected(
            counter.TryAcquire(),
            Window - TimeSpan.FromSeconds(1));
    }

    [Fact]
    public void AuthGlobalTime_Retry_ExactHalfWindow()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var half = TimeSpan.FromTicks(Window.Ticks / 2);

        clock.Advance(half);

        AssertRejected(counter.TryAcquire(), Window - half);
    }

    [Fact]
    public void AuthGlobalTime_Retry_PreservesFractionalSeconds()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var elapsed = Window - TimeSpan.FromMilliseconds(1250);

        clock.Advance(elapsed);

        AssertRejected(
            counter.TryAcquire(),
            TimeSpan.FromMilliseconds(1250));
    }

    [Fact]
    public void AuthGlobalTime_Retry_DecreasesMonotonically()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var previous = Window;

        for (int i = 0; i < 10; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));

            var decision = counter.TryAcquire();

            Assert.False(decision.IsAllowed);
            Assert.NotNull(decision.RetryAfter);

            var current = decision.RetryAfter.GetValueOrDefault();

            Assert.Equal(
                previous - TimeSpan.FromSeconds(1),
                current);

            Assert.True(current > TimeSpan.Zero);

            previous = current;
        }
    }

    [Fact]
    public void AuthGlobalTime_Retry_RejectionsDoNotExtendWindow()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        for (int i = 0; i < 10; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));

            Assert.False(counter.TryAcquire().IsAllowed);
        }

        clock.Advance(Window - TimeSpan.FromSeconds(10));

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Retry_ReadsDoNotExtendWindow()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(TimeSpan.FromSeconds(10));

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(0, counter.RemainingPermits);
        }

        AssertRejected(
            counter.TryAcquire(),
            Window - TimeSpan.FromSeconds(10));
    }

    [Fact]
    public void AuthGlobalTime_Retry_NewSaturationHasFullWindow()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        Exhaust(counter);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_ReadRestoresFullCapacity()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        Assert.Equal(Limit, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_FirstAcquisitionConsumesOne()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        AssertFresh(counter.TryAcquire());
        Assert.Equal(Limit - 1, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_AllPermitsAvailableAgain()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        Exhaust(counter);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_RepeatedWindowsRemainIndependent()
    {
        var counter = Create(out var clock);

        for (int cycle = 0; cycle < 10; cycle++)
        {
            Exhaust(counter);

            AssertRejected(counter.TryAcquire(), Window);

            clock.Advance(Window);
        }

        Assert.Equal(Limit, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_MissedWindowsDoNotAccumulatePermits()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(TimeSpan.FromTicks(Window.Ticks * 100));

        Assert.Equal(Limit, counter.RemainingPermits);

        Exhaust(counter);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_LazyRefreshStartsWindowAtAccess()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window + TimeSpan.FromSeconds(15));

        Exhaust(counter);

        AssertRejected(counter.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_ReadAndAcquireDoNotResetTwice()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window);

        Assert.Equal(Limit, counter.RemainingPermits);

        AssertFresh(counter.TryAcquire());

        Assert.Equal(Limit - 1, counter.RemainingPermits);

        Assert.Equal(
            Limit - 2,
            counter.TryAcquire().RemainingPermits);
    }

    [Fact]
    public void AuthGlobalTime_Renewal_SecondWindowExpiresAtOwnBoundary()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        clock.Advance(Window + TimeSpan.FromSeconds(5));

        Exhaust(counter);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            counter.TryAcquire(),
            TimeSpan.FromTicks(1));

        clock.Advance(TimeSpan.FromTicks(1));

        AssertFresh(counter.TryAcquire());
    }

    [Fact]
    public void AuthGlobalTime_Integrity_IndependentClocksRemainIsolated()
    {
        var first = Create(out var firstClock);
        var second = Create(out _);

        Exhaust(first);
        Exhaust(second);

        firstClock.Advance(Window);

        AssertFresh(first.TryAcquire());

        AssertRejected(second.TryAcquire(), Window);
    }

    [Fact]
    public void AuthGlobalTime_Integrity_SharedClockSupportsDifferentWindows()
    {
        var clock = new ManualTimeProvider();

        var first =
            new AuthenticationGlobalPermitCounter(clock);

        Exhaust(first);

        var offset = TimeSpan.FromSeconds(10);

        clock.Advance(offset);

        var second =
            new AuthenticationGlobalPermitCounter(clock);

        Exhaust(second);

        clock.Advance(Window - offset);

        AssertFresh(first.TryAcquire());

        AssertRejected(second.TryAcquire(), offset);
    }

    [Fact]
    public void AuthGlobalTime_Integrity_PreviousRejectionRemainsImmutable()
    {
        var counter = Create(out var clock);

        Exhaust(counter);

        var rejected = counter.TryAcquire();

        clock.Advance(Window);

        AssertFresh(counter.TryAcquire());

        AssertRejected(rejected, Window);
    }

    [Fact]
    public void AuthGlobalTime_Integrity_PolicyLimitNeverChanges()
    {
        var counter = Create(out var clock);

        for (int cycle = 0; cycle < 5; cycle++)
        {
            Assert.Equal(Limit, counter.PermitLimit);

            Exhaust(counter);

            Assert.Equal(Limit, counter.PermitLimit);

            clock.Advance(Window);
        }

        Assert.Equal(Limit, counter.PermitLimit);
        Assert.Equal(Limit, counter.RemainingPermits);
    }
}
