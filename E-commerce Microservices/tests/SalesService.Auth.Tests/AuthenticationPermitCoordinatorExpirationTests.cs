using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitCoordinatorExpirationTests
{
    private static readonly TimeSpan Window =
        AuthenticationRateLimitPolicy.Window;

    private static IPAddress Address(int number)
    {
        return IPAddress.Parse($"192.0.2.{number}");
    }

    private static AuthenticationPermitCoordinator Create(
        out ManualTimeProvider clock)
    {
        clock = new ManualTimeProvider();
        return new AuthenticationPermitCoordinator(clock);
    }

    private static void Acquire(
        AuthenticationPermitCoordinator coordinator,
        IPAddress? address,
        int count)
    {
        for (int i = 0; i < count; i++)
        {
            Assert.True(coordinator.TryAcquire(address).IsAllowed);
        }
    }

    private static void FillGlobal(
        AuthenticationPermitCoordinator coordinator)
    {
        for (int i = 1; i <= 6; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }
    }

    private static void AssertRejected(
        AuthenticationPermitDecision decision,
        TimeSpan expectedRetry)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
        Assert.Equal<TimeSpan?>(expectedRetry, decision.RetryAfter);
    }

    private static void AssertAllowed(
        AuthenticationPermitDecision decision,
        int remaining)
    {
        Assert.True(decision.IsAllowed);
        Assert.Equal(remaining, decision.RemainingPermits);
        Assert.Null(decision.RetryAfter);
    }

    [Fact]
    public void AuthCoordinatorTime_Boundary_ZeroAdvanceDoesNotRenew()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(TimeSpan.Zero);

        AssertRejected(coordinator.TryAcquire(Address(1)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Boundary_OneTickBeforeExpiry()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            coordinator.TryAcquire(Address(1)),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthCoordinatorTime_Boundary_ExactExpiryRenews()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(Window);

        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
    }

    [Fact]
    public void AuthCoordinatorTime_Boundary_OneTickAfterExpiry()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(Window + TimeSpan.FromTicks(1));

        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
    }

    [Fact]
    public void AuthCoordinatorTime_Boundary_LongIdleDoesNotAccumulate()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(TimeSpan.FromDays(1));

        Acquire(coordinator, Address(1), 5);
        AssertRejected(coordinator.TryAcquire(Address(1)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Retry_IndividualFullWindow()
    {
        var coordinator = Create(out _);
        Acquire(coordinator, Address(1), 5);

        AssertRejected(coordinator.TryAcquire(Address(1)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Retry_GlobalHalfWindow()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(TimeSpan.FromSeconds(30));

        AssertRejected(
            coordinator.TryAcquire(Address(7)),
            TimeSpan.FromSeconds(30));
    }

    [Fact]
    public void AuthCoordinatorTime_Retry_FractionalSeconds()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(TimeSpan.FromMilliseconds(1250));

        AssertRejected(
            coordinator.TryAcquire(Address(1)),
            TimeSpan.FromMilliseconds(58750));
    }

    [Fact]
    public void AuthCoordinatorTime_Retry_RejectionsDoNotExtendWindow()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        for (int i = 1; i <= 5; i++)
        {
            clock.Advance(TimeSpan.FromSeconds(10));

            AssertRejected(
                coordinator.TryAcquire(Address(1)),
                Window - TimeSpan.FromSeconds(i * 10));
        }

        clock.Advance(TimeSpan.FromSeconds(10));
        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
    }

    [Fact]
    public void AuthCoordinatorTime_Retry_BothLimitsShareDeadline()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(TimeSpan.FromSeconds(17));

        var expected = TimeSpan.FromSeconds(43);

        AssertRejected(coordinator.TryAcquire(Address(1)), expected);
        AssertRejected(coordinator.TryAcquire(Address(7)), expected);
    }

    [Fact]
    public void AuthCoordinatorTime_Individual_PartialQuotaRenews()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 3);

        clock.Advance(Window);

        Acquire(coordinator, Address(1), 5);
        AssertRejected(coordinator.TryAcquire(Address(1)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Individual_MappedAddressRenews()
    {
        var coordinator = Create(out var clock);
        var native = Address(1);
        var mapped = native.MapToIPv6();

        Acquire(coordinator, native, 5);
        AssertRejected(coordinator.TryAcquire(mapped), Window);

        clock.Advance(Window);

        Acquire(coordinator, mapped, 4);
        AssertAllowed(coordinator.TryAcquire(native), 0);
        AssertRejected(coordinator.TryAcquire(mapped), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Individual_IPv6PrefixRenews()
    {
        var coordinator = Create(out var clock);
        var first = IPAddress.Parse("2001:db8:1:2::1");
        var second = IPAddress.Parse("2001:db8:1:2::2");

        Acquire(coordinator, first, 5);
        AssertRejected(coordinator.TryAcquire(second), Window);

        clock.Advance(Window);

        Acquire(coordinator, second, 4);
        AssertAllowed(coordinator.TryAcquire(first), 0);
        AssertRejected(coordinator.TryAcquire(second), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Individual_UnknownPartitionRenews()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, null, 5);

        AssertRejected(coordinator.TryAcquire(IPAddress.Any), Window);

        clock.Advance(Window);

        Acquire(coordinator, IPAddress.Any, 4);
        AssertAllowed(coordinator.TryAcquire(null), 0);
        AssertRejected(coordinator.TryAcquire(IPAddress.IPv6Any), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Individual_MultipleIdentitiesRenew()
    {
        var coordinator = Create(out var clock);

        Acquire(coordinator, Address(1), 5);
        Acquire(coordinator, Address(2), 5);

        clock.Advance(Window);

        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
        AssertAllowed(coordinator.TryAcquire(Address(2)), 4);
    }

    [Fact]
    public void AuthCoordinatorTime_Global_FullQuotaRenews()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window);

        FillGlobal(coordinator);
        AssertRejected(coordinator.TryAcquire(Address(7)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Global_PartialQuotaRenews()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 3);
        Acquire(coordinator, Address(2), 2);

        clock.Advance(Window);

        FillGlobal(coordinator);
        AssertRejected(coordinator.TryAcquire(Address(7)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Global_OneTickBeforeExpiry()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            coordinator.TryAcquire(Address(7)),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthCoordinatorTime_Global_MissedWindowsDoNotAccumulate()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(TimeSpan.FromMinutes(10));

        FillGlobal(coordinator);
        AssertRejected(coordinator.TryAcquire(Address(7)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Global_LastPermitAfterRenewal()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window);

        for (int i = 1; i <= 5; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }

        Acquire(coordinator, Address(6), 4);
        AssertAllowed(coordinator.TryAcquire(Address(7)), 0);
        AssertRejected(coordinator.TryAcquire(Address(8)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Sync_BothCountersRenewTogether()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window);

        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
        Acquire(coordinator, Address(1), 4);

        for (int i = 2; i <= 6; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }

        AssertRejected(coordinator.TryAcquire(Address(7)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Sync_LateIdentityUsesSharedWindow()
    {
        var coordinator = Create(out var clock);
        Acquire(coordinator, Address(1), 5);

        clock.Advance(TimeSpan.FromSeconds(50));
        Acquire(coordinator, Address(2), 5);

        AssertRejected(
            coordinator.TryAcquire(Address(2)),
            TimeSpan.FromSeconds(10));

        clock.Advance(TimeSpan.FromSeconds(10));

        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);
        AssertAllowed(coordinator.TryAcquire(Address(2)), 4);
    }

    [Fact]
    public void AuthCoordinatorTime_Sync_LazyRefreshReanchorsWindow()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(TimeSpan.FromSeconds(75));

        FillGlobal(coordinator);
        AssertRejected(coordinator.TryAcquire(Address(7)), Window);

        clock.Advance(TimeSpan.FromSeconds(45));

        AssertRejected(
            coordinator.TryAcquire(Address(7)),
            TimeSpan.FromSeconds(15));
    }

    [Fact]
    public void AuthCoordinatorTime_Sync_SameTimestampDoesNotResetTwice()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window);

        FillGlobal(coordinator);

        for (int i = 0; i < 10; i++)
        {
            AssertRejected(coordinator.TryAcquire(Address(7)), Window);
        }
    }

    [Fact]
    public void AuthCoordinatorTime_Sync_UnknownAndKnownRenewTogether()
    {
        var coordinator = Create(out var clock);

        Acquire(coordinator, null, 5);

        for (int i = 1; i <= 5; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }

        clock.Advance(Window);

        Acquire(coordinator, null, 5);

        for (int i = 1; i <= 5; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }

        AssertRejected(coordinator.TryAcquire(Address(6)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Integrity_IndependentClocks()
    {
        var first = Create(out var firstClock);
        var second = Create(out _);

        Acquire(first, Address(1), 5);
        Acquire(second, Address(1), 5);

        firstClock.Advance(Window);

        AssertAllowed(first.TryAcquire(Address(1)), 4);
        AssertRejected(second.TryAcquire(Address(1)), Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Integrity_SharedClockIndependentWindows()
    {
        var clock = new ManualTimeProvider();
        var first = new AuthenticationPermitCoordinator(clock);

        Acquire(first, Address(1), 5);

        clock.Advance(TimeSpan.FromSeconds(30));

        var second = new AuthenticationPermitCoordinator(clock);
        Acquire(second, Address(1), 5);

        clock.Advance(TimeSpan.FromSeconds(30));

        AssertAllowed(first.TryAcquire(Address(1)), 4);

        AssertRejected(
            second.TryAcquire(Address(1)),
            TimeSpan.FromSeconds(30));
    }

    [Fact]
    public void AuthCoordinatorTime_Integrity_PreviousDecisionsRemainImmutable()
    {
        var coordinator = Create(out var clock);

        var allowed = coordinator.TryAcquire(Address(1));
        Acquire(coordinator, Address(1), 4);

        var rejected = coordinator.TryAcquire(Address(1));

        clock.Advance(Window);
        AssertAllowed(coordinator.TryAcquire(Address(1)), 4);

        AssertAllowed(allowed, 4);
        AssertRejected(rejected, Window);
    }

    [Fact]
    public void AuthCoordinatorTime_Integrity_RepeatedWindowsRemainBounded()
    {
        var coordinator = Create(out var clock);

        for (int i = 0; i < 5; i++)
        {
            FillGlobal(coordinator);

            AssertRejected(
                coordinator.TryAcquire(Address(7)),
                Window);

            clock.Advance(Window);
        }
    }

    [Fact]
    public void AuthCoordinatorTime_Integrity_IndividualRejectionsPreserveRenewedGlobalQuota()
    {
        var coordinator = Create(out var clock);
        FillGlobal(coordinator);

        clock.Advance(Window);

        Acquire(coordinator, Address(1), 5);

        for (int i = 0; i < 100; i++)
        {
            AssertRejected(coordinator.TryAcquire(Address(1)), Window);
        }

        for (int i = 2; i <= 6; i++)
        {
            Acquire(coordinator, Address(i), 5);
        }

        AssertRejected(coordinator.TryAcquire(Address(7)), Window);
    }
}
