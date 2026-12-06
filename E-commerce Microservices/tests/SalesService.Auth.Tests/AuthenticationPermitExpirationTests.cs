using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitExpirationTests
{
    private static readonly TimeSpan Window =
        AuthenticationRateLimitPolicy.Window;

    private const int Limit =
        AuthenticationRateLimitPolicy.PerIpPermitLimit;

    private static IPAddress AddressFor(int index)
    {
        return IPAddress.Parse(
            $"10.46.{index / 256}.{index % 256}");
    }

    private static void Exhaust(
        AuthenticationPartitionRegistry registry,
        IPAddress? address)
    {
        for (int index = 0; index < Limit; index++)
        {
            Assert.True(registry.TryAcquire(address).IsAllowed);
        }
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry)
    {
        for (int index = 0; index < registry.Capacity; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }

        Assert.Equal(registry.Capacity, registry.TrackedCount);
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

    // Individual quota expiration.

    [Fact]
    public void AuthQuotaTime_IndividualExactBoundaryRenewsQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualOneTickBeforeExpiryRemainsBlocked()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthQuotaTime_IndividualOneTickAfterExpiryRenewsQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window + TimeSpan.FromTicks(1));

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualPartialConsumptionIsReset()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Assert.True(registry.TryAcquire(address).IsAllowed);
        Assert.True(registry.TryAcquire(address).IsAllowed);

        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualLongIdlePeriodRenewsQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromHours(24));

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualMultipleWindowsRemainUsable()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        for (int cycle = 0; cycle < 10; cycle++)
        {
            Exhaust(registry, address);
            AssertRejected(registry.TryAcquire(address), Window);
            clock.Advance(Window);
        }

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualMappedIpv4QuotaRenews()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address.MapToIPv6());
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IndividualIpv6PrefixQuotaRenews()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, IPAddress.Parse("2001:db8:1::1"));
        clock.Advance(Window);

        AssertFresh(
            registry.TryAcquire(IPAddress.Parse("2001:db8:1::2")));
    }

    [Fact]
    public void AuthQuotaTime_IndividualAllPermitsAvailableAfterRenewal()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        Exhaust(registry, address);
        AssertRejected(registry.TryAcquire(address), Window);
    }

    [Fact]
    public void AuthQuotaTime_IndividualZeroAdvanceDoesNotRenewQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.Zero);

        AssertRejected(registry.TryAcquire(address), Window);
    }

    // RetryAfter precision.

    [Fact]
    public void AuthQuotaTime_RetryInitialRejectionReturnsFullWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);

        AssertRejected(registry.TryAcquire(address), Window);
    }

    [Fact]
    public void AuthQuotaTime_RetryAfterOneSecondReturns59Seconds()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromSeconds(1));

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromSeconds(59));
    }

    [Fact]
    public void AuthQuotaTime_RetryHalfWindowReturns30Seconds()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromSeconds(30));

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromSeconds(30));
    }

    [Fact]
    public void AuthQuotaTime_RetryFractionalSecondIsPreserved()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromMilliseconds(1250));

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromMilliseconds(58750));
    }

    [Fact]
    public void AuthQuotaTime_RetryOneTickPrecisionIsPreserved()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromTicks(1));

        AssertRejected(
            registry.TryAcquire(address),
            Window - TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthQuotaTime_RetryDecreasesWithElapsedTime()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);

        for (int second = 1; second < 60; second++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));

            AssertRejected(
                registry.TryAcquire(address),
                TimeSpan.FromSeconds(60 - second));
        }
    }

    [Fact]
    public void AuthQuotaTime_RetryRepeatedRejectionsDoNotExtendWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(TimeSpan.FromSeconds(20));

        for (int index = 0; index < 100; index++)
        {
            AssertRejected(
                registry.TryAcquire(address),
                TimeSpan.FromSeconds(40));
        }

        clock.Advance(TimeSpan.FromSeconds(40));

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_RetryNewWindowStartsAtRefresh()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window + TimeSpan.FromSeconds(17));

        Exhaust(registry, address);

        AssertRejected(registry.TryAcquire(address), Window);
    }

    // Unknown partition renewal.

    [Fact]
    public void AuthQuotaTime_UnknownRenewsAtExactBoundary()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, null);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(null));
    }

    [Fact]
    public void AuthQuotaTime_UnknownRemainsBlockedBeforeBoundary()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, null);
        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            registry.TryAcquire(null),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthQuotaTime_UnknownEquivalentAddressesShareRenewal()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, IPAddress.Any);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(IPAddress.IPv6Any));
        Assert.Equal(
            Limit - 2,
            registry.TryAcquire(null).RemainingPermits);
    }

    [Fact]
    public void AuthQuotaTime_UnknownPartialConsumptionIsReset()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Assert.True(registry.TryAcquire(null).IsAllowed);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(null));
    }

    [Fact]
    public void AuthQuotaTime_UnknownRenewalConsumesNoTrackedSlot()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, null);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(null));
        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaTime_UnknownRenewalTriggeredByKnownAddress()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, null);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(AddressFor(1)));
        AssertFresh(registry.TryAcquire(null));
    }

    // Overflow partition renewal.

    [Fact]
    public void AuthQuotaTime_OverflowRemainsBlockedBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(registry.Capacity);

        Fill(registry);
        Exhaust(registry, address);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromTicks(1));
    }

    [Fact]
    public void AuthQuotaTime_OverflowQuotaRenewsAfterRefill()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(registry.Capacity);

        Fill(registry);
        Exhaust(registry, address);

        clock.Advance(Window);
        Fill(registry);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_OverflowFormerIdentityCanBecomeTracked()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(registry.Capacity);

        Fill(registry);
        Exhaust(registry, address);

        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(address));
        Assert.Equal(1, registry.TrackedCount);

        Assert.NotEqual(
            AuthenticationPartitionRegistry.OverflowPartition,
            registry.ResolvePartition(address));
    }

    [Fact]
    public void AuthQuotaTime_OverflowPartialConsumptionIsReset()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(registry.Capacity);

        Fill(registry);
        Assert.True(registry.TryAcquire(address).IsAllowed);

        clock.Advance(Window);
        Fill(registry);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_OverflowDistinctAddressesShareRenewedQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);
        Exhaust(registry, AddressFor(registry.Capacity));

        clock.Advance(Window);
        Fill(registry);

        for (int index = 0; index < Limit; index++)
        {
            Assert.True(
                registry.TryAcquire(
                    AddressFor(registry.Capacity + index)).IsAllowed);
        }

        AssertRejected(
            registry.TryAcquire(
                AddressFor(registry.Capacity + Limit)),
            Window);
    }

    [Fact]
    public void AuthQuotaTime_OverflowRenewedCapacityRemainsBounded()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        for (int cycle = 0; cycle < 3; cycle++)
        {
            Fill(registry);

            Exhaust(
                registry,
                AddressFor(registry.Capacity));

            Assert.Equal(
                registry.Capacity,
                registry.TrackedCount);

            clock.Advance(Window);
        }

        Assert.Equal(0, registry.TrackedCount);
    }

    // Integrity across windows.

    [Fact]
    public void AuthQuotaTime_IntegrityAllPartitionsRenewTogether()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var known = AddressFor(1);
        var overflow = AddressFor(registry.Capacity);

        Fill(registry);
        Exhaust(registry, known);
        Exhaust(registry, null);
        Exhaust(registry, overflow);

        clock.Advance(Window);
        Fill(registry);

        AssertFresh(registry.TryAcquire(known));
        AssertFresh(registry.TryAcquire(null));
        AssertFresh(registry.TryAcquire(overflow));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityCountReadRenewsConsumedPermits()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        Assert.Equal(0, registry.TrackedCount);
        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityResolveRenewsConsumedPermits()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        registry.ResolvePartition(address);

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityMultipleIdentitiesRenewIndependently()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var first = AddressFor(1);
        var second = AddressFor(2);

        Exhaust(registry, first);
        Assert.True(registry.TryAcquire(second).IsAllowed);

        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(first));
        AssertFresh(registry.TryAcquire(second));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityLateIdentityUsesSharedWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        clock.Advance(TimeSpan.FromSeconds(59));
        Exhaust(registry, address);

        AssertRejected(
            registry.TryAcquire(address),
            TimeSpan.FromSeconds(1));

        clock.Advance(TimeSpan.FromSeconds(1));

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityCountReadDoesNotConsumeRenewedQuota()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        for (int index = 0; index < 100; index++)
        {
            Assert.Equal(0, registry.TrackedCount);
        }

        AssertFresh(registry.TryAcquire(address));
    }

    [Fact]
    public void AuthQuotaTime_IntegrityRenewedWindowDoesNotResetTwice()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);
        clock.Advance(Window);

        AssertFresh(registry.TryAcquire(address));

        Assert.Equal(1, registry.TrackedCount);
        registry.ResolvePartition(address);

        Assert.Equal(
            Limit - 2,
            registry.TryAcquire(address).RemainingPermits);
    }

    [Fact]
    public void AuthQuotaTime_IntegrityInstancesKeepIndependentWindows()
    {
        var firstClock = new ManualTimeProvider();
        var secondClock = new ManualTimeProvider();

        var first = new AuthenticationPartitionRegistry(firstClock);
        var second = new AuthenticationPartitionRegistry(secondClock);
        var address = AddressFor(1);

        Exhaust(first, address);
        Exhaust(second, address);

        firstClock.Advance(Window);

        AssertFresh(first.TryAcquire(address));
        AssertRejected(second.TryAcquire(address), Window);
    }

    [Fact]
    public void AuthQuotaTime_IntegrityOldDecisionsRemainImmutable()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);
        var address = AddressFor(1);

        Exhaust(registry, address);

        var previous = registry.TryAcquire(address);

        clock.Advance(Window);
        AssertFresh(registry.TryAcquire(address));

        AssertRejected(previous, Window);
    }

    [Fact]
    public void AuthQuotaTime_IntegrityRepeatedRenewalsDoNotAccumulateSlots()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        for (int cycle = 0; cycle < 20; cycle++)
        {
            for (int index = 0; index < 10; index++)
            {
                AssertFresh(
                    registry.TryAcquire(
                        AddressFor(cycle * 10 + index)));
            }

            Assert.Equal(10, registry.TrackedCount);

            clock.Advance(Window);
        }

        Assert.Equal(0, registry.TrackedCount);
    }
}
