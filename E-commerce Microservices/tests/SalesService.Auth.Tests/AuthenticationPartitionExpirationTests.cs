using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPartitionExpirationTests
{
    private static readonly TimeSpan Window =
        AuthenticationRateLimitPolicy.Window;

    private static IPAddress AddressFor(int index)
    {
        return IPAddress.Parse(
            $"10.44.{index / 256}.{index % 256}");
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry)
    {
        for (int index = 0; index < registry.Capacity; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }
    }

    // Group 1: manual monotonic clock.

    [Fact]
    public void AuthTime_ClockStartsAtZero()
    {
        var clock = new ManualTimeProvider();

        Assert.Equal(0L, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockFrequencyMatchesTicks()
    {
        var clock = new ManualTimeProvider();

        Assert.Equal(
            TimeSpan.TicksPerSecond,
            clock.TimestampFrequency);
    }

    [Fact]
    public void AuthTime_ClockAdvancesOneTick()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(1L, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockAdvancesOneSecond()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromSeconds(1));

        Assert.Equal(
            TimeSpan.TicksPerSecond,
            clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockAccumulatesAdvances()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromSeconds(20));
        clock.Advance(TimeSpan.FromSeconds(40));

        Assert.Equal(Window.Ticks, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockAcceptsZeroAdvance()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromSeconds(5));

        long before = clock.GetTimestamp();

        clock.Advance(TimeSpan.Zero);

        Assert.Equal(before, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockRejectsNegativeAdvance()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromSeconds(5));

        long before = clock.GetTimestamp();

        Assert.Throws<ArgumentOutOfRangeException>(
            () => clock.Advance(TimeSpan.FromTicks(-1)));

        Assert.Equal(before, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTime_ClockRejectsOverflow()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.MaxValue);

        Assert.Throws<OverflowException>(
            () => clock.Advance(TimeSpan.FromTicks(1)));

        Assert.Equal(long.MaxValue, clock.GetTimestamp());
    }

    // Group 2: temporal boundaries.

    [Fact]
    public void AuthTime_RegistryRejectsNullClock()
    {
        Assert.Throws<ArgumentNullException>(
            () => new AuthenticationPartitionRegistry(null!));
    }

    [Fact]
    public void AuthTime_RegistryStartsEmpty()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_IdentitySurvivesHalfWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        string key = registry.ResolvePartition(AddressFor(0));

        clock.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(1, registry.TrackedCount);
        Assert.Equal(key, registry.ResolvePartition(AddressFor(0)));
    }

    [Fact]
    public void AuthTime_IdentitySurvivesOneTickBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_CountRefreshesExactlyAtExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_CountRefreshesAfterExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window + TimeSpan.FromTicks(1));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_ResolveRefreshesWithoutCountRead()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));
        registry.ResolvePartition(AddressFor(1));

        clock.Advance(Window);

        string result = registry.ResolvePartition(AddressFor(2));

        Assert.Equal("ipv4:10.44.0.2", result);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_WindowStartsAtRegistryConstruction()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(TimeSpan.FromHours(1));

        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(1, registry.TrackedCount);

        clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(0, registry.TrackedCount);
    }

    // Group 3: capacity and window renewal.

    [Fact]
    public void AuthTime_FullCapacitySurvivesBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(registry.Capacity, registry.TrackedCount);

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            registry.ResolvePartition(AddressFor(registry.Capacity)));
    }

    [Fact]
    public void AuthTime_FullCapacityClearsAtExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_OverflowIdentityCanEnterNewWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        IPAddress address = AddressFor(registry.Capacity);

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            registry.ResolvePartition(address));

        clock.Advance(Window);

        Assert.Equal(
            AuthenticationClientIdentity.FromAddress(address),
            registry.ResolvePartition(address));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_OldIdentityCanReenterAfterExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        IPAddress address = AddressFor(0);

        string key = registry.ResolvePartition(address);

        clock.Advance(Window);

        Assert.Equal(0, registry.TrackedCount);
        Assert.Equal(key, registry.ResolvePartition(address));
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_CapacityCanBeFilledAgain()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        Assert.Equal(0, registry.TrackedCount);

        Fill(registry);

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_LongIdlePeriodClearsRegistry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(TimeSpan.FromHours(24));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_RenewedWindowStartsAtRefresh()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(TimeSpan.FromSeconds(90));

        registry.ResolvePartition(AddressFor(1));

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(1, registry.TrackedCount);

        clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_RepeatedWindowsRemainBounded()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        for (int window = 0; window < 5; window++)
        {
            Fill(registry);

            Assert.Equal(
                registry.Capacity,
                registry.TrackedCount);

            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                registry.ResolvePartition(
                    AddressFor(registry.Capacity)));

            clock.Advance(Window);

            Assert.Equal(0, registry.TrackedCount);
        }
    }

    // Group 4: reserved identities.

    [Fact]
    public void AuthTime_UnknownUsesNoCapacityBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            registry.ResolvePartition(null));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_UnknownRefreshesExpiredWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            registry.ResolvePartition(null));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_UnknownRemainsReservedAfterExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        clock.Advance(Window);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            registry.ResolvePartition(IPAddress.Any));

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            registry.ResolvePartition(IPAddress.IPv6Any));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_OverflowDoesNotExtendWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            registry.ResolvePartition(
                AddressFor(registry.Capacity)));

        clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_UnknownDoesNotExtendWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window - TimeSpan.FromTicks(1));

        registry.ResolvePartition(null);

        clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTime_ReservedKeysRemainDistinctAcrossWindows()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        for (int window = 0; window < 3; window++)
        {
            Fill(registry);

            string unknown = registry.ResolvePartition(null);

            string overflow = registry.ResolvePartition(
                AddressFor(registry.Capacity));

            Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                unknown);

            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                overflow);

            Assert.NotEqual(unknown, overflow);

            Assert.Equal(
                registry.Capacity,
                registry.TrackedCount);

            clock.Advance(Window);
        }

        Assert.Equal(0, registry.TrackedCount);
    }
}
