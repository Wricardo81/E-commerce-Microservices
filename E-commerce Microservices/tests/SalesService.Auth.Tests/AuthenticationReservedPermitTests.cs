using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationReservedPermitTests
{
    private static int Limit =>
        AuthenticationRateLimitPolicy.PerIpPermitLimit;

    private static AuthenticationPartitionRegistry Create()
    {
        return new AuthenticationPartitionRegistry(
            new ManualTimeProvider());
    }

    private static IPAddress AddressFor(int index)
    {
        return IPAddress.Parse(
            $"10.46.{index / 256}.{index % 256}");
    }

    private static IPAddress ExcessAddress(int index = 1)
    {
        return IPAddress.Parse($"10.47.0.{index}");
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry)
    {
        for (int i = 0; i < registry.Capacity; i++)
        {
            registry.ResolvePartition(AddressFor(i));
        }

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    private static void Exhaust(
        AuthenticationPartitionRegistry registry,
        IPAddress? address)
    {
        for (int i = 0; i < Limit; i++)
        {
            Assert.True(registry.TryAcquire(address).IsAllowed);
        }
    }

    // Unknown: 10 tests.

    [Fact]
    public void AuthReserved_UnknownFirstRequestIsAllowed()
    {
        var registry = Create();

        Assert.True(registry.TryAcquire(null).IsAllowed);
    }

    [Fact]
    public void AuthReserved_UnknownFirstRequestLeavesFour()
    {
        var registry = Create();

        Assert.Equal(Limit - 1,
            registry.TryAcquire(null).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_UnknownAllowsExactlyFive()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.False(registry.TryAcquire(null).IsAllowed);
    }

    [Fact]
    public void AuthReserved_UnknownLastPermitLeavesZero()
    {
        var registry = Create();

        for (int i = 0; i < Limit - 1; i++)
        {
            registry.TryAcquire(null);
        }

        var decision = registry.TryAcquire(null);

        Assert.True(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthReserved_UnknownRejectionHasRetryAfter()
    {
        var registry = Create();

        Exhaust(registry, null);

        var decision = registry.TryAcquire(null);

        Assert.False(decision.IsAllowed);
        Assert.Equal<TimeSpan?>(
            AuthenticationRateLimitPolicy.Window,
            decision.RetryAfter);
    }

    [Fact]
    public void AuthReserved_UnknownIpv4AnySharesQuota()
    {
        var registry = Create();

        registry.TryAcquire(null);

        Assert.Equal(Limit - 2,
            registry.TryAcquire(IPAddress.Any).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_UnknownIpv6AnySharesQuota()
    {
        var registry = Create();

        registry.TryAcquire(null);

        Assert.Equal(Limit - 2,
            registry.TryAcquire(IPAddress.IPv6Any).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_UnknownBroadcastSharesQuota()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.False(
            registry.TryAcquire(IPAddress.Broadcast).IsAllowed);
    }

    [Fact]
    public void AuthReserved_UnknownMulticastSharesQuota()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.False(registry.TryAcquire(
            IPAddress.Parse("224.0.0.1")).IsAllowed);
    }

    [Fact]
    public void AuthReserved_UnknownMappedAnySharesQuota()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.False(registry.TryAcquire(
            IPAddress.Any.MapToIPv6()).IsAllowed);
    }

    // Overflow: 10 tests.

    [Fact]
    public void AuthReserved_OverflowFirstRequestIsAllowed()
    {
        var registry = Create();

        Fill(registry);

        Assert.True(
            registry.TryAcquire(ExcessAddress()).IsAllowed);
    }

    [Fact]
    public void AuthReserved_OverflowFirstRequestLeavesFour()
    {
        var registry = Create();

        Fill(registry);

        Assert.Equal(Limit - 1,
            registry.TryAcquire(
                ExcessAddress()).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_OverflowAllowsExactlyFive()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        Assert.False(
            registry.TryAcquire(ExcessAddress()).IsAllowed);
    }

    [Fact]
    public void AuthReserved_OverflowDifferentAddressesShareQuota()
    {
        var registry = Create();

        Fill(registry);

        registry.TryAcquire(ExcessAddress(1));

        Assert.Equal(Limit - 2,
            registry.TryAcquire(
                ExcessAddress(2)).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_OverflowLastPermitLeavesZero()
    {
        var registry = Create();

        Fill(registry);

        for (int i = 0; i < Limit - 1; i++)
        {
            registry.TryAcquire(ExcessAddress());
        }

        var decision = registry.TryAcquire(ExcessAddress());

        Assert.True(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthReserved_OverflowSixthDistinctAddressIsRejected()
    {
        var registry = Create();

        Fill(registry);

        for (int i = 1; i <= Limit; i++)
        {
            Assert.True(
                registry.TryAcquire(ExcessAddress(i)).IsAllowed);
        }

        Assert.False(
            registry.TryAcquire(ExcessAddress(Limit + 1)).IsAllowed);
    }

    [Fact]
    public void AuthReserved_OverflowIpv6SharesQuota()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        Assert.False(registry.TryAcquire(
            IPAddress.Parse("2001:db8:46::1")).IsAllowed);
    }

    [Fact]
    public void AuthReserved_OverflowMappedIpv4SharesQuota()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        Assert.False(registry.TryAcquire(
            ExcessAddress(2).MapToIPv6()).IsAllowed);
    }

    [Fact]
    public void AuthReserved_OverflowRejectionHasRetryAfter()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        var decision = registry.TryAcquire(ExcessAddress());

        Assert.False(decision.IsAllowed);
        Assert.Equal<TimeSpan?>(
            AuthenticationRateLimitPolicy.Window,
            decision.RetryAfter);
    }

    [Fact]
    public void AuthReserved_OverflowRepeatedRejectionsStaySaturated()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        for (int i = 0; i < 100; i++)
        {
            var decision = registry.TryAcquire(ExcessAddress());

            Assert.False(decision.IsAllowed);
            Assert.Equal(0, decision.RemainingPermits);
        }
    }

    // Isolation: 6 tests.

    [Fact]
    public void AuthReserved_IsolationUnknownDoesNotConsumeOverflow()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, null);

        Assert.Equal(Limit - 1,
            registry.TryAcquire(
                ExcessAddress()).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IsolationOverflowDoesNotConsumeUnknown()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        Assert.Equal(Limit - 1,
            registry.TryAcquire(null).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IsolationUnknownDoesNotConsumeKnown()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.Equal(Limit - 1,
            registry.TryAcquire(AddressFor(0)).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IsolationKnownDoesNotConsumeUnknown()
    {
        var registry = Create();

        Exhaust(registry, AddressFor(0));

        Assert.Equal(Limit - 1,
            registry.TryAcquire(null).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IsolationOverflowDoesNotConsumeKnown()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, ExcessAddress());

        Assert.Equal(Limit - 1,
            registry.TryAcquire(AddressFor(0)).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IsolationKnownDoesNotConsumeOverflow()
    {
        var registry = Create();

        Fill(registry);
        Exhaust(registry, AddressFor(0));

        Assert.Equal(Limit - 1,
            registry.TryAcquire(
                ExcessAddress()).RemainingPermits);
    }

    // Integrity: 4 tests.

    [Fact]
    public void AuthReserved_IntegrityUnknownConsumesNoSlot()
    {
        var registry = Create();

        Exhaust(registry, null);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthReserved_IntegrityOverflowCannotIncreaseCapacity()
    {
        var registry = Create();

        Fill(registry);

        for (int i = 1; i <= 100; i++)
        {
            registry.TryAcquire(ExcessAddress(i));
        }

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthReserved_IntegrityResolutionDoesNotConsumeUnknown()
    {
        var registry = Create();

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                registry.ResolvePartition(null));
        }

        Assert.Equal(Limit - 1,
            registry.TryAcquire(null).RemainingPermits);
    }

    [Fact]
    public void AuthReserved_IntegrityResolutionDoesNotConsumeOverflow()
    {
        var registry = Create();

        Fill(registry);

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                registry.ResolvePartition(ExcessAddress()));
        }

        Assert.Equal(Limit - 1,
            registry.TryAcquire(
                ExcessAddress()).RemainingPermits);
    }
}
