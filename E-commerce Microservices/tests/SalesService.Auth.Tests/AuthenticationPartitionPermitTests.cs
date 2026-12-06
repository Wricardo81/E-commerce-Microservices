using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPartitionPermitTests
{
    private static readonly IPAddress AddressA =
        IPAddress.Parse("10.50.0.1");

    private static readonly IPAddress AddressB =
        IPAddress.Parse("10.50.0.2");

    private static readonly IPAddress AddressC =
        IPAddress.Parse("10.50.0.3");

    private const int Limit =
        AuthenticationRateLimitPolicy.PerIpPermitLimit;

    private static AuthenticationPartitionRegistry CreateRegistry()
    {
        return new AuthenticationPartitionRegistry(
            new ManualTimeProvider());
    }

    private static void ConsumeAll(
        AuthenticationPartitionRegistry registry,
        IPAddress address)
    {
        for (int i = 0; i < Limit; i++)
        {
            Assert.True(registry.TryAcquire(address).IsAllowed);
        }
    }

    // Group 1: Permit acquisition (8 tests).

    [Fact]
    public void AuthQuota_FirstRequestIsAllowed()
    {
        var registry = CreateRegistry();

        Assert.True(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_FirstRequestLeavesFourPermits()
    {
        var registry = CreateRegistry();

        var decision = registry.TryAcquire(AddressA);

        Assert.Equal(Limit - 1, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_SecondRequestLeavesThreePermits()
    {
        var registry = CreateRegistry();

        registry.TryAcquire(AddressA);

        var decision = registry.TryAcquire(AddressA);

        Assert.Equal(Limit - 2, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_RemainingPermitsDecreaseSequentially()
    {
        var registry = CreateRegistry();

        for (int i = 1; i <= Limit; i++)
        {
            var decision = registry.TryAcquire(AddressA);

            Assert.True(decision.IsAllowed);
            Assert.Equal(Limit - i, decision.RemainingPermits);
        }
    }

    [Fact]
    public void AuthQuota_AllFivePermitsAreAllowed()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);
    }

    [Fact]
    public void AuthQuota_LastPermitIsAllowed()
    {
        var registry = CreateRegistry();

        for (int i = 1; i < Limit; i++)
        {
            registry.TryAcquire(AddressA);
        }

        Assert.True(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_LastPermitLeavesZeroRemaining()
    {
        var registry = CreateRegistry();

        for (int i = 1; i < Limit; i++)
        {
            registry.TryAcquire(AddressA);
        }

        var decision = registry.TryAcquire(AddressA);

        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_AllowedDecisionsHaveNoRetryAfter()
    {
        var registry = CreateRegistry();

        for (int i = 0; i < Limit; i++)
        {
            var decision = registry.TryAcquire(AddressA);

            Assert.True(decision.IsAllowed);
            Assert.Null(decision.RetryAfter);
        }
    }

    // Group 2: Rejection and saturation (6 tests).

    [Fact]
    public void AuthQuota_SixthRequestIsRejected()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_SeventhRequestIsRejected()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);
        registry.TryAcquire(AddressA);

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_RejectionLeavesZeroRemaining()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var decision = registry.TryAcquire(AddressA);

        Assert.Equal(0, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_RejectionProvidesFullWindowAtInitialTime()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var decision = registry.TryAcquire(AddressA);

        Assert.Equal<TimeSpan?>(
            AuthenticationRateLimitPolicy.Window,
            decision.RetryAfter);
    }

    [Fact]
    public void AuthQuota_RepeatedRejectionsRemainSaturated()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        for (int i = 0; i < 100; i++)
        {
            var decision = registry.TryAcquire(AddressA);

            Assert.False(decision.IsAllowed);
            Assert.Equal(0, decision.RemainingPermits);
        }
    }

    [Fact]
    public void AuthQuota_RejectionsDoNotExtendWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        ConsumeAll(registry, AddressA);

        clock.Advance(TimeSpan.FromSeconds(10));

        for (int i = 0; i < 20; i++)
        {
            var decision = registry.TryAcquire(AddressA);

            Assert.False(decision.IsAllowed);

            Assert.Equal<TimeSpan?>(
                AuthenticationRateLimitPolicy.Window -
                    TimeSpan.FromSeconds(10),
                decision.RetryAfter);
        }
    }

    // Group 3: Identity isolation (8 tests).

    [Fact]
    public void AuthQuota_SecondIdentityStartsWithFullQuota()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var decision = registry.TryAcquire(AddressB);

        Assert.True(decision.IsAllowed);
        Assert.Equal(Limit - 1, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_TwoIdentitiesHaveIndependentLimits()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);
        ConsumeAll(registry, AddressB);

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
        Assert.False(registry.TryAcquire(AddressB).IsAllowed);
    }

    [Fact]
    public void AuthQuota_ThreeIdentitiesHaveIndependentLimits()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);
        ConsumeAll(registry, AddressB);
        ConsumeAll(registry, AddressC);

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
        Assert.False(registry.TryAcquire(AddressB).IsAllowed);
        Assert.False(registry.TryAcquire(AddressC).IsAllowed);
    }

    [Fact]
    public void AuthQuota_InterleavedRequestsRemainIndependent()
    {
        var registry = CreateRegistry();

        for (int i = 1; i <= Limit; i++)
        {
            var first = registry.TryAcquire(AddressA);
            var second = registry.TryAcquire(AddressB);

            Assert.True(first.IsAllowed);
            Assert.True(second.IsAllowed);

            Assert.Equal(Limit - i, first.RemainingPermits);
            Assert.Equal(Limit - i, second.RemainingPermits);
        }
    }

    [Fact]
    public void AuthQuota_RejectionDoesNotConsumeAnotherQuota()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        for (int i = 0; i < 50; i++)
        {
            Assert.False(registry.TryAcquire(AddressA).IsAllowed);
        }

        ConsumeAll(registry, AddressB);
    }

    [Fact]
    public void AuthQuota_DifferentAddressesKeepDifferentUsage()
    {
        var registry = CreateRegistry();

        registry.TryAcquire(AddressA);
        registry.TryAcquire(AddressA);
        registry.TryAcquire(AddressA);

        registry.TryAcquire(AddressB);

        Assert.Equal(
            Limit - 4,
            registry.TryAcquire(AddressA).RemainingPermits);

        Assert.Equal(
            Limit - 2,
            registry.TryAcquire(AddressB).RemainingPermits);
    }

    [Fact]
    public void AuthQuota_SeparateRegistryInstancesAreIndependent()
    {
        var first = CreateRegistry();
        var second = CreateRegistry();

        ConsumeAll(first, AddressA);

        Assert.False(first.TryAcquire(AddressA).IsAllowed);

        var decision = second.TryAcquire(AddressA);

        Assert.True(decision.IsAllowed);
        Assert.Equal(Limit - 1, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_EquivalentAddressObjectsShareQuota()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var equivalent = IPAddress.Parse("10.50.0.1");

        Assert.False(registry.TryAcquire(equivalent).IsAllowed);
    }

    // Group 4: Network normalization (5 tests).

    [Fact]
    public void AuthQuota_Ipv4MappedIpv6SharesNativeIpv4Quota()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var mapped = AddressA.MapToIPv6();

        Assert.False(registry.TryAcquire(mapped).IsAllowed);
    }

    [Fact]
    public void AuthQuota_MappedIpv6ConsumptionAffectsNativeIpv4()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA.MapToIPv6());

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_Ipv6AddressesWithinSamePrefixShareQuota()
    {
        var registry = CreateRegistry();

        var first = IPAddress.Parse("2001:db8:50:1::1");
        var second = IPAddress.Parse("2001:db8:50:1::abcd");

        ConsumeAll(registry, first);

        Assert.False(registry.TryAcquire(second).IsAllowed);
    }

    [Fact]
    public void AuthQuota_DifferentIpv6PrefixesHaveIndependentQuotas()
    {
        var registry = CreateRegistry();

        var first = IPAddress.Parse("2001:db8:50:1::1");
        var second = IPAddress.Parse("2001:db8:50:2::1");

        ConsumeAll(registry, first);

        var decision = registry.TryAcquire(second);

        Assert.True(decision.IsAllowed);
        Assert.Equal(Limit - 1, decision.RemainingPermits);
    }

    [Fact]
    public void AuthQuota_NativeIpv4AndNativeIpv6RemainIndependent()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        var ipv6 = IPAddress.Parse("2001:db8:50:1::1");

        var decision = registry.TryAcquire(ipv6);

        Assert.True(decision.IsAllowed);
        Assert.Equal(Limit - 1, decision.RemainingPermits);
    }

    // Group 5: Registry integrity (3 tests).

    [Fact]
    public void AuthQuota_AcquisitionRegistersIdentityOnlyOnce()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        registry.TryAcquire(AddressA);

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuota_ResolutionDoesNotConsumePermits()
    {
        var registry = CreateRegistry();

        for (int i = 0; i < 20; i++)
        {
            registry.ResolvePartition(AddressA);
        }

        ConsumeAll(registry, AddressA);

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
    }

    [Fact]
    public void AuthQuota_ResolutionDoesNotResetConsumedPermits()
    {
        var registry = CreateRegistry();

        ConsumeAll(registry, AddressA);

        for (int i = 0; i < 20; i++)
        {
            registry.ResolvePartition(AddressA);
        }

        Assert.False(registry.TryAcquire(AddressA).IsAllowed);
    }
}
