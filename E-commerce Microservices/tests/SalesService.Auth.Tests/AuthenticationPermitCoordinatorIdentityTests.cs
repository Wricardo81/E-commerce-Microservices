using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitCoordinatorIdentityTests
{
    private static AuthenticationPermitCoordinator Create()
    {
        return new AuthenticationPermitCoordinator(
            new ManualTimeProvider());
    }

    private static IPAddress? Address(string? value)
    {
        return value is null
            ? null
            : IPAddress.Parse(value);
    }

    private static void AssertAllowed(
        AuthenticationPermitDecision decision,
        int remaining)
    {
        Assert.True(decision.IsAllowed);
        Assert.Equal(remaining, decision.RemainingPermits);
        Assert.Null(decision.RetryAfter);
    }

    private static void AssertRejected(
        AuthenticationPermitDecision decision)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);

        Assert.Equal<TimeSpan?>(
            TimeSpan.FromSeconds(60),
            decision.RetryAfter);
    }

    private static void VerifySharedQuota(
        string? first,
        string? second)
    {
        var coordinator = Create();

        for (int i = 0; i < 5; i++)
        {
            string? current = i % 2 == 0
                ? first
                : second;

            AssertAllowed(
                coordinator.TryAcquire(Address(current)),
                4 - i);
        }

        AssertRejected(
            coordinator.TryAcquire(Address(first)));

        AssertRejected(
            coordinator.TryAcquire(Address(second)));

        // Rejections must not consume the global quota.
        for (int i = 1; i <= 25; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(
                    IPAddress.Parse($"198.51.100.{i}")),
                Math.Min(4, 25 - i));
        }

        AssertRejected(
            coordinator.TryAcquire(
                IPAddress.Parse("198.51.100.200")));
    }

    private static void VerifyIndependentQuotas(
        string? first,
        string? second)
    {
        var coordinator = Create();

        for (int i = 0; i < 5; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(Address(first)),
                4 - i);

            AssertAllowed(
                coordinator.TryAcquire(Address(second)),
                4 - i);
        }

        AssertRejected(
            coordinator.TryAcquire(Address(first)));

        AssertRejected(
            coordinator.TryAcquire(Address(second)));

        // Both identities consumed exactly ten global permits.
        for (int i = 1; i <= 20; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(
                    IPAddress.Parse($"198.51.100.{i}")),
                Math.Min(4, 20 - i));
        }

        AssertRejected(
            coordinator.TryAcquire(
                IPAddress.Parse("198.51.100.200")));
    }

    // IPv4 identities: 5 tests.

    [Fact]
    public void AuthCoordinatorIdentity_IPv4_SameAddressSharesQuota()
    {
        VerifySharedQuota(
            "192.0.2.10",
            "192.0.2.10");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv4_AdjacentHostsAreIndependent()
    {
        VerifyIndependentQuotas(
            "192.0.2.10",
            "192.0.2.11");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv4_DifferentNetworksAreIndependent()
    {
        VerifyIndependentQuotas(
            "192.0.2.10",
            "203.0.113.10");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv4_PrivateHostsAreIndependent()
    {
        VerifyIndependentQuotas(
            "10.0.0.10",
            "10.0.0.11");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv4_LoopbackAndRemoteAreIndependent()
    {
        VerifyIndependentQuotas(
            "127.0.0.1",
            "192.0.2.10");
    }

    // IPv4 mapped into IPv6: 5 tests.

    [Fact]
    public void AuthCoordinatorIdentity_Mapped_NativeAndMappedShareQuota()
    {
        VerifySharedQuota(
            "192.0.2.10",
            "::ffff:192.0.2.10");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Mapped_HexAndNativeShareQuota()
    {
        VerifySharedQuota(
            "::ffff:c000:020a",
            "192.0.2.10");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Mapped_RepresentationsShareQuota()
    {
        VerifySharedQuota(
            "::ffff:192.0.2.10",
            "::ffff:c000:020a");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Mapped_DifferentHostsAreIndependent()
    {
        VerifyIndependentQuotas(
            "::ffff:192.0.2.10",
            "::ffff:192.0.2.11");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Mapped_LoopbackSharesNativeQuota()
    {
        VerifySharedQuota(
            "127.0.0.1",
            "::ffff:127.0.0.1");
    }

    // IPv6 prefix normalization: 5 tests.

    [Fact]
    public void AuthCoordinatorIdentity_IPv6_SamePrefixSharesQuota()
    {
        VerifySharedQuota(
            "2001:db8:1:2::1",
            "2001:db8:1:2::2");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv6_HostBitsShareQuota()
    {
        VerifySharedQuota(
            "2001:db8:1:2::1",
            "2001:db8:1:2:ffff:ffff:ffff:ffff");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv6_AdjacentPrefixesAreIndependent()
    {
        VerifyIndependentQuotas(
            "2001:db8:1:2::1",
            "2001:db8:1:3::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv6_ExpandedAndCompressedShareQuota()
    {
        VerifySharedQuota(
            "2001:0db8:0001:0002:0000:0000:0000:0001",
            "2001:db8:1:2::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_IPv6_ScopeDoesNotSplitQuota()
    {
        VerifySharedQuota(
            "fe80::1%3",
            "fe80::1%7");
    }

    // Unknown identities: 5 tests.

    [Fact]
    public void AuthCoordinatorIdentity_Unknown_NullAndIPv4AnyShareQuota()
    {
        VerifySharedQuota(
            null,
            "0.0.0.0");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Unknown_NullAndIPv6AnyShareQuota()
    {
        VerifySharedQuota(
            null,
            "::");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Unknown_BroadcastSharesQuota()
    {
        VerifySharedQuota(
            "255.255.255.255",
            null);
    }

    [Fact]
    public void AuthCoordinatorIdentity_Unknown_MulticastFamiliesShareQuota()
    {
        VerifySharedQuota(
            "224.0.0.1",
            "ff02::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Unknown_MappedAnySharesQuota()
    {
        VerifySharedQuota(
            "::ffff:0.0.0.0",
            "::");
    }

    // Partition isolation: 5 tests.

    [Fact]
    public void AuthCoordinatorIdentity_Isolation_UnknownAndIPv4()
    {
        VerifyIndependentQuotas(
            null,
            "192.0.2.10");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Isolation_UnknownAndIPv6()
    {
        VerifyIndependentQuotas(
            null,
            "2001:db8:1:2::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Isolation_IPv4AndNativeIPv6()
    {
        VerifyIndependentQuotas(
            "192.0.2.10",
            "2001:db8:1:2::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Isolation_IPv6LoopbackAndPrefix()
    {
        VerifyIndependentQuotas(
            "::1",
            "2001:db8:1:2::1");
    }

    [Fact]
    public void AuthCoordinatorIdentity_Isolation_LoopbackFamilies()
    {
        VerifyIndependentQuotas(
            "127.0.0.1",
            "::1");
    }

    // Combined global quota: 5 tests.

    private static void FillGlobalExcept(
        AuthenticationPermitCoordinator coordinator,
        int remaining)
    {
        int count = 30 - remaining;

        for (int i = 1; i <= count; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(
                    IPAddress.Parse($"198.51.100.{i}")),
                Math.Min(4, 30 - i));
        }
    }

    [Fact]
    public void AuthCoordinatorIdentity_Global_UnknownUsesLastPermit()
    {
        var coordinator = Create();

        FillGlobalExcept(coordinator, 1);

        AssertAllowed(
            coordinator.TryAcquire(null),
            0);

        AssertRejected(
            coordinator.TryAcquire(
                IPAddress.IPv6Any));

        AssertRejected(
            coordinator.TryAcquire(
                IPAddress.Parse("192.0.2.10")));
    }

    [Fact]
    public void AuthCoordinatorIdentity_Global_MappedUsesLastTwoPermits()
    {
        var coordinator = Create();

        FillGlobalExcept(coordinator, 2);

        AssertAllowed(
            coordinator.TryAcquire(
                Address("192.0.2.10")),
            1);

        AssertAllowed(
            coordinator.TryAcquire(
                Address("::ffff:192.0.2.10")),
            0);

        AssertRejected(
            coordinator.TryAcquire(
                Address("192.0.2.10")));
    }

    [Fact]
    public void AuthCoordinatorIdentity_Global_IPv6PrefixUsesLastThreePermits()
    {
        var coordinator = Create();

        FillGlobalExcept(coordinator, 3);

        for (int i = 1; i <= 3; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(
                    Address($"2001:db8:1:2::{i}")),
                3 - i);
        }

        AssertRejected(
            coordinator.TryAcquire(
                Address("2001:db8:1:3::1")));
    }

    [Fact]
    public void AuthCoordinatorIdentity_Global_MixedFamiliesShareGlobalLimit()
    {
        var coordinator = Create();

        FillGlobalExcept(coordinator, 4);

        AssertAllowed(
            coordinator.TryAcquire(
                Address("192.0.2.10")),
            3);

        AssertAllowed(
            coordinator.TryAcquire(
                Address("::ffff:192.0.2.10")),
            2);

        AssertAllowed(
            coordinator.TryAcquire(
                Address("2001:db8:1:2::1")),
            1);

        AssertAllowed(
            coordinator.TryAcquire(null),
            0);

        AssertRejected(
            coordinator.TryAcquire(
                Address("203.0.113.10")));
    }

    [Fact]
    public void AuthCoordinatorIdentity_Global_UnknownRejectionsPreserveLastPermit()
    {
        var coordinator = Create();

        for (int i = 0; i < 5; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(null),
                4 - i);
        }

        for (int i = 1; i <= 24; i++)
        {
            AssertAllowed(
                coordinator.TryAcquire(
                    Address($"198.51.100.{i}")),
                Math.Min(4, 25 - i));
        }

        for (int i = 0; i < 100; i++)
        {
            AssertRejected(
                coordinator.TryAcquire(
                    Address("::")));

            AssertRejected(
                coordinator.TryAcquire(
                    Address("255.255.255.255")));
        }

        AssertAllowed(
            coordinator.TryAcquire(
                Address("2001:db8:1:2::1")),
            0);

        AssertRejected(
            coordinator.TryAcquire(
                Address("192.0.2.10")));
    }
}
