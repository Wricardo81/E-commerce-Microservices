using System;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitCoordinatorConcurrencyTests
{
    private static IPAddress Address(int number)
    {
        return IPAddress.Parse($"192.0.2.{number}");
    }

    private static AuthenticationPermitDecision[] RunParallel(
        AuthenticationPermitCoordinator coordinator,
        int count,
        Func<int, IPAddress?> addressFactory)
    {
        var results = new AuthenticationPermitDecision[count];

        Parallel.For(
            0,
            count,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 8
            },
            index =>
            {
                results[index] = coordinator.TryAcquire(
                    addressFactory(index));
            });

        return results;
    }

    private static void AssertBatch(
        AuthenticationPermitDecision[] results,
        int expectedAllowed,
        TimeSpan expectedRetry)
    {
        Assert.Equal(
            expectedAllowed,
            results.Count(result => result.IsAllowed));

        Assert.Equal(
            results.Length - expectedAllowed,
            results.Count(result => !result.IsAllowed));

        Assert.All(results, result =>
        {
            Assert.NotNull(result);

            if (result.IsAllowed)
            {
                Assert.Null(result.RetryAfter);
                Assert.InRange(result.RemainingPermits, 0, 4);
            }
            else
            {
                Assert.Equal(0, result.RemainingPermits);
                Assert.Equal<TimeSpan?>(
                    expectedRetry,
                    result.RetryAfter);
            }
        });
    }

    private static void FillGlobal(
        AuthenticationPermitCoordinator coordinator)
    {
        for (int identity = 1; identity <= 6; identity++)
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                Assert.True(
                    coordinator.TryAcquire(Address(identity)).IsAllowed);
            }
        }
    }

    private static void VerifyIndividual(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        var results = RunParallel(
            coordinator,
            workers,
            _ => Address(1));

        AssertBatch(
            results,
            Math.Min(workers, 5),
            TimeSpan.FromSeconds(60));

        var balances = results
            .Where(result => result.IsAllowed)
            .Select(result => result.RemainingPermits)
            .OrderBy(value => value)
            .ToArray();

        Assert.Equal(
            Enumerable.Range(
                5 - Math.Min(workers, 5),
                Math.Min(workers, 5)).ToArray(),
            balances);
    }

    private static void VerifyGlobal(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        var results = RunParallel(
            coordinator,
            workers,
            index => Address(index + 1));

        AssertBatch(
            results,
            Math.Min(workers, 30),
            TimeSpan.FromSeconds(60));

        if (workers >= 30)
        {
            Assert.False(
                coordinator.TryAcquire(Address(250)).IsAllowed);
        }
    }

    private static void VerifyAtomicRejections(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        for (int attempt = 0; attempt < 5; attempt++)
        {
            Assert.True(
                coordinator.TryAcquire(Address(1)).IsAllowed);
        }

        var rejected = RunParallel(
            coordinator,
            workers,
            _ => Address(1));

        AssertBatch(
            rejected,
            0,
            TimeSpan.FromSeconds(60));

        var remaining = RunParallel(
            coordinator,
            25,
            index => Address(index + 2));

        AssertBatch(
            remaining,
            25,
            TimeSpan.FromSeconds(60));

        Assert.False(
            coordinator.TryAcquire(Address(250)).IsAllowed);
    }

    private static void VerifyMappedIdentity(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        var results = RunParallel(
            coordinator,
            workers,
            index => index % 2 == 0
                ? Address(1)
                : Address(1).MapToIPv6());

        AssertBatch(
            results,
            5,
            TimeSpan.FromSeconds(60));
    }

    private static void VerifyIpv6Prefix(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        var results = RunParallel(
            coordinator,
            workers,
            index => IPAddress.Parse(
                $"2001:db8:1:2::{index + 1:x}"));

        AssertBatch(
            results,
            5,
            TimeSpan.FromSeconds(60));
    }

    private static void VerifyUnknown(int workers)
    {
        var coordinator = new AuthenticationPermitCoordinator(
            new ManualTimeProvider());

        var results = RunParallel(
            coordinator,
            workers,
            index => (index % 4) switch
            {
                0 => null,
                1 => IPAddress.Any,
                2 => IPAddress.IPv6Any,
                _ => IPAddress.Broadcast
            });

        AssertBatch(
            results,
            5,
            TimeSpan.FromSeconds(60));

        Assert.True(
            coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    private static void VerifyRenewal(int workers)
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);

        FillGlobal(coordinator);

        clock.Advance(
            TimeSpan.FromSeconds(60) - TimeSpan.FromTicks(1));

        AssertBatch(
            RunParallel(
                coordinator,
                workers,
                index => Address(index + 1)),
            0,
            TimeSpan.FromTicks(1));

        clock.Advance(TimeSpan.FromTicks(1));

        AssertBatch(
            RunParallel(
                coordinator,
                workers,
                index => Address(index + 1)),
            Math.Min(workers, 30),
            TimeSpan.FromSeconds(60));
    }

    private static void VerifyIsolation(int workers)
    {
        var clock = new ManualTimeProvider();

        var first = new AuthenticationPermitCoordinator(clock);
        var second = new AuthenticationPermitCoordinator(clock);

        FillGlobal(first);

        AuthenticationPermitDecision[] firstResults =
            Array.Empty<AuthenticationPermitDecision>();

        AuthenticationPermitDecision[] secondResults =
            Array.Empty<AuthenticationPermitDecision>();

        Parallel.Invoke(
            () => firstResults = RunParallel(
                first,
                workers,
                index => Address(index + 1)),
            () => secondResults = RunParallel(
                second,
                workers,
                index => Address(index + 1)));

        AssertBatch(
            firstResults,
            0,
            TimeSpan.FromSeconds(60));

        AssertBatch(
            secondResults,
            Math.Min(workers, 30),
            TimeSpan.FromSeconds(60));
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Individual_Workers2()
    {
        VerifyIndividual(2);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Individual_Workers5()
    {
        VerifyIndividual(5);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Individual_Workers6()
    {
        VerifyIndividual(6);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Individual_Workers32()
    {
        VerifyIndividual(32);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Individual_Workers128()
    {
        VerifyIndividual(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Global_Workers10()
    {
        VerifyGlobal(10);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Global_Workers29()
    {
        VerifyGlobal(29);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Global_Workers30()
    {
        VerifyGlobal(30);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Global_Workers31()
    {
        VerifyGlobal(31);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Global_Workers128()
    {
        VerifyGlobal(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Atomic_Workers8()
    {
        VerifyAtomicRejections(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Atomic_Workers16()
    {
        VerifyAtomicRejections(16);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Atomic_Workers32()
    {
        VerifyAtomicRejections(32);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Atomic_Workers64()
    {
        VerifyAtomicRejections(64);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Atomic_Workers128()
    {
        VerifyAtomicRejections(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Mapped_Workers8()
    {
        VerifyMappedIdentity(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Mapped_Workers16()
    {
        VerifyMappedIdentity(16);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Mapped_Workers32()
    {
        VerifyMappedIdentity(32);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Mapped_Workers64()
    {
        VerifyMappedIdentity(64);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Mapped_Workers128()
    {
        VerifyMappedIdentity(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_IPv6_Workers8()
    {
        VerifyIpv6Prefix(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_IPv6_Workers16()
    {
        VerifyIpv6Prefix(16);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_IPv6_Workers32()
    {
        VerifyIpv6Prefix(32);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_IPv6_Workers64()
    {
        VerifyIpv6Prefix(64);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_IPv6_Workers128()
    {
        VerifyIpv6Prefix(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Unknown_Workers8()
    {
        VerifyUnknown(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Unknown_Workers16()
    {
        VerifyUnknown(16);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Unknown_Workers32()
    {
        VerifyUnknown(32);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Unknown_Workers64()
    {
        VerifyUnknown(64);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Unknown_Workers128()
    {
        VerifyUnknown(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Renewal_Workers8()
    {
        VerifyRenewal(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Renewal_Workers29()
    {
        VerifyRenewal(29);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Renewal_Workers30()
    {
        VerifyRenewal(30);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Renewal_Workers31()
    {
        VerifyRenewal(31);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Renewal_Workers128()
    {
        VerifyRenewal(128);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Isolation_Workers8()
    {
        VerifyIsolation(8);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Isolation_Workers29()
    {
        VerifyIsolation(29);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Isolation_Workers30()
    {
        VerifyIsolation(30);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Isolation_Workers31()
    {
        VerifyIsolation(31);
    }

    [Fact]
    public void AuthCoordinatorConcurrent_Isolation_Workers128()
    {
        VerifyIsolation(128);
    }

}
