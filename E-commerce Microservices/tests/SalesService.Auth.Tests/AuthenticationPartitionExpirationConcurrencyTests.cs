using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPartitionExpirationConcurrencyTests
{
    private const int WorkerCount = 8;

    private static readonly TimeSpan Window =
        AuthenticationRateLimitPolicy.Window;

    private static IPAddress AddressFor(int index)
    {
        return IPAddress.Parse(
            $"10.45.{index / 256}.{index % 256}");
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry)
    {
        for (int index = 0; index < registry.Capacity; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }
    }

    private static void RunParallel(
        int count,
        Action<int> action)
    {
        Parallel.For(
            0,
            count,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = WorkerCount
            },
            action);
    }

    [Fact]
    public void AuthTimeConcurrency_ClockAccumulatesParallelTicks()
    {
        var clock = new ManualTimeProvider();

        RunParallel(
            1000,
            _ => clock.Advance(TimeSpan.FromTicks(1)));

        Assert.Equal(1000L, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTimeConcurrency_ClockAccumulatesParallelSeconds()
    {
        var clock = new ManualTimeProvider();

        RunParallel(
            WorkerCount,
            _ => clock.Advance(TimeSpan.FromSeconds(1)));

        Assert.Equal(
            TimeSpan.FromSeconds(WorkerCount).Ticks,
            clock.GetTimestamp());
    }

    [Fact]
    public void AuthTimeConcurrency_ZeroAdvancesPreserveTimestamp()
    {
        var clock = new ManualTimeProvider();

        clock.Advance(Window);

        RunParallel(
            100,
            _ => clock.Advance(TimeSpan.Zero));

        Assert.Equal(Window.Ticks, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTimeConcurrency_ReadsRemainWithinFinalTimestamp()
    {
        var clock = new ManualTimeProvider();
        var observations = new ConcurrentBag<long>();

        RunParallel(1000, _ =>
        {
            clock.Advance(TimeSpan.FromTicks(1));
            observations.Add(clock.GetTimestamp());
        });

        Assert.Equal(1000, observations.Count);

        Assert.All(
            observations,
            value => Assert.InRange(value, 1L, 1000L));

        Assert.Equal(1000L, clock.GetTimestamp());
    }

    [Fact]
    public void AuthTimeConcurrency_SameIdentitySurvivesBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        registry.ResolvePartition(AddressFor(0));

        clock.Advance(Window - TimeSpan.FromTicks(1));

        RunParallel(
            100,
            _ => registry.ResolvePartition(AddressFor(0)));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_FullRegistrySurvivesBeforeExpiry()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        var results = new ConcurrentBag<string>();

        RunParallel(
            WorkerCount,
            index => results.Add(
                registry.ResolvePartition(
                    AddressFor(registry.Capacity + index))));

        Assert.All(
            results,
            key => Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                key));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_ParallelCountReadsClearExpiredWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        var counts = new ConcurrentBag<int>();

        RunParallel(
            100,
            _ => counts.Add(registry.TrackedCount));

        Assert.All(counts, count => Assert.Equal(0, count));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_SameIdentityUsesOneRenewedSlot()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        var results = new ConcurrentBag<string>();

        RunParallel(
            100,
            _ => results.Add(
                registry.ResolvePartition(AddressFor(2000))));

        Assert.All(
            results,
            key => Assert.Equal("ipv4:10.45.7.208", key));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_DistinctIdentitiesSurviveRenewal()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(
            WorkerCount,
            index => registry.ResolvePartition(
                AddressFor(2000 + index)));

        Assert.Equal(WorkerCount, registry.TrackedCount);
    }

    [Fact]
    public async Task AuthTimeConcurrency_ReleasedWorkersShareNewWindow()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        Task<string>[] workers = Enumerable
            .Range(0, WorkerCount)
            .Select(async index =>
            {
                await gate.Task;

                return registry.ResolvePartition(
                    AddressFor(2000 + index));
            })
            .ToArray();

        clock.Advance(Window);
        gate.SetResult(true);

        string[] results = await Task.WhenAll(workers);

        Assert.Equal(
            WorkerCount,
            results.Distinct(StringComparer.Ordinal).Count());

        Assert.DoesNotContain(
            AuthenticationPartitionRegistry.OverflowPartition,
            results);

        Assert.Equal(WorkerCount, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_ExactCapacityAfterRenewal()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(
            registry.Capacity,
            index => registry.ResolvePartition(
                AddressFor(2000 + index)));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_ExcessIdentitiesRemainBounded()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(
            registry.Capacity * 2,
            index => registry.ResolvePartition(
                AddressFor(2000 + index)));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_OverflowResultsAreAccountedFor()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        var results = new ConcurrentBag<string>();

        RunParallel(
            registry.Capacity * 2,
            index => results.Add(
                registry.ResolvePartition(
                    AddressFor(2000 + index))));

        int overflowCount = results.Count(
            key => key ==
                AuthenticationPartitionRegistry.OverflowPartition);

        Assert.Equal(registry.Capacity * 2, results.Count);
        Assert.Equal(registry.Capacity, overflowCount);
        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_UnknownRefreshesWithoutAllocating()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        var results = new ConcurrentBag<string>();

        RunParallel(
            100,
            _ => results.Add(registry.ResolvePartition(null)));

        Assert.All(
            results,
            key => Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                key));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_MixedUnknownAndKnownRemainConsistent()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(WorkerCount * 2, index =>
        {
            if (index % 2 == 0)
            {
                registry.ResolvePartition(null);
            }
            else
            {
                registry.ResolvePartition(
                    AddressFor(2000 + index));
            }
        });

        Assert.Equal(WorkerCount, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_CountReadsDoNotEraseNewIdentities()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(WorkerCount * 2, index =>
        {
            if (index % 2 == 0)
            {
                int count = registry.TrackedCount;

                Assert.InRange(count, 0, WorkerCount);
            }
            else
            {
                registry.ResolvePartition(
                    AddressFor(2000 + index));
            }
        });

        Assert.Equal(WorkerCount, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_MappedAddressesShareRenewedSlot()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(100, index =>
        {
            IPAddress address = index % 2 == 0
                ? IPAddress.Parse("10.46.0.1")
                : IPAddress.Parse("::ffff:10.46.0.1");

            registry.ResolvePartition(address);
        });

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_Ipv6PrefixSharesRenewedSlot()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        clock.Advance(Window);

        RunParallel(
            100,
            index => registry.ResolvePartition(
                IPAddress.Parse($"2001:db8:abcd:1::{index + 1:x}")));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthTimeConcurrency_RepeatedRenewalsRemainBounded()
    {
        var clock = new ManualTimeProvider();
        var registry = new AuthenticationPartitionRegistry(clock);

        for (int cycle = 0; cycle < 5; cycle++)
        {
            RunParallel(
                registry.Capacity + WorkerCount,
                index => registry.ResolvePartition(
                    AddressFor(index)));

            Assert.Equal(
                registry.Capacity,
                registry.TrackedCount);

            clock.Advance(Window);

            Assert.Equal(0, registry.TrackedCount);
        }
    }

    [Fact]
    public void AuthTimeConcurrency_InstancesKeepIndependentWindows()
    {
        var firstClock = new ManualTimeProvider();
        var secondClock = new ManualTimeProvider();

        var first =
            new AuthenticationPartitionRegistry(firstClock);

        var second =
            new AuthenticationPartitionRegistry(secondClock);

        Fill(first);
        Fill(second);

        firstClock.Advance(Window);

        RunParallel(WorkerCount, index =>
        {
            first.ResolvePartition(AddressFor(2000 + index));
            second.ResolvePartition(AddressFor(index));
        });

        Assert.Equal(WorkerCount, first.TrackedCount);
        Assert.Equal(second.Capacity, second.TrackedCount);
    }
}
