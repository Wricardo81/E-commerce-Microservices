using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPartitionConcurrencyTests
{
    private const int WorkerCount = 8;

    private static IPAddress AddressFor(int index)
    {
        return new IPAddress(new byte[]
        {
            10,
            43,
            (byte)(index / 256),
            (byte)(index % 256)
        });
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry,
        int count)
    {
        for (int index = 0; index < count; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }
    }

    private static void RunParallel(
        int count,
        Action<int> operation)
    {
        Parallel.For(
            0,
            count,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = WorkerCount
            },
            operation);
    }

    [Fact]
    public void AuthPartitionConcurrency_SameIpv4UsesOneSlot()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var address = IPAddress.Parse("192.0.2.10");
        var results = new ConcurrentBag<string>();

        RunParallel(512, _ =>
        {
            results.Add(registry.ResolvePartition(address));
        });

        Assert.Equal(512, results.Count);

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationClientIdentity.FromAddress(address),
                result));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_DistinctIpv4UsesDistinctSlots()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(512, index =>
        {
            results.Add(
                registry.ResolvePartition(AddressFor(index)));
        });

        Assert.Equal(512, results.Count);
        Assert.Equal(512, results.Distinct().Count());
        Assert.Equal(512, registry.TrackedCount);

        Assert.DoesNotContain(
            AuthenticationPartitionRegistry.OverflowPartition,
            results);
    }

    [Fact]
    public void AuthPartitionConcurrency_MappedIpv4SharesNativeSlot()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var address = IPAddress.Parse("192.0.2.20");
        var results = new ConcurrentBag<string>();

        RunParallel(512, index =>
        {
            var input = index % 2 == 0
                ? address
                : address.MapToIPv6();

            results.Add(registry.ResolvePartition(input));
        });

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationClientIdentity.FromAddress(address),
                result));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_Ipv6SamePrefixUsesOneSlot()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(512, index =>
        {
            var address = IPAddress.Parse(
                $"2001:db8:1:2::{index + 1:x}");

            results.Add(registry.ResolvePartition(address));
        });

        Assert.Single(results.Distinct());
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_DistinctIpv6PrefixesUseDistinctSlots()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(256, index =>
        {
            var address = IPAddress.Parse(
                $"2001:db8:1:{index + 1:x}::1");

            results.Add(registry.ResolvePartition(address));
        });

        Assert.Equal(256, results.Distinct().Count());
        Assert.Equal(256, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_UnknownUsesNoSlots()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(512, _ =>
        {
            results.Add(registry.ResolvePartition(null));
        });

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                result));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_AnyAddressesUseNoSlots()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(512, index =>
        {
            var address = index % 2 == 0
                ? IPAddress.Any
                : IPAddress.IPv6Any;

            results.Add(registry.ResolvePartition(address));
        });

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                result));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_ExactCapacityIsSupported()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(registry.Capacity, index =>
        {
            results.Add(
                registry.ResolvePartition(AddressFor(index)));
        });

        Assert.Equal(registry.Capacity, registry.TrackedCount);
        Assert.Equal(registry.Capacity, results.Distinct().Count());

        Assert.DoesNotContain(
            AuthenticationPartitionRegistry.OverflowPartition,
            results);
    }

    [Fact]
    public void AuthPartitionConcurrency_CapacityCannotBeExceeded()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        RunParallel(registry.Capacity * 4, index =>
        {
            registry.ResolvePartition(AddressFor(index));
        });

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_ExcessResultsAreAccountedFor()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();
        int total = registry.Capacity * 3;

        RunParallel(total, index =>
        {
            results.Add(
                registry.ResolvePartition(AddressFor(index)));
        });

        int overflow = results.Count(result =>
            result == AuthenticationPartitionRegistry.OverflowPartition);

        Assert.Equal(total, results.Count);
        Assert.Equal(total - registry.Capacity, overflow);
        Assert.Equal(registry.Capacity, registry.TrackedCount);

        Assert.Equal(
            registry.Capacity,
            results.Where(result =>
                result != AuthenticationPartitionRegistry.OverflowPartition)
                .Distinct()
                .Count());
    }

    [Fact]
    public async Task AuthPartitionConcurrency_LastSlotHasOneWinner()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity - 1);

        var results = new ConcurrentBag<string>();

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        Task[] workers = Enumerable.Range(0, WorkerCount)
            .Select(async index =>
            {
                await start.Task;

                results.Add(registry.ResolvePartition(
                    AddressFor(registry.Capacity + index)));
            })
            .ToArray();

        start.SetResult(true);

        await Task.WhenAll(workers);

        Assert.Equal(WorkerCount, results.Count);

        Assert.Single(results, result =>
            result != AuthenticationPartitionRegistry.OverflowPartition);

        Assert.Equal(
            WorkerCount - 1,
            results.Count(result =>
                result == AuthenticationPartitionRegistry.OverflowPartition));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_OverflowSharesOneKey()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        Fill(registry, registry.Capacity);

        RunParallel(1024, index =>
        {
            results.Add(registry.ResolvePartition(
                AddressFor(registry.Capacity + index)));
        });

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                result));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_KnownIdentitySurvivesSaturation()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        var address = AddressFor(0);
        var expected = registry.ResolvePartition(address);
        var results = new ConcurrentBag<string>();

        RunParallel(1024, _ =>
        {
            results.Add(registry.ResolvePartition(address));
        });

        Assert.All(results, result =>
            Assert.Equal(expected, result));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_UnknownRemainsReservedWhenFull()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        Fill(registry, registry.Capacity);

        RunParallel(512, _ =>
        {
            results.Add(registry.ResolvePartition(null));
        });

        Assert.All(results, result =>
            Assert.Equal(
                AuthenticationClientIdentity.UnknownPartition,
                result));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_KnownAndOverflowRemainDistinct()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var known = new ConcurrentBag<string>();
        var excess = new ConcurrentBag<string>();

        Fill(registry, registry.Capacity);

        RunParallel(1024, index =>
        {
            if (index % 2 == 0)
            {
                known.Add(registry.ResolvePartition(AddressFor(0)));
            }
            else
            {
                excess.Add(registry.ResolvePartition(
                    AddressFor(registry.Capacity + index)));
            }
        });

        Assert.Equal(512, known.Count);
        Assert.Equal(512, excess.Count);

        Assert.All(known, result =>
            Assert.Equal(
                AuthenticationClientIdentity.FromAddress(AddressFor(0)),
                result));

        Assert.All(excess, result =>
            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                result));
    }

    [Fact]
    public void AuthPartitionConcurrency_CountReadsRemainBounded()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var observations = new ConcurrentBag<int>();

        RunParallel(registry.Capacity * 2, index =>
        {
            observations.Add(registry.TrackedCount);

            registry.ResolvePartition(AddressFor(index));

            observations.Add(registry.TrackedCount);
        });

        Assert.Equal(registry.Capacity * 4, observations.Count);

        Assert.All(observations, count =>
            Assert.InRange(count, 0, registry.Capacity));

        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_RepeatedGroupsDoNotDuplicateSlots()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        RunParallel(4096, index =>
        {
            registry.ResolvePartition(AddressFor(index % 64));
        });

        Assert.Equal(64, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_MixedFamiliesRemainDistinct()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var results = new ConcurrentBag<string>();

        RunParallel(512, index =>
        {
            IPAddress address = index % 2 == 0
                ? IPAddress.Parse("192.0.2.50")
                : IPAddress.Parse("2001:db8:1:2::50");

            results.Add(registry.ResolvePartition(address));
        });

        Assert.Equal(2, results.Distinct().Count());
        Assert.Equal(2, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_InstancesRemainIndependent()
    {
        var first = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var second = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        RunParallel(first.Capacity * 2, index =>
        {
            first.ResolvePartition(AddressFor(index));

            second.ResolvePartition(AddressFor(index % 32));
        });

        Assert.Equal(first.Capacity, first.TrackedCount);
        Assert.Equal(32, second.TrackedCount);

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            first.ResolvePartition(AddressFor(first.Capacity * 2)));

        Assert.Equal(
            AuthenticationClientIdentity.FromAddress(
                AddressFor(first.Capacity * 2)),
            second.ResolvePartition(AddressFor(first.Capacity * 2)));

        Assert.Equal(33, second.TrackedCount);
    }

    [Fact]
    public void AuthPartitionConcurrency_RepeatedSaturationRemainsBounded()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        int invalidCounts = 0;

        for (int round = 0; round < 4; round++)
        {
            int offset = round * registry.Capacity;

            RunParallel(registry.Capacity, index =>
            {
                registry.ResolvePartition(
                    AddressFor(offset + index));

                int count = registry.TrackedCount;

                if (count < 0 || count > registry.Capacity)
                {
                    Interlocked.Increment(ref invalidCounts);
                }
            });
        }

        Assert.Equal(0, invalidCounts);
        Assert.Equal(registry.Capacity, registry.TrackedCount);
    }
}
