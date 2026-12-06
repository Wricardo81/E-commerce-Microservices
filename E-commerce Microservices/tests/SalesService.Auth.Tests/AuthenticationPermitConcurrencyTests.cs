using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitConcurrencyTests
{
    private const int Workers = 8;
    private const int Attempts = 100;

    private static int Limit =>
        AuthenticationRateLimitPolicy.PerIpPermitLimit;

    private static TimeSpan Window =>
        AuthenticationRateLimitPolicy.Window;

    private static IPAddress AddressFor(int index)
    {
        return new IPAddress(new byte[]
        {
            10,
            46,
            (byte)(index / 256),
            (byte)(index % 256)
        });
    }

    private static AuthenticationPermitDecision[] RunParallel(
        int count,
        Func<int, AuthenticationPermitDecision> action)
    {
        var results =
            new ConcurrentBag<AuthenticationPermitDecision>();

        Parallel.For(
            0,
            count,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = Workers
            },
            index => results.Add(action(index)));

        return results.ToArray();
    }

    private static void AssertQuota(
        AuthenticationPermitDecision[] results,
        int expectedAllowed,
        int expectedTotal)
    {
        Assert.Equal(expectedTotal, results.Length);

        Assert.Equal(
            expectedAllowed,
            results.Count(result => result.IsAllowed));

        Assert.Equal(
            expectedTotal - expectedAllowed,
            results.Count(result => !result.IsAllowed));

        Assert.All(
            results.Where(result => result.IsAllowed),
            result => Assert.Null(result.RetryAfter));

        Assert.All(
            results.Where(result => !result.IsAllowed),
            result =>
            {
                Assert.Equal(0, result.RemainingPermits);
                Assert.True(result.RetryAfter.HasValue);
                Assert.True(
                    result.RetryAfter.GetValueOrDefault() >
                    TimeSpan.Zero);
            });
    }

    private static void AssertRemainingSequence(
        AuthenticationPermitDecision[] results)
    {
        int[] remaining = results
            .Where(result => result.IsAllowed)
            .Select(result => result.RemainingPermits)
            .OrderBy(value => value)
            .ToArray();

        Assert.Equal(
            Enumerable.Range(0, Limit).ToArray(),
            remaining);
    }

    private static void Exhaust(
        AuthenticationPartitionRegistry registry,
        IPAddress? address)
    {
        for (int index = 0; index < Limit; index++)
        {
            Assert.True(
                registry.TryAcquire(address).IsAllowed);
        }
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry)
    {
        for (int index = 0; index < registry.Capacity; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicSameAddressAllowsExactlyFive()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(AddressFor(1)));

        AssertQuota(results, Limit, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicRemainingValuesAreUnique()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(AddressFor(2)));

        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicLastPermitHasOneWinner()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var address = AddressFor(3);

        for (int index = 0; index < Limit - 1; index++)
        {
            Assert.True(
                registry.TryAcquire(address).IsAllowed);
        }

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(address));

        AssertQuota(results, 1, Attempts);

        var winner = Assert.Single(
            results,
            result => result.IsAllowed);

        Assert.Equal(0, winner.RemainingPermits);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicExhaustedIdentityRejectsAll()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var address = AddressFor(4);

        Exhaust(registry, address);

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(address));

        AssertQuota(results, 0, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicRejectionsShareRetryAfter()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var address = AddressFor(5);

        Exhaust(registry, address);

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(address));

        AssertQuota(results, 0, Attempts);

        Assert.All(
            results,
            result => Assert.Equal<TimeSpan?>(
                Window,
                result.RetryAfter));
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicRepeatedAddressUsesOneSlot()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        RunParallel(
            Attempts,
            _ => registry.TryAcquire(AddressFor(6)));

        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_AtomicMappedAddressesShareQuota()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var address = AddressFor(7);

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                index % 2 == 0
                    ? address
                    : address.MapToIPv6()));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public async Task AuthQuotaConcurrency_AtomicReleasedWorkersShareQuota()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, Attempts)
            .Select(async _ =>
            {
                await gate.Task;

                return registry.TryAcquire(AddressFor(8));
            })
            .ToArray();

        gate.SetResult(true);

        var results = await Task.WhenAll(tasks);

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationDistinctAddressesRemainIndependent()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(AddressFor(index)));

        AssertQuota(results, Attempts, Attempts);
        Assert.Equal(Attempts, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationTwoIdentitiesAllowTen()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(index % 2)));

        AssertQuota(results, Limit * 2, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationTenIdentitiesKeepSeparateQuotas()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(index % 10)));

        AssertQuota(results, Limit * 10, Attempts);
        Assert.Equal(10, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationExhaustedIdentityDoesNotBlockOther()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        Exhaust(registry, AddressFor(1));

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(index % 2 + 1)));

        AssertQuota(results, Limit, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationIpv6PrefixSharesOneQuota()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                IPAddress.Parse(
                    $"2001:db8:46:1::{index + 1:x}")));

        AssertQuota(results, Limit, Attempts);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_IsolationSeparateRegistriesRemainIndependent()
    {
        var first =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var second =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => (index % 2 == 0 ? first : second)
                .TryAcquire(AddressFor(1)));

        AssertQuota(results, Limit * 2, Attempts);
        Assert.Equal(1, first.TrackedCount);
        Assert.Equal(1, second.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_UnknownAllowsExactlyFive()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(null));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_UnknownEquivalentAddressesShareQuota()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        IPAddress?[] addresses =
        {
            null,
            IPAddress.Any,
            IPAddress.IPv6Any,
            IPAddress.Broadcast
        };

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                addresses[index % addresses.Length]));

        AssertQuota(results, Limit, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_UnknownConsumesNoTrackedSlots()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        RunParallel(
            Attempts,
            _ => registry.TryAcquire(null));

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_UnknownAndKnownRemainIndependent()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                index % 2 == 0
                    ? null
                    : AddressFor(1)));

        AssertQuota(results, Limit * 2, Attempts);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_OverflowAllowsExactlyFive()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        Fill(registry);

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(registry.Capacity + index)));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_OverflowCannotIncreaseCapacity()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        Fill(registry);

        RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(registry.Capacity + index)));

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_OverflowAndKnownRemainIndependent()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        Fill(registry);

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                index % 2 == 0
                    ? AddressFor(1)
                    : AddressFor(registry.Capacity + index)));

        AssertQuota(results, Limit * 2, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_OverflowAndUnknownRemainIndependent()
    {
        var registry =
            new AuthenticationPartitionRegistry(
                new ManualTimeProvider());

        Fill(registry);

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                index % 2 == 0
                    ? null
                    : AddressFor(registry.Capacity + index)));

        AssertQuota(results, Limit * 2, Attempts);
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryExactBoundaryAllowsFive()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        var address = AddressFor(1);

        Exhaust(registry, address);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(address));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryOneTickBeforeBoundaryRejectsAll()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        var address = AddressFor(2);

        Exhaust(registry, address);

        clock.Advance(
            Window - TimeSpan.FromTicks(1));

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(address));

        AssertQuota(results, 0, Attempts);

        Assert.All(
            results,
            result => Assert.Equal<TimeSpan?>(
                TimeSpan.FromTicks(1),
                result.RetryAfter));
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryUnknownRenewsOnlyOnce()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        Exhaust(registry, null);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => registry.TryAcquire(null));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryOverflowRenewsAfterRefill()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        Fill(registry);

        var address = AddressFor(registry.Capacity);

        Exhaust(registry, address);

        clock.Advance(Window);

        Fill(registry);

        var results = RunParallel(
            Attempts,
            index => registry.TryAcquire(
                AddressFor(registry.Capacity + index)));

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryRepeatedWindowsStayBounded()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        for (int window = 0; window < 5; window++)
        {
            var results = RunParallel(
                Attempts,
                _ => registry.TryAcquire(AddressFor(1)));

            AssertQuota(results, Limit, Attempts);
            AssertRemainingSequence(results);

            clock.Advance(Window);
        }
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryCountReadsDoNotResetNewQuota()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        var address = AddressFor(1);

        Exhaust(registry, address);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ =>
            {
                _ = registry.TrackedCount;

                return registry.TryAcquire(address);
            });

        AssertQuota(results, Limit, Attempts);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthQuotaConcurrency_ExpiryResolutionDoesNotConsumeQuota()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        var address = AddressFor(1);

        Exhaust(registry, address);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ =>
            {
                registry.ResolvePartition(address);

                return registry.TryAcquire(address);
            });

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
    }

    [Fact]
    public async Task AuthQuotaConcurrency_ExpiryReleasedWorkersCannotDuplicateRenewal()
    {
        var clock = new ManualTimeProvider();

        var registry =
            new AuthenticationPartitionRegistry(clock);

        var address = AddressFor(1);

        Exhaust(registry, address);

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, Attempts)
            .Select(async _ =>
            {
                await gate.Task;

                return registry.TryAcquire(address);
            })
            .ToArray();

        clock.Advance(Window);

        gate.SetResult(true);

        var results = await Task.WhenAll(tasks);

        AssertQuota(results, Limit, Attempts);
        AssertRemainingSequence(results);
        Assert.Equal(1, registry.TrackedCount);
    }
}
