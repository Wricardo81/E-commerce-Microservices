using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationGlobalPermitConcurrencyTests
{
    private const int Workers = 8;
    private const int Attempts = 100;

    private static int Limit =>
        AuthenticationRateLimitPolicy.GlobalPermitLimit;

    private static TimeSpan Window =>
        AuthenticationRateLimitPolicy.Window;

    private static AuthenticationGlobalPermitCounter Create(
        out ManualTimeProvider clock)
    {
        clock = new ManualTimeProvider();

        return new AuthenticationGlobalPermitCounter(clock);
    }

    private static void Consume(
        AuthenticationGlobalPermitCounter counter,
        int count)
    {
        for (int i = 0; i < count; i++)
        {
            Assert.True(counter.TryAcquire().IsAllowed);
        }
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
        int expectedRejected)
    {
        Assert.Equal(
            expectedAllowed + expectedRejected,
            results.Length);

        Assert.Equal(
            expectedAllowed,
            results.Count(result => result.IsAllowed));

        Assert.Equal(
            expectedRejected,
            results.Count(result => !result.IsAllowed));

        foreach (var result in results)
        {
            Assert.InRange(
                result.RemainingPermits,
                0,
                Limit);

            if (result.IsAllowed)
            {
                Assert.Null(result.RetryAfter);
            }
            else
            {
                Assert.Equal(0, result.RemainingPermits);
                Assert.NotNull(result.RetryAfter);

                Assert.True(
                    result.RetryAfter.GetValueOrDefault()
                    > TimeSpan.Zero);
            }
        }
    }

    private static void AssertFullSequence(
        AuthenticationPermitDecision[] results)
    {
        var remaining = results
            .Where(result => result.IsAllowed)
            .Select(result => result.RemainingPermits)
            .OrderBy(value => value)
            .ToArray();

        Assert.Equal(
            Enumerable.Range(0, Limit).ToArray(),
            remaining);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_ExactGlobalLimit()
    {
        var counter = Create(out _);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_UniqueRemainingSequence()
    {
        var counter = Create(out _);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertFullSequence(results);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_LastPermitHasOneWinner()
    {
        var counter = Create(out _);

        Consume(counter, Limit - 1);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, 1, Attempts - 1);

        Assert.Single(
            results,
            result => result.IsAllowed);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_TwoRemainingPermits()
    {
        var counter = Create(out _);

        Consume(counter, Limit - 2);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, 2, Attempts - 2);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_ExactlyLimitAttempts()
    {
        var counter = Create(out _);

        var results = RunParallel(
            Limit,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, 0);
        Assert.Equal(0, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_PartialParallelConsumption()
    {
        var counter = Create(out _);

        var results = RunParallel(
            10,
            _ => counter.TryAcquire());

        AssertQuota(results, 10, 0);
        Assert.Equal(Limit - 10, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_ReadsDoNotConsumePermits()
    {
        var counter = Create(out _);

        var results = RunParallel(
            Attempts,
            index =>
            {
                int remaining = counter.RemainingPermits;

                Assert.InRange(remaining, 0, Limit);

                return counter.TryAcquire();
            });

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public void AuthGlobalConcurrency_Atomic_MultipleBatchesShareCapacity()
    {
        var counter = Create(out _);

        var first = RunParallel(
            10,
            _ => counter.TryAcquire());

        var second = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(first, 10, 0);

        AssertQuota(
            second,
            Limit - 10,
            Attempts - (Limit - 10));
    }

    [Fact]
    public async Task AuthGlobalConcurrency_Atomic_ReleasedWorkersRespectLimit()
    {
        var counter = Create(out _);

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, Workers)
            .Select(async index =>
            {
                await gate.Task;

                return Enumerable.Range(0, Limit)
                    .Select(_ => counter.TryAcquire())
                    .ToArray();
            })
            .ToArray();

        gate.SetResult(true);

        var batches = await Task.WhenAll(tasks);

        var results = batches.SelectMany(batch => batch).ToArray();

        AssertQuota(
            results,
            Limit,
            Workers * Limit - Limit);
    }

    [Fact]
    public async Task AuthGlobalConcurrency_Atomic_ReleasedWorkersCompeteForLastPermit()
    {
        var counter = Create(out _);

        Consume(counter, Limit - 1);

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, Workers)
            .Select(async index =>
            {
                await gate.Task;

                return counter.TryAcquire();
            })
            .ToArray();

        gate.SetResult(true);

        var results = await Task.WhenAll(tasks);

        AssertQuota(results, 1, Workers - 1);
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_ExhaustedCounterRejectsAll()
    {
        var counter = Create(out _);

        Consume(counter, Limit);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, 0, Attempts);
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_RejectionsKeepCapacityZero()
    {
        var counter = Create(out _);

        Consume(counter, Limit);

        RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        Assert.Equal(0, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_StableRetryAfter()
    {
        var counter = Create(out _);

        Consume(counter, Limit);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        Assert.All(
            results,
            result => Assert.Equal<TimeSpan?>(
                Window,
                result.RetryAfter));
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_PartialWindowRetryAfter()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(TimeSpan.FromSeconds(15));

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, 0, Attempts);

        Assert.All(
            results,
            result => Assert.Equal<TimeSpan?>(
                Window - TimeSpan.FromSeconds(15),
                result.RetryAfter));
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_MultipleRejectedBatches()
    {
        var counter = Create(out _);

        Consume(counter, Limit);

        for (int batch = 0; batch < 5; batch++)
        {
            var results = RunParallel(
                Attempts,
                _ => counter.TryAcquire());

            AssertQuota(results, 0, Attempts);
        }
    }

    [Fact]
    public void AuthGlobalConcurrency_Saturation_PreviousDecisionIsImmutable()
    {
        var counter = Create(out _);

        var first = counter.TryAcquire();

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(
            results,
            Limit - 1,
            Attempts - (Limit - 1));

        Assert.True(first.IsAllowed);
        Assert.Equal(Limit - 1, first.RemainingPermits);
        Assert.Null(first.RetryAfter);
    }

    [Fact]
    public void AuthGlobalConcurrency_Isolation_TwoInstancesHaveSeparateLimits()
    {
        var first = Create(out _);
        var second = Create(out _);

        var results = RunParallel(
            Attempts * 2,
            index => index % 2 == 0
                ? first.TryAcquire()
                : second.TryAcquire());

        AssertQuota(
            results,
            Limit * 2,
            Attempts * 2 - Limit * 2);

        Assert.Equal(0, first.RemainingPermits);
        Assert.Equal(0, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Isolation_SharedClockDoesNotSharePermits()
    {
        var clock = new ManualTimeProvider();

        var first =
            new AuthenticationGlobalPermitCounter(clock);

        var second =
            new AuthenticationGlobalPermitCounter(clock);

        RunParallel(
            Attempts,
            _ => first.TryAcquire());

        Assert.Equal(0, first.RemainingPermits);
        Assert.Equal(Limit, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Isolation_SaturatedInstanceDoesNotBlockAnother()
    {
        var first = Create(out _);
        var second = Create(out _);

        Consume(first, Limit);

        var results = RunParallel(
            Attempts,
            index => index % 2 == 0
                ? first.TryAcquire()
                : second.TryAcquire());

        AssertQuota(
            results,
            Limit,
            Attempts - Limit);

        Assert.Equal(0, first.RemainingPermits);
        Assert.Equal(0, second.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Isolation_MultipleInstancesRemainIndependent()
    {
        var counters = Enumerable.Range(0, 4)
            .Select(index => Create(out _))
            .ToArray();

        var results = RunParallel(
            Attempts * counters.Length,
            index => counters[index % counters.Length]
                .TryAcquire());

        AssertQuota(
            results,
            Limit * counters.Length,
            (Attempts - Limit) * counters.Length);

        Assert.All(
            counters,
            counter => Assert.Equal(
                0,
                counter.RemainingPermits));
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_ExactBoundaryRestoresOneQuota()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_OneTickBeforeBoundaryRejectsAll()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window - TimeSpan.FromTicks(1));

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, 0, Attempts);

        Assert.All(
            results,
            result => Assert.Equal<TimeSpan?>(
                TimeSpan.FromTicks(1),
                result.RetryAfter));
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_OneTickAfterBoundary()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window + TimeSpan.FromTicks(1));

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_RemainingSequenceIsUnique()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertFullSequence(results);
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_ReadAndAcquireDoNotResetTwice()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            index =>
            {
                int remaining = counter.RemainingPermits;

                Assert.InRange(remaining, 0, Limit);

                return counter.TryAcquire();
            });

        AssertQuota(results, Limit, Attempts - Limit);
        Assert.Equal(0, counter.RemainingPermits);
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_RepeatedWindowsRemainBounded()
    {
        var counter = Create(out var clock);

        for (int cycle = 0; cycle < 5; cycle++)
        {
            var results = RunParallel(
                Attempts,
                _ => counter.TryAcquire());

            AssertQuota(results, Limit, Attempts - Limit);

            clock.Advance(Window);
        }
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_MissedWindowsDoNotAccumulate()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(
            TimeSpan.FromTicks(Window.Ticks * 100));

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_NewWindowHasStableRetryAfter()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);

        Assert.All(
            results.Where(result => !result.IsAllowed),
            result => Assert.Equal<TimeSpan?>(
                Window,
                result.RetryAfter));
    }

    [Fact]
    public void AuthGlobalConcurrency_Renewal_PartialConsumptionResetsOnce()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit - 5);

        clock.Advance(Window);

        var results = RunParallel(
            Attempts,
            _ => counter.TryAcquire());

        AssertQuota(results, Limit, Attempts - Limit);
    }

    [Fact]
    public async Task AuthGlobalConcurrency_Renewal_ReleasedWorkersShareNewWindow()
    {
        var counter = Create(out var clock);

        Consume(counter, Limit);

        clock.Advance(Window);

        var gate = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var tasks = Enumerable.Range(0, Workers)
            .Select(async index =>
            {
                await gate.Task;

                return Enumerable.Range(0, Limit)
                    .Select(_ => counter.TryAcquire())
                    .ToArray();
            })
            .ToArray();

        gate.SetResult(true);

        var batches = await Task.WhenAll(tasks);

        var results = batches.SelectMany(batch => batch).ToArray();

        AssertQuota(
            results,
            Limit,
            Workers * Limit - Limit);

        AssertFullSequence(results);
    }
}
