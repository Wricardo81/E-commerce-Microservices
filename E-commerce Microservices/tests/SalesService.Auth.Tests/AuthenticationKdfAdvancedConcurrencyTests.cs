using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SalesService.Auth;
using Xunit;
using Lease = SalesService.Auth.AuthenticationKdfConcurrencyLimiter.Lease;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationKdfAdvancedConcurrencyTests
{
    private static void RunParallel(
        int count,
        Action<int> operation)
    {
        Parallel.For(
            0,
            count,
            new ParallelOptions
            {
                MaxDegreeOfParallelism = 8
            },
            operation);
    }

    private static Lease Acquire(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        var lease = limiter.TryAcquire();
        Assert.NotNull(lease);
        return lease!;
    }

    private static void AssertSaturated(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        Assert.Equal(0, limiter.AvailablePermits);

        using var unexpected = limiter.TryAcquire();

        Assert.Null(unexpected);
        Assert.Equal(0, limiter.AvailablePermits);
    }

    private static void AssertFullyReusable(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        Assert.Equal(2, limiter.Capacity);
        Assert.Equal(2, limiter.AvailablePermits);

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            Assert.NotSame(first, second);
            AssertSaturated(limiter);
        }

        Assert.Equal(2, limiter.AvailablePermits);
    }

    private static void DisposeAll(Lease?[] leases)
    {
        foreach (var lease in leases)
        {
            lease?.Dispose();
        }
    }

    private static void VerifyAcquisition(int workers)
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var leases = new Lease?[workers];

        try
        {
            RunParallel(workers, index =>
            {
                leases[index] = limiter.TryAcquire();
            });

            int expected = Math.Min(workers, 2);

            var accepted = leases
                .OfType<Lease>()
                .ToArray();

            Assert.Equal(expected, accepted.Length);
            Assert.Equal(expected, accepted.Distinct().Count());
            Assert.Equal(workers - expected,
                leases.Count(lease => lease is null));

            Assert.Equal(
                2 - expected,
                limiter.AvailablePermits);

            if (expected == 2)
            {
                AssertSaturated(limiter);
            }
        }
        finally
        {
            DisposeAll(leases);
        }

        AssertFullyReusable(limiter);
    }

    private static void VerifySaturation(int workers)
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            RunParallel(workers, _ =>
            {
                using var unexpected = limiter.TryAcquire();

                Assert.Null(unexpected);
                Assert.Equal(0, limiter.AvailablePermits);
                Assert.Equal(2, limiter.Capacity);
            });

            AssertSaturated(limiter);
        }

        AssertFullyReusable(limiter);
    }

    private static void VerifySharedDisposal(int workers)
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var shared = Acquire(limiter);
        using var held = Acquire(limiter);

        RunParallel(workers, _ =>
        {
            shared.Dispose();
        });

        Assert.Equal(1, limiter.AvailablePermits);

        using (var replacement = Acquire(limiter))
        {
            RunParallel(workers, _ =>
            {
                shared.Dispose();
            });

            AssertSaturated(limiter);
        }

        Assert.Equal(1, limiter.AvailablePermits);

        held.Dispose();

        AssertFullyReusable(limiter);
    }

    private static void VerifyAcquireReleaseRace(int workers)
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var held = Acquire(limiter);
        using var retiring = Acquire(limiter);

        var leases = new Lease?[workers];

        try
        {
            RunParallel(workers + 1, index =>
            {
                if (index == 0)
                {
                    retiring.Dispose();
                    return;
                }

                leases[index - 1] = limiter.TryAcquire();
            });

            int accepted = leases.Count(
                lease => lease is not null);

            Assert.InRange(accepted, 0, 1);

            Assert.Equal(
                1 - accepted,
                limiter.AvailablePermits);

            if (accepted == 0)
            {
                using var replacement = Acquire(limiter);
                AssertSaturated(limiter);
            }
            else
            {
                AssertSaturated(limiter);
            }

            RunParallel(workers, _ =>
            {
                retiring.Dispose();
            });

            Assert.Equal(
                1 - accepted,
                limiter.AvailablePermits);
        }
        finally
        {
            DisposeAll(leases);
        }

        Assert.Equal(1, limiter.AvailablePermits);

        held.Dispose();

        AssertFullyReusable(limiter);
    }

    private static void VerifyRecovery(
        int workers,
        int cycles)
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int cycle = 0; cycle < cycles; cycle++)
        {
            var leases = new Lease?[workers];

            try
            {
                RunParallel(workers, index =>
                {
                    leases[index] = limiter.TryAcquire();
                });

                Assert.Equal(
                    2,
                    leases.Count(lease => lease is not null));

                AssertSaturated(limiter);

                RunParallel(workers, index =>
                {
                    leases[index]?.Dispose();
                });

                Assert.Equal(2, limiter.AvailablePermits);

                using (var first = Acquire(limiter))
                using (var second = Acquire(limiter))
                {
                    RunParallel(workers, index =>
                    {
                        leases[index]?.Dispose();
                    });

                    AssertSaturated(limiter);
                }
            }
            finally
            {
                DisposeAll(leases);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    private static void VerifyIsolation(int workers)
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        using var firstA = Acquire(first);
        using var firstB = Acquire(first);

        var secondLeases = new Lease?[workers];

        try
        {
            RunParallel(workers * 2, index =>
            {
                if (index % 2 == 0)
                {
                    using var unexpected = first.TryAcquire();
                    Assert.Null(unexpected);
                }
                else
                {
                    secondLeases[index / 2] =
                        second.TryAcquire();
                }
            });

            Assert.Equal(
                2,
                secondLeases.Count(
                    lease => lease is not null));

            AssertSaturated(first);
            AssertSaturated(second);

            RunParallel(workers, index =>
            {
                secondLeases[index]?.Dispose();
            });

            AssertSaturated(first);
            AssertFullyReusable(second);

            RunParallel(workers, index =>
            {
                if (index % 2 == 0)
                {
                    firstA.Dispose();
                }
                else
                {
                    firstB.Dispose();
                }
            });

            AssertFullyReusable(first);
            AssertFullyReusable(second);
        }
        finally
        {
            DisposeAll(secondLeases);
        }
    }

    // Concurrent acquisition.

    [Fact]
    public void AuthKdfConcurrent_Acquire_Workers2()
    {
        VerifyAcquisition(2);
    }

    [Fact]
    public void AuthKdfConcurrent_Acquire_Workers3()
    {
        VerifyAcquisition(3);
    }

    [Fact]
    public void AuthKdfConcurrent_Acquire_Workers8()
    {
        VerifyAcquisition(8);
    }

    [Fact]
    public void AuthKdfConcurrent_Acquire_Workers32()
    {
        VerifyAcquisition(32);
    }

    [Fact]
    public void AuthKdfConcurrent_Acquire_Workers128()
    {
        VerifyAcquisition(128);
    }

    // Concurrent rejection under stable saturation.

    [Fact]
    public void AuthKdfConcurrent_Saturation_Workers8()
    {
        VerifySaturation(8);
    }

    [Fact]
    public void AuthKdfConcurrent_Saturation_Workers16()
    {
        VerifySaturation(16);
    }

    [Fact]
    public void AuthKdfConcurrent_Saturation_Workers32()
    {
        VerifySaturation(32);
    }

    [Fact]
    public void AuthKdfConcurrent_Saturation_Workers64()
    {
        VerifySaturation(64);
    }

    [Fact]
    public void AuthKdfConcurrent_Saturation_Workers128()
    {
        VerifySaturation(128);
    }

    // Concurrent disposal of the same lease.

    [Fact]
    public void AuthKdfConcurrent_Dispose_Workers2()
    {
        VerifySharedDisposal(2);
    }

    [Fact]
    public void AuthKdfConcurrent_Dispose_Workers8()
    {
        VerifySharedDisposal(8);
    }

    [Fact]
    public void AuthKdfConcurrent_Dispose_Workers32()
    {
        VerifySharedDisposal(32);
    }

    [Fact]
    public void AuthKdfConcurrent_Dispose_Workers64()
    {
        VerifySharedDisposal(64);
    }

    [Fact]
    public void AuthKdfConcurrent_Dispose_Workers128()
    {
        VerifySharedDisposal(128);
    }

    // Acquisition competing with release.

    [Fact]
    public void AuthKdfConcurrent_Race_Workers2()
    {
        VerifyAcquireReleaseRace(2);
    }

    [Fact]
    public void AuthKdfConcurrent_Race_Workers8()
    {
        VerifyAcquireReleaseRace(8);
    }

    [Fact]
    public void AuthKdfConcurrent_Race_Workers32()
    {
        VerifyAcquireReleaseRace(32);
    }

    [Fact]
    public void AuthKdfConcurrent_Race_Workers64()
    {
        VerifyAcquireReleaseRace(64);
    }

    [Fact]
    public void AuthKdfConcurrent_Race_Workers128()
    {
        VerifyAcquireReleaseRace(128);
    }

    // Repeated acquisition and recovery.

    [Fact]
    public void AuthKdfConcurrent_Recovery_Workers8Cycles16()
    {
        VerifyRecovery(8, 16);
    }

    [Fact]
    public void AuthKdfConcurrent_Recovery_Workers16Cycles32()
    {
        VerifyRecovery(16, 32);
    }

    [Fact]
    public void AuthKdfConcurrent_Recovery_Workers32Cycles32()
    {
        VerifyRecovery(32, 32);
    }

    [Fact]
    public void AuthKdfConcurrent_Recovery_Workers64Cycles32()
    {
        VerifyRecovery(64, 32);
    }

    [Fact]
    public void AuthKdfConcurrent_Recovery_Workers128Cycles64()
    {
        VerifyRecovery(128, 64);
    }

    // Independent limiter instances.

    [Fact]
    public void AuthKdfConcurrent_Isolation_Workers8()
    {
        VerifyIsolation(8);
    }

    [Fact]
    public void AuthKdfConcurrent_Isolation_Workers16()
    {
        VerifyIsolation(16);
    }

    [Fact]
    public void AuthKdfConcurrent_Isolation_Workers32()
    {
        VerifyIsolation(32);
    }

    [Fact]
    public void AuthKdfConcurrent_Isolation_Workers64()
    {
        VerifyIsolation(64);
    }

    [Fact]
    public void AuthKdfConcurrent_Isolation_Workers128()
    {
        VerifyIsolation(128);
    }
}
