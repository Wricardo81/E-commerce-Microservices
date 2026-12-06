using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationKdfSaturationTests
{
    private static AuthenticationKdfConcurrencyLimiter.Lease Acquire(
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
        Assert.Null(limiter.TryAcquire());
        Assert.Equal(0, limiter.AvailablePermits);
    }

    // Persistent saturation.

    [Fact]
    public void AuthKdfSaturation_Persistent_ThousandsOfRejectionsPreserveCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 4096; i++)
        {
            Assert.Null(limiter.TryAcquire());
        }

        Assert.Equal(2, limiter.Capacity);
        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdfSaturation_Persistent_DiagnosticReadsDoNotReleasePermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 512; i++)
        {
            Assert.Equal(2, limiter.Capacity);
            Assert.Equal(0, limiter.AvailablePermits);
        }

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Persistent_AlternatingReadsAndRejectionsRemainStable()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 512; i++)
        {
            AssertSaturated(limiter);
            Assert.Equal(2, limiter.Capacity);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Persistent_RejectionsDoNotAffectIndependentInstance()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var independent = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);
        using var other = Acquire(independent);

        for (int i = 0; i < 256; i++)
        {
            Assert.Null(limiter.TryAcquire());
            Assert.Equal(1, independent.AvailablePermits);
        }

        using var otherSecond = Acquire(independent);

        AssertSaturated(limiter);
        AssertSaturated(independent);
    }

    [Fact]
    public void AuthKdfSaturation_Persistent_MultipleRejectionBatchesDoNotCreateDebt()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            for (int batch = 0; batch < 16; batch++)
            {
                for (int i = 0; i < 128; i++)
                {
                    Assert.Null(limiter.TryAcquire());
                }

                Assert.Equal(0, limiter.AvailablePermits);
            }
        }

        Assert.Equal(2, limiter.AvailablePermits);

        using var nextFirst = Acquire(limiter);
        using var nextSecond = Acquire(limiter);

        AssertSaturated(limiter);
    }

    // Partial recovery.

    [Fact]
    public void AuthKdfSaturation_Partial_SecondLeaseCanBeReleasedFirst()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        AssertSaturated(limiter);

        second.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        using var replacement = Acquire(limiter);

        Assert.NotSame(second, replacement);
        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Partial_OneHeldLeaseSurvivesRepeatedReplacement()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var held = Acquire(limiter);

        for (int i = 0; i < 256; i++)
        {
            Assert.Equal(1, limiter.AvailablePermits);

            using (var replacement = Acquire(limiter))
            {
                AssertSaturated(limiter);
            }

            Assert.Equal(1, limiter.AvailablePermits);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Partial_RejectionBurstAllowsExactlyOneReplacement()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 1024; i++)
        {
            Assert.Null(limiter.TryAcquire());
        }

        first.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Partial_ReadsPreserveRecoveredSlot()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        second.Dispose();

        for (int i = 0; i < 512; i++)
        {
            Assert.Equal(1, limiter.AvailablePermits);
            Assert.Equal(2, limiter.Capacity);
        }

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Partial_AlternatingReleaseOrderPreservesOwnership()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();

        using var third = Acquire(limiter);

        AssertSaturated(limiter);

        second.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        using var fourth = Acquire(limiter);

        AssertSaturated(limiter);

        third.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        fourth.Dispose();

        Assert.Equal(2, limiter.AvailablePermits);
    }

    // Complete recovery.

    [Fact]
    public void AuthKdfSaturation_Complete_ReverseReleaseRestoresBothSlots()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        AssertSaturated(limiter);

        second.Dispose();
        Assert.Equal(1, limiter.AvailablePermits);

        first.Dispose();
        Assert.Equal(2, limiter.AvailablePermits);

        using var nextFirst = Acquire(limiter);
        using var nextSecond = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Complete_RecoveryAfterLargeRejectionBurst()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            for (int i = 0; i < 8192; i++)
            {
                Assert.Null(limiter.TryAcquire());
            }
        }

        Assert.Equal(limiter.Capacity, limiter.AvailablePermits);

        using var nextFirst = Acquire(limiter);

        Assert.Equal(1, limiter.AvailablePermits);

        using var nextSecond = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Complete_RecoveryDoesNotChangeOtherSaturatedInstance()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();
        var independent = new AuthenticationKdfConcurrencyLimiter();

        using var otherFirst = Acquire(independent);
        using var otherSecond = Acquire(independent);

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            AssertSaturated(limiter);
            AssertSaturated(independent);
        }

        Assert.Equal(2, limiter.AvailablePermits);
        AssertSaturated(independent);
    }

    [Fact]
    public void AuthKdfSaturation_Complete_RecoveredPermitsHaveFreshOwnership()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();
        second.Dispose();

        using var nextFirst = Acquire(limiter);
        using var nextSecond = Acquire(limiter);

        Assert.NotSame(first, nextFirst);
        Assert.NotSame(first, nextSecond);
        Assert.NotSame(second, nextFirst);
        Assert.NotSame(second, nextSecond);
        Assert.NotSame(nextFirst, nextSecond);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfSaturation_Complete_RecoverySurvivesInterleavedReplacement()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();

        using var replacement = Acquire(limiter);

        second.Dispose();
        Assert.Equal(1, limiter.AvailablePermits);

        replacement.Dispose();
        Assert.Equal(2, limiter.AvailablePermits);

        using var nextFirst = Acquire(limiter);
        using var nextSecond = Acquire(limiter);

        AssertSaturated(limiter);
    }

    // Repeated usage cycles.

    [Fact]
    public void AuthKdfSaturation_Cycles_ThousandSaturationRecoveryCycles()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int cycle = 0; cycle < 1000; cycle++)
        {
            using (var first = Acquire(limiter))
            using (var second = Acquire(limiter))
            {
                AssertSaturated(limiter);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Cycles_AlternatingReleaseOrdersRemainBounded()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int cycle = 0; cycle < 256; cycle++)
        {
            using var first = Acquire(limiter);
            using var second = Acquire(limiter);

            AssertSaturated(limiter);

            if (cycle % 2 == 0)
            {
                first.Dispose();
                Assert.Equal(1, limiter.AvailablePermits);
                second.Dispose();
            }
            else
            {
                second.Dispose();
                Assert.Equal(1, limiter.AvailablePermits);
                first.Dispose();
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Cycles_MixedSingleAndDoubleAcquisitions()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int cycle = 0; cycle < 512; cycle++)
        {
            using (var first = Acquire(limiter))
            {
                Assert.Equal(1, limiter.AvailablePermits);

                if (cycle % 2 == 0)
                {
                    using var second = Acquire(limiter);
                    AssertSaturated(limiter);
                }

                Assert.Equal(1, limiter.AvailablePermits);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Cycles_IndependentInstancesRecoverAlternately()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        for (int cycle = 0; cycle < 128; cycle++)
        {
            var active = cycle % 2 == 0 ? first : second;
            var inactive = cycle % 2 == 0 ? second : first;

            using (var firstLease = Acquire(active))
            using (var secondLease = Acquire(active))
            {
                AssertSaturated(active);
                Assert.Equal(2, inactive.AvailablePermits);
            }

            Assert.Equal(2, first.AvailablePermits);
            Assert.Equal(2, second.AvailablePermits);
        }
    }

    [Fact]
    public void AuthKdfSaturation_Cycles_RejectionAccountingMatchesAllAttempts()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        int accepted = 0;
        int rejected = 0;

        for (int cycle = 0; cycle < 256; cycle++)
        {
            using (var first = Acquire(limiter))
            using (var second = Acquire(limiter))
            {
                accepted += 2;

                for (int attempt = 0; attempt < 16; attempt++)
                {
                    Assert.Null(limiter.TryAcquire());
                    rejected++;
                }

                Assert.Equal(0, limiter.AvailablePermits);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }

        Assert.Equal(512, accepted);
        Assert.Equal(4096, rejected);
        Assert.Equal(4608, accepted + rejected);
        Assert.Equal(2, limiter.Capacity);
        Assert.Equal(2, limiter.AvailablePermits);
    }
}
