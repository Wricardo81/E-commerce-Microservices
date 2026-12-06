using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationKdfReleaseTests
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
            AssertSaturated(limiter);
        }

        Assert.Equal(2, limiter.AvailablePermits);
    }

    // Repeated disposal.

    [Fact]
    public void AuthKdfRelease_Repeated_DoubleDisposeReleasesExactlyOnce()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var lease = Acquire(limiter);

        lease.Dispose();
        Assert.Equal(2, limiter.AvailablePermits);

        lease.Dispose();
        Assert.Equal(2, limiter.AvailablePermits);

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Repeated_ThousandsOfDisposalsRemainHarmless()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var lease = Acquire(limiter);

        for (int i = 0; i < 4096; i++)
        {
            lease.Dispose();
            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Repeated_FirstLeaseCannotReleaseSecondLease()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();

        for (int i = 0; i < 128; i++)
        {
            first.Dispose();
            Assert.Equal(1, limiter.AvailablePermits);
        }

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Repeated_SecondLeaseCannotReleaseFirstLease()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        second.Dispose();

        for (int i = 0; i < 128; i++)
        {
            second.Dispose();
            Assert.Equal(1, limiter.AvailablePermits);
        }

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Repeated_BothDisposedLeasesRemainHarmless()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();
        second.Dispose();

        for (int i = 0; i < 256; i++)
        {
            first.Dispose();
            second.Dispose();

            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    // Stale leases must not affect newer acquisitions.

    [Fact]
    public void AuthKdfRelease_Stale_OldLeaseCannotReleaseReplacement()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var old = Acquire(limiter);
        using var held = Acquire(limiter);

        old.Dispose();

        using var replacement = Acquire(limiter);

        old.Dispose();

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Stale_TwoOldLeasesCannotReleaseNewGeneration()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var oldFirst = Acquire(limiter);
        using var oldSecond = Acquire(limiter);

        oldFirst.Dispose();
        oldSecond.Dispose();

        using var newFirst = Acquire(limiter);
        using var newSecond = Acquire(limiter);

        for (int i = 0; i < 256; i++)
        {
            oldFirst.Dispose();
            oldSecond.Dispose();

            AssertSaturated(limiter);
        }
    }

    [Fact]
    public void AuthKdfRelease_Stale_OldLeaseCannotReleaseAcrossManyCycles()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var old = Acquire(limiter);

        old.Dispose();

        for (int i = 0; i < 512; i++)
        {
            using (var first = Acquire(limiter))
            using (var second = Acquire(limiter))
            {
                old.Dispose();

                AssertSaturated(limiter);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Stale_InterleavedOldDisposalsPreserveLiveOwnership()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();

        using var third = Acquire(limiter);

        first.Dispose();
        AssertSaturated(limiter);

        second.Dispose();

        using var fourth = Acquire(limiter);

        first.Dispose();
        second.Dispose();

        AssertSaturated(limiter);

        third.Dispose();
        fourth.Dispose();

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Stale_DisposedLeaseCannotAffectIndependentLimiter()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        using var old = Acquire(first);

        old.Dispose();

        using var firstA = Acquire(first);
        using var firstB = Acquire(first);
        using var secondA = Acquire(second);
        using var secondB = Acquire(second);

        for (int i = 0; i < 128; i++)
        {
            old.Dispose();

            AssertSaturated(first);
            AssertSaturated(second);
        }
    }

    // Exception safety at the caller boundary.
    // Explicit Action selects the synchronous xUnit overload.

    [Fact]
    public void AuthKdfRelease_Exception_UsingReleasesPermitWhenOperationThrows()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        var expected = new InvalidOperationException(
            "Synthetic validation failure.");

        var actual = Assert.Throws<InvalidOperationException>(
            (Action)(() =>
            {
                using var lease = Acquire(limiter);

                Assert.Equal(1, limiter.AvailablePermits);

                throw expected;
            }));

        Assert.Same(expected, actual);

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Exception_NestedUsingReleasesBothPermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        Assert.Throws<InvalidOperationException>(
            (Action)(() =>
            {
                using var first = Acquire(limiter);
                using var second = Acquire(limiter);

                AssertSaturated(limiter);

                throw new InvalidOperationException(
                    "Synthetic nested failure.");
            }));

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Exception_OneFailurePreservesOtherHeldPermit()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var held = Acquire(limiter);

        Assert.Throws<InvalidOperationException>(
            (Action)(() =>
            {
                using var failing = Acquire(limiter);

                AssertSaturated(limiter);

                throw new InvalidOperationException(
                    "Synthetic operation failure.");
            }));

        Assert.Equal(1, limiter.AvailablePermits);

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Exception_ExplicitFinallyRestoresCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var lease = Acquire(limiter);

        Assert.Throws<InvalidOperationException>(
            (Action)(() =>
            {
                try
                {
                    Assert.Equal(1, limiter.AvailablePermits);

                    throw new InvalidOperationException(
                        "Synthetic failure before cleanup.");
                }
                finally
                {
                    lease.Dispose();
                }
            }));

        lease.Dispose();

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Exception_RepeatedFailuresDoNotLeakPermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int i = 0; i < 256; i++)
        {
            Assert.Throws<InvalidOperationException>(
                (Action)(() =>
                {
                    using var lease = Acquire(limiter);

                    Assert.Equal(1, limiter.AvailablePermits);

                    throw new InvalidOperationException(
                        "Synthetic repeated failure.");
                }));

            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    // Ownership integrity and reuse.

    [Fact]
    public void AuthKdfRelease_Integrity_AliasedReferencesReleaseOnlyOnce()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var lease = Acquire(limiter);

        IDisposable alias = lease;

        Assert.Same(lease, alias);

        alias.Dispose();
        lease.Dispose();

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Integrity_ManualDisposeAndUsingDoNotDoubleRelease()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var lease = Acquire(limiter))
        {
            lease.Dispose();

            Assert.Equal(2, limiter.AvailablePermits);

            using var first = Acquire(limiter);
            using var second = Acquire(limiter);

            lease.Dispose();

            AssertSaturated(limiter);
        }

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Integrity_NestedAliasScopesPreserveCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var lease = Acquire(limiter))
        {
            using (IDisposable alias = lease)
            {
                Assert.Equal(1, limiter.AvailablePermits);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }

        AssertFullyReusable(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Integrity_StaleDisposalsDoNotCreateExtraPermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var old = Acquire(limiter);

        old.Dispose();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 1024; i++)
        {
            old.Dispose();

            AssertSaturated(limiter);
            Assert.Equal(2, limiter.Capacity);
        }

        first.Dispose();

        old.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        using var replacement = Acquire(limiter);

        AssertSaturated(limiter);
    }

    [Fact]
    public void AuthKdfRelease_Integrity_ManyDisposedGenerationsRemainInactive()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        var retired =
            new AuthenticationKdfConcurrencyLimiter.Lease[128];

        for (int i = 0; i < retired.Length; i++)
        {
            using var lease = Acquire(limiter);

            retired[i] = lease;
            lease.Dispose();

            Assert.Equal(2, limiter.AvailablePermits);
        }

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            foreach (var lease in retired)
            {
                lease.Dispose();

                AssertSaturated(limiter);
            }
        }

        AssertFullyReusable(limiter);
    }
}
