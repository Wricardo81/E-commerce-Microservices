using System;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationKdfConcurrencyLimiterTests
{
    private static AuthenticationKdfConcurrencyLimiter.Lease Acquire(
        AuthenticationKdfConcurrencyLimiter limiter)
    {
        var lease = limiter.TryAcquire();

        Assert.NotNull(lease);

        return lease!;
    }

    // Initial state and policy.

    [Fact]
    public void AuthKdf_Initial_CapacityIsTwo()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        Assert.Equal(2, limiter.Capacity);
    }

    [Fact]
    public void AuthKdf_Initial_CapacityMatchesPolicy()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        Assert.Equal(
            AuthenticationRateLimitPolicy.ConcurrentValidationLimit,
            limiter.Capacity);
    }

    [Fact]
    public void AuthKdf_Initial_AllPermitsAreAvailable()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Initial_AvailabilityMatchesCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        Assert.Equal(
            limiter.Capacity,
            limiter.AvailablePermits);
    }

    // Permit acquisition.

    [Fact]
    public void AuthKdf_Acquire_FirstPermitSucceeds()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var lease = Acquire(limiter);

        Assert.Equal(1, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Acquire_SecondPermitSucceeds()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Acquire_PermitsHaveDistinctOwnership()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        Assert.NotSame(first, second);
    }

    [Fact]
    public void AuthKdf_Acquire_CapacityDoesNotChange()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        Assert.Equal(2, limiter.Capacity);
        Assert.Equal(0, limiter.AvailablePermits);
    }

    // Saturation and rejection.

    [Fact]
    public void AuthKdf_Saturation_ThirdAcquisitionIsRejected()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        Assert.Null(limiter.TryAcquire());
    }

    [Fact]
    public void AuthKdf_Saturation_RejectionPreservesAvailability()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        Assert.Null(limiter.TryAcquire());
        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Saturation_RepeatedAttemptsRemainRejected()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        for (int i = 0; i < 100; i++)
        {
            Assert.Null(limiter.TryAcquire());
        }

        Assert.Equal(0, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Saturation_RejectionsDoNotConsumeFuturePermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            for (int i = 0; i < 100; i++)
            {
                Assert.Null(limiter.TryAcquire());
            }
        }

        Assert.Equal(2, limiter.AvailablePermits);

        using var nextFirst = Acquire(limiter);
        using var nextSecond = Acquire(limiter);

        Assert.Equal(0, limiter.AvailablePermits);
    }

    // Release and reuse.

    [Fact]
    public void AuthKdf_Release_SinglePermitRestoresAvailability()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var lease = Acquire(limiter))
        {
            Assert.Equal(1, limiter.AvailablePermits);
        }

        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Release_BothPermitsRestoreCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using (var first = Acquire(limiter))
        using (var second = Acquire(limiter))
        {
            Assert.Equal(0, limiter.AvailablePermits);
        }

        Assert.Equal(2, limiter.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Release_OneSlotCanBeReusedWhileOtherIsHeld()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = Acquire(limiter);
        using var second = Acquire(limiter);

        first.Dispose();

        Assert.Equal(1, limiter.AvailablePermits);

        using var replacement = Acquire(limiter);

        Assert.Equal(0, limiter.AvailablePermits);
        Assert.Null(limiter.TryAcquire());
    }

    [Fact]
    public void AuthKdf_Release_RepeatedCyclesPreserveCapacity()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        for (int i = 0; i < 100; i++)
        {
            using (var first = Acquire(limiter))
            using (var second = Acquire(limiter))
            {
                Assert.Equal(0, limiter.AvailablePermits);
            }

            Assert.Equal(2, limiter.AvailablePermits);
        }
    }

    // Instance isolation.

    [Fact]
    public void AuthKdf_Isolation_NewInstancesHaveIndependentCapacity()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        Assert.Equal(2, first.AvailablePermits);
        Assert.Equal(2, second.AvailablePermits);

        using var lease = Acquire(first);

        Assert.Equal(1, first.AvailablePermits);
        Assert.Equal(2, second.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Isolation_SaturationDoesNotAffectOtherInstance()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        using var firstLease = Acquire(first);
        using var secondLease = Acquire(first);

        Assert.Null(first.TryAcquire());

        using var independent = Acquire(second);

        Assert.Equal(0, first.AvailablePermits);
        Assert.Equal(1, second.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Isolation_ReleaseAffectsOnlyOwningInstance()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        using var firstLease = Acquire(first);
        using var secondLease = Acquire(second);

        firstLease.Dispose();

        Assert.Equal(2, first.AvailablePermits);
        Assert.Equal(1, second.AvailablePermits);
    }

    [Fact]
    public void AuthKdf_Isolation_BothInstancesCanSaturateIndependently()
    {
        var first = new AuthenticationKdfConcurrencyLimiter();
        var second = new AuthenticationKdfConcurrencyLimiter();

        using var firstA = Acquire(first);
        using var firstB = Acquire(first);

        using var secondA = Acquire(second);
        using var secondB = Acquire(second);

        Assert.Null(first.TryAcquire());
        Assert.Null(second.TryAcquire());

        firstA.Dispose();

        Assert.Equal(1, first.AvailablePermits);
        Assert.Equal(0, second.AvailablePermits);
    }
}
