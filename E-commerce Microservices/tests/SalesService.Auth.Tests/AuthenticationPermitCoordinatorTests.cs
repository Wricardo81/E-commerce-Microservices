using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitCoordinatorTests
{
    private static AuthenticationPermitCoordinator Create()
    {
        return new AuthenticationPermitCoordinator(
            new ManualTimeProvider());
    }

    private static IPAddress Address(int number)
    {
        return IPAddress.Parse($"192.0.2.{number}");
    }

    private static void Acquire(
        AuthenticationPermitCoordinator coordinator,
        int address,
        int count)
    {
        for (int i = 0; i < count; i++)
        {
            Assert.True(
                coordinator.TryAcquire(Address(address)).IsAllowed);
        }
    }

    private static void FillGlobal(
        AuthenticationPermitCoordinator coordinator)
    {
        for (int address = 1; address <= 6; address++)
        {
            Acquire(coordinator, address, 5);
        }
    }

    // Construction and configuration: 3 tests.

    [Fact]
    public void AuthCoordinator_DefaultConstructor_AllowsFirstRequest()
    {
        var coordinator = new AuthenticationPermitCoordinator();

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_InjectedClock_AllowsFirstRequest()
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_NullClock_IsRejected()
    {
        Assert.Throws<ArgumentNullException>(
            () => new AuthenticationPermitCoordinator(
                (TimeProvider)null!));
    }

    // Individual acquisition: 7 tests.

    [Fact]
    public void AuthCoordinator_FirstPermit_IsAllowed()
    {
        var coordinator = Create();

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_SecondPermit_IsAllowed()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 1);

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_ThirdPermit_IsAllowed()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 2);

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_FourthPermit_IsAllowed()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 3);

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_FifthPermit_IsAllowed()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 4);

        Assert.True(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_SixthPermit_IsRejected()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 5);

        Assert.False(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_SecondAddress_HasIndependentQuota()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 5);

        Assert.True(coordinator.TryAcquire(Address(2)).IsAllowed);
    }

    // Global saturation: 8 tests.

    [Fact]
    public void AuthCoordinator_TenDistinctAddresses_AreAllowed()
    {
        var coordinator = Create();

        for (int i = 1; i <= 10; i++)
        {
            Assert.True(coordinator.TryAcquire(Address(i)).IsAllowed);
        }
    }

    [Fact]
    public void AuthCoordinator_TwentyDistinctAddresses_AreAllowed()
    {
        var coordinator = Create();

        for (int i = 1; i <= 20; i++)
        {
            Assert.True(coordinator.TryAcquire(Address(i)).IsAllowed);
        }
    }

    [Fact]
    public void AuthCoordinator_TwentyNinthGlobalPermit_IsAllowed()
    {
        var coordinator = Create();

        for (int i = 1; i <= 28; i++)
        {
            Acquire(coordinator, i, 1);
        }

        Assert.True(coordinator.TryAcquire(Address(29)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_ThirtiethGlobalPermit_IsAllowed()
    {
        var coordinator = Create();

        for (int i = 1; i <= 29; i++)
        {
            Acquire(coordinator, i, 1);
        }

        Assert.True(coordinator.TryAcquire(Address(30)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_ThirtyFirstGlobalPermit_IsRejected()
    {
        var coordinator = Create();

        for (int i = 1; i <= 30; i++)
        {
            Acquire(coordinator, i, 1);
        }

        Assert.False(coordinator.TryAcquire(Address(31)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_SixFullIndividualQuotas_FillGlobalQuota()
    {
        var coordinator = Create();
        FillGlobal(coordinator);

        Assert.False(coordinator.TryAcquire(Address(7)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_GlobalSaturation_BlocksExistingAddress()
    {
        var coordinator = Create();

        for (int i = 1; i <= 30; i++)
        {
            Acquire(coordinator, i, 1);
        }

        Assert.False(coordinator.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_GlobalSaturation_BlocksRepeatedNewAddresses()
    {
        var coordinator = Create();
        FillGlobal(coordinator);

        for (int i = 7; i <= 40; i++)
        {
            Assert.False(coordinator.TryAcquire(Address(i)).IsAllowed);
        }
    }

    // Combined remaining permits: 6 tests.

    [Fact]
    public void AuthCoordinator_FirstPermit_ReturnsFourRemaining()
    {
        var coordinator = Create();

        Assert.Equal(
            4,
            coordinator.TryAcquire(Address(1)).RemainingPermits);
    }

    [Fact]
    public void AuthCoordinator_SecondPermit_ReturnsThreeRemaining()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 1);

        Assert.Equal(
            3,
            coordinator.TryAcquire(Address(1)).RemainingPermits);
    }

    [Fact]
    public void AuthCoordinator_FifthPermit_ReturnsZeroRemaining()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 4);

        Assert.Equal(
            0,
            coordinator.TryAcquire(Address(1)).RemainingPermits);
    }

    [Fact]
    public void AuthCoordinator_GlobalRemaining_LimitsCombinedBalance()
    {
        var coordinator = Create();

        for (int i = 1; i <= 27; i++)
        {
            Acquire(coordinator, i, 1);
        }

        var result = coordinator.TryAcquire(Address(28));

        Assert.True(result.IsAllowed);
        Assert.Equal(2, result.RemainingPermits);
    }

    [Fact]
    public void AuthCoordinator_EqualAvailableQuotas_ReturnCorrectBalance()
    {
        var coordinator = Create();

        for (int i = 1; i <= 25; i++)
        {
            Acquire(coordinator, i, 1);
        }

        var result = coordinator.TryAcquire(Address(26));

        Assert.True(result.IsAllowed);
        Assert.Equal(4, result.RemainingPermits);
    }

    [Fact]
    public void AuthCoordinator_LastGlobalPermit_ReturnsZeroRemaining()
    {
        var coordinator = Create();

        for (int i = 1; i <= 29; i++)
        {
            Acquire(coordinator, i, 1);
        }

        var result = coordinator.TryAcquire(Address(30));

        Assert.True(result.IsAllowed);
        Assert.Equal(0, result.RemainingPermits);
    }

    // Instance isolation: 3 tests.

    [Fact]
    public void AuthCoordinator_IndividualQuota_IsolatedBetweenInstances()
    {
        var first = Create();
        var second = Create();

        Acquire(first, 1, 5);

        Assert.False(first.TryAcquire(Address(1)).IsAllowed);
        Assert.True(second.TryAcquire(Address(1)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_GlobalQuota_IsolatedBetweenInstances()
    {
        var first = Create();
        var second = Create();

        FillGlobal(first);

        Assert.False(first.TryAcquire(Address(7)).IsAllowed);
        Assert.True(second.TryAcquire(Address(7)).IsAllowed);
    }

    [Fact]
    public void AuthCoordinator_SharedClock_DoesNotShareQuotaState()
    {
        var clock = new ManualTimeProvider();

        var first = new AuthenticationPermitCoordinator(clock);
        var second = new AuthenticationPermitCoordinator(clock);

        FillGlobal(first);

        Assert.False(first.TryAcquire(Address(7)).IsAllowed);

        var result = second.TryAcquire(Address(7));

        Assert.True(result.IsAllowed);
        Assert.Equal(4, result.RemainingPermits);
    }

    // Return contract: 3 tests.

    [Fact]
    public void AuthCoordinator_AllowedDecision_HasNoRetryAfter()
    {
        var coordinator = Create();

        var result = coordinator.TryAcquire(Address(1));

        Assert.True(result.IsAllowed);
        Assert.Null(result.RetryAfter);
    }

    [Fact]
    public void AuthCoordinator_IndividualRejection_ReturnsValidContract()
    {
        var coordinator = Create();
        Acquire(coordinator, 1, 5);

        var result = coordinator.TryAcquire(Address(1));

        Assert.False(result.IsAllowed);
        Assert.Equal(0, result.RemainingPermits);
        Assert.Equal<TimeSpan?>(
            TimeSpan.FromSeconds(60),
            result.RetryAfter);
    }

    [Fact]
    public void AuthCoordinator_GlobalRejection_ReturnsValidContract()
    {
        var coordinator = Create();
        FillGlobal(coordinator);

        var result = coordinator.TryAcquire(Address(7));

        Assert.False(result.IsAllowed);
        Assert.Equal(0, result.RemainingPermits);
        Assert.Equal<TimeSpan?>(
            TimeSpan.FromSeconds(60),
            result.RetryAfter);
    }
}
