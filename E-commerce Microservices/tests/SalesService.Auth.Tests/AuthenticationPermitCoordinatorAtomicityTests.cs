using System;
using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPermitCoordinatorAtomicityTests
{
    private static IPAddress Address(int index)
    {
        return IPAddress.Parse($"192.0.2.{index}");
    }

    private static void AssertRejected(
        AuthenticationPermitDecision decision)
    {
        Assert.False(decision.IsAllowed);
        Assert.Equal(0, decision.RemainingPermits);
        Assert.True(decision.RetryAfter.HasValue);
        Assert.Equal(
            TimeSpan.FromSeconds(60),
            decision.RetryAfter.GetValueOrDefault());
    }

    private static void VerifyNoPartialGlobalConsumption(
        int previousGlobalUsage,
        int rejectedAttempts)
    {
        var clock = new ManualTimeProvider();

        var coordinator =
            new AuthenticationPermitCoordinator(clock);

        IPAddress exhaustedAddress = Address(1);

        int accepted = 0;

        for (int i = 0; i < 5; i++)
        {
            var decision =
                coordinator.TryAcquire(exhaustedAddress);

            Assert.True(decision.IsAllowed);
            Assert.Equal(4 - i, decision.RemainingPermits);
            Assert.Null(decision.RetryAfter);

            accepted++;
        }

        for (int i = 0; i < previousGlobalUsage; i++)
        {
            var decision =
                coordinator.TryAcquire(Address(i + 2));

            Assert.True(decision.IsAllowed);
            Assert.Null(decision.RetryAfter);

            accepted++;
        }

        for (int i = 0; i < rejectedAttempts; i++)
        {
            AssertRejected(
                coordinator.TryAcquire(exhaustedAddress));
        }

        int expectedRemaining =
            30 - 5 - previousGlobalUsage;

        int acceptedAfterRejection = 0;

        for (int i = 0; i < expectedRemaining; i++)
        {
            var decision =
                coordinator.TryAcquire(Address(100 + i));

            Assert.True(decision.IsAllowed);

            int expectedBalance = Math.Min(
                4,
                expectedRemaining - i - 1);

            Assert.Equal(
                expectedBalance,
                decision.RemainingPermits);

            Assert.Null(decision.RetryAfter);

            accepted++;
            acceptedAfterRejection++;
        }

        Assert.Equal(
            expectedRemaining,
            acceptedAfterRejection);

        Assert.Equal(30, accepted);

        AssertRejected(
            coordinator.TryAcquire(Address(200)));

        AssertRejected(
            coordinator.TryAcquire(exhaustedAddress));

        AssertRejected(
            coordinator.TryAcquire(Address(201)));
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject1_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            1);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject2_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            2);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject5_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            5);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject10_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            10);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject30_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            30);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed0_Reject100_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            0,
            100);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject1_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            1);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject2_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            2);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject5_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            5);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject10_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            10);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject30_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            30);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed1_Reject100_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            1,
            100);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject1_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            1);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject2_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            2);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject5_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            5);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject10_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            10);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject30_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            30);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed5_Reject100_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            5,
            100);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject1_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            1);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject2_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            2);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject5_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            5);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject10_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            10);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject30_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            30);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed15_Reject100_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            15,
            100);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject1_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            1);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject2_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            2);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject5_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            5);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject10_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            10);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject30_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            30);
    }

    [Fact]
    public void AuthCoordinatorAtomic_PreUsed24_Reject100_PreservesGlobalQuota()
    {
        VerifyNoPartialGlobalConsumption(
            24,
            100);
    }
}
