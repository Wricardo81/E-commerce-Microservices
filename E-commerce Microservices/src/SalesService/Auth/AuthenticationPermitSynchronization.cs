using System;
using System.Threading;

namespace SalesService.Auth;

/// <summary>
/// Provides a shared synchronization boundary and monotonic
/// clock for authentication permit counters.
/// This component does not acquire or consume permits.
/// </summary>
internal sealed class AuthenticationPermitSynchronization
{
    internal AuthenticationPermitSynchronization(
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);

        Clock = timeProvider;
        InitialTimestamp = Clock.GetTimestamp();
    }

    internal object SyncRoot { get; } = new();

    internal TimeProvider Clock { get; }

    internal long InitialTimestamp { get; }

    internal long GetTimestamp()
    {
        EnsureLockHeld();

        return Clock.GetTimestamp();
    }

    internal void EnsureLockHeld()
    {
        if (!Monitor.IsEntered(SyncRoot))
        {
            throw new SynchronizationLockException(
                "The authentication permit lock must be held.");
        }
    }
}
