using System;

namespace SalesService.Auth;

public sealed class AuthenticationGlobalPermitCounter
{
    private readonly AuthenticationPermitSynchronization
        _synchronization;

    private object SyncRoot =>
        _synchronization.SyncRoot;

    private TimeProvider Clock =>
        _synchronization.Clock;

    private long _windowStartedAt;
    private int _usedPermits;

    public AuthenticationGlobalPermitCounter()
        : this(TimeProvider.System)
    {
    }

    public AuthenticationGlobalPermitCounter(
        TimeProvider timeProvider)
        : this(new AuthenticationPermitSynchronization(
            timeProvider))
    {
    }

    internal AuthenticationGlobalPermitCounter(
        AuthenticationPermitSynchronization synchronization)
    {
        ArgumentNullException.ThrowIfNull(synchronization);

        _synchronization = synchronization;
        _windowStartedAt = synchronization.InitialTimestamp;
    }

    public int PermitLimit =>
        AuthenticationRateLimitPolicy.GlobalPermitLimit;

    public int RemainingPermits
    {
        get
        {
            lock (SyncRoot)
            {
                long now = _synchronization.GetTimestamp();

                RefreshWindowIfExpired(now);

                return PermitLimit - _usedPermits;
            }
        }
    }

    public AuthenticationPermitDecision TryAcquire()
    {
        lock (SyncRoot)
        {
            long now = _synchronization.GetTimestamp();

            RefreshWindowIfExpired(now);

            AuthenticationPermitDecision availability =
                EvaluateAvailabilityCore(now);

            if (!availability.IsAllowed)
            {
                return availability;
            }

            return ConsumePermitCore();
        }
    }

    // Must only be called while holding SyncRoot,
    // after refreshing the current time window.
    internal AuthenticationPermitDecision EvaluateAvailabilityCore(
        long now)
    {
        _synchronization.EnsureLockHeld();

        if (_usedPermits >= PermitLimit)
        {
            return AuthenticationPermitDecision.Rejected(
                GetRetryAfter(now));
        }

        return AuthenticationPermitDecision.Allowed(
            PermitLimit - _usedPermits);
    }

    // Must only be called while holding SyncRoot,
    // after confirming that a permit is available.
    internal AuthenticationPermitDecision ConsumePermitCore()
    {
        _synchronization.EnsureLockHeld();

        if (_usedPermits >= PermitLimit)
        {
            throw new InvalidOperationException(
                "No global authentication permit is available.");
        }

        _usedPermits++;

        return AuthenticationPermitDecision.Allowed(
            PermitLimit - _usedPermits);
    }

    internal void RefreshWindowIfExpired(long now)
    {
        _synchronization.EnsureLockHeld();

        TimeSpan elapsed = Clock.GetElapsedTime(
            _windowStartedAt,
            now);

        if (elapsed < AuthenticationRateLimitPolicy.Window)
        {
            return;
        }

        _usedPermits = 0;
        _windowStartedAt = now;
    }

    private TimeSpan GetRetryAfter(long now)
    {
        _synchronization.EnsureLockHeld();

        TimeSpan elapsed = Clock.GetElapsedTime(
            _windowStartedAt,
            now);

        if (elapsed < TimeSpan.Zero)
        {
            elapsed = TimeSpan.Zero;
        }

        TimeSpan remaining =
            AuthenticationRateLimitPolicy.Window - elapsed;

        return remaining > TimeSpan.Zero
            ? remaining
            : TimeSpan.FromTicks(1);
    }
}
