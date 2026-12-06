using System;
using System.Collections.Generic;
using System.Net;

namespace SalesService.Auth;

/// <summary>
/// Maintains bounded per-identity authentication permit counters
/// within a shared monotonic time window.
/// Unknown and overflow identities use reserved shared counters.
/// This registry does not activate HTTP authentication rate limiting.
/// </summary>
public sealed class AuthenticationPartitionRegistry
{
    public const string OverflowPartition = "ip:overflow";

    private readonly AuthenticationPermitSynchronization
        _synchronization;

    private object SyncRoot =>
        _synchronization.SyncRoot;

    private TimeProvider Clock =>
        _synchronization.Clock;

    private readonly Dictionary<string, int> _identities =
        new(StringComparer.Ordinal);

    private long _windowStartedAt;

    private int _unknownPermitsUsed;

    private int _overflowPermitsUsed;

    public AuthenticationPartitionRegistry()
        : this(TimeProvider.System)
    {
    }

    public AuthenticationPartitionRegistry(
        TimeProvider timeProvider)
        : this(new AuthenticationPermitSynchronization(
            timeProvider))
    {
    }

    internal AuthenticationPartitionRegistry(
        AuthenticationPermitSynchronization synchronization)
    {
        ArgumentNullException.ThrowIfNull(synchronization);

        _synchronization = synchronization;
        _windowStartedAt = synchronization.InitialTimestamp;
    }

    public int Capacity =>
        AuthenticationRateLimitPolicy.MaxTrackedIpPartitions;

    public int TrackedCount
    {
        get
        {
            lock (SyncRoot)
            {
                RefreshWindowIfExpired(
                    _synchronization.GetTimestamp());

                return _identities.Count;
            }
        }
    }

    public string ResolvePartition(IPAddress? address)
    {
        string identity =
            AuthenticationClientIdentity.FromAddress(address);

        lock (SyncRoot)
        {
            RefreshWindowIfExpired(
                _synchronization.GetTimestamp());

            return ResolvePartitionCore(identity);
        }
    }

    public AuthenticationPermitDecision TryAcquire(
        IPAddress? address)
    {
        string identity =
            AuthenticationClientIdentity.FromAddress(address);

        lock (SyncRoot)
        {
            long now = _synchronization.GetTimestamp();

            RefreshWindowIfExpired(now);

            string partition =
                SelectPartitionCore(identity);

            AuthenticationPermitDecision availability =
                EvaluateAvailabilityCore(partition, now);

            if (!availability.IsAllowed)
            {
                return availability;
            }

            return ConsumePermitCore(partition);
        }
    }

    // Preserves the public ResolvePartition behavior.
    // Must only be called while holding SyncRoot.
    private string ResolvePartitionCore(string identity)
    {
        _synchronization.EnsureLockHeld();

        string partition = SelectPartitionCore(identity);

        if (!string.Equals(
                partition,
                AuthenticationClientIdentity.UnknownPartition,
                StringComparison.Ordinal) &&
            !string.Equals(
                partition,
                OverflowPartition,
                StringComparison.Ordinal))
        {
            _identities.TryAdd(partition, 0);
        }

        return partition;
    }

    // Selects a partition without allocating a dictionary entry.
    // Must only be called while holding SyncRoot.
    internal string SelectPartitionCore(string identity)
    {
        _synchronization.EnsureLockHeld();

        if (string.Equals(
            identity,
            AuthenticationClientIdentity.UnknownPartition,
            StringComparison.Ordinal))
        {
            return AuthenticationClientIdentity.UnknownPartition;
        }

        if (_identities.ContainsKey(identity))
        {
            return identity;
        }

        if (_identities.Count >= Capacity)
        {
            return OverflowPartition;
        }

        return identity;
    }

    // Must only be called while holding SyncRoot,
    // after refreshing the current time window.
    internal AuthenticationPermitDecision EvaluateAvailabilityCore(
        string partition,
        long now)
    {
        _synchronization.EnsureLockHeld();

        int used = GetUsedPermits(partition);

        int limit =
            AuthenticationRateLimitPolicy.PerIpPermitLimit;

        if (used >= limit)
        {
            return AuthenticationPermitDecision.Rejected(
                GetRetryAfter(now));
        }

        return AuthenticationPermitDecision.Allowed(
            limit - used);
    }

    // Must only be called while holding SyncRoot,
    // after selecting and checking the current partition.
    internal AuthenticationPermitDecision ConsumePermitCore(
        string partition)
    {
        _synchronization.EnsureLockHeld();

        int used = GetUsedPermits(partition);

        int limit =
            AuthenticationRateLimitPolicy.PerIpPermitLimit;

        if (used >= limit)
        {
            throw new InvalidOperationException(
                "No individual authentication permit is available.");
        }

        if (!string.Equals(
                partition,
                AuthenticationClientIdentity.UnknownPartition,
                StringComparison.Ordinal) &&
            !string.Equals(
                partition,
                OverflowPartition,
                StringComparison.Ordinal) &&
            !_identities.ContainsKey(partition) &&
            _identities.Count >= Capacity)
        {
            throw new InvalidOperationException(
                "Authentication partition capacity exceeded.");
        }

        used++;

        SetUsedPermits(partition, used);

        return AuthenticationPermitDecision.Allowed(
            limit - used);
    }

    // Must only be called while holding SyncRoot.
    private int GetUsedPermits(string partition)
    {
        _synchronization.EnsureLockHeld();

        if (string.Equals(
            partition,
            AuthenticationClientIdentity.UnknownPartition,
            StringComparison.Ordinal))
        {
            return _unknownPermitsUsed;
        }

        if (string.Equals(
            partition,
            OverflowPartition,
            StringComparison.Ordinal))
        {
            return _overflowPermitsUsed;
        }

        return _identities.TryGetValue(partition, out int used)
            ? used
            : 0;
    }

    // Must only be called while holding SyncRoot.
    private void SetUsedPermits(
        string partition,
        int used)
    {
        _synchronization.EnsureLockHeld();

        if (string.Equals(
            partition,
            AuthenticationClientIdentity.UnknownPartition,
            StringComparison.Ordinal))
        {
            _unknownPermitsUsed = used;
            return;
        }

        if (string.Equals(
            partition,
            OverflowPartition,
            StringComparison.Ordinal))
        {
            _overflowPermitsUsed = used;
            return;
        }

        _identities[partition] = used;
    }

    // Must only be called while holding SyncRoot.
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

    // Must only be called while holding SyncRoot.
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

        _identities.Clear();

        _unknownPermitsUsed = 0;
        _overflowPermitsUsed = 0;

        _windowStartedAt = now;
    }
}
