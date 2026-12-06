using System;
using System.Net;

namespace SalesService.Auth;

/// <summary>
/// Coordinates per-identity and global authentication permits
/// within a single synchronization boundary.
/// Rejected acquisitions do not consume either quota.
/// This component does not activate HTTP rate limiting.
/// </summary>
public sealed class AuthenticationPermitCoordinator
{
    private readonly AuthenticationPermitSynchronization
        _synchronization;

    private readonly AuthenticationPartitionRegistry
        _individual;

    private readonly AuthenticationGlobalPermitCounter
        _global;

    public AuthenticationPermitCoordinator()
        : this(TimeProvider.System)
    {
    }

    public AuthenticationPermitCoordinator(
        TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);

        _synchronization =
            new AuthenticationPermitSynchronization(
                timeProvider);

        _individual =
            new AuthenticationPartitionRegistry(
                _synchronization);

        _global =
            new AuthenticationGlobalPermitCounter(
                _synchronization);
    }

    public AuthenticationPermitDecision TryAcquire(
        IPAddress? address)
    {
        string identity =
            AuthenticationClientIdentity.FromAddress(address);

        lock (_synchronization.SyncRoot)
        {
            long now = _synchronization.GetTimestamp();

            _individual.RefreshWindowIfExpired(now);
            _global.RefreshWindowIfExpired(now);

            string partition =
                _individual.SelectPartitionCore(identity);

            AuthenticationPermitDecision individualAvailability =
                _individual.EvaluateAvailabilityCore(
                    partition,
                    now);

            AuthenticationPermitDecision globalAvailability =
                _global.EvaluateAvailabilityCore(now);

            if (!individualAvailability.IsAllowed ||
                !globalAvailability.IsAllowed)
            {
                TimeSpan individualRetry =
                    individualAvailability.RetryAfter
                    ?? TimeSpan.Zero;

                TimeSpan globalRetry =
                    globalAvailability.RetryAfter
                    ?? TimeSpan.Zero;

                TimeSpan retryAfter =
                    individualRetry >= globalRetry
                        ? individualRetry
                        : globalRetry;

                return AuthenticationPermitDecision.Rejected(
                    retryAfter);
            }

            // Prepare the combined decision before consuming.
            AuthenticationPermitDecision decision =
                AuthenticationPermitDecision.Allowed(
                    Math.Min(
                        individualAvailability.RemainingPermits,
                        globalAvailability.RemainingPermits) - 1);

            // Both quotas have been checked under the same lock.
            // Consume the individual quota first because it may
            // need to allocate a new dictionary entry.
            _individual.ConsumePermitCore(partition);
            _global.ConsumePermitCore();

            return decision;
        }
    }
}
