using System;
using System.Threading;

namespace SalesService.Auth;

/// <summary>
/// Limits concurrent password validation operations within
/// a single limiter instance without queuing callers.
/// This component does not activate authentication.
/// </summary>
public sealed class AuthenticationKdfConcurrencyLimiter
{
    private readonly SemaphoreSlim _semaphore = new(
        AuthenticationRateLimitPolicy.ConcurrentValidationLimit,
        AuthenticationRateLimitPolicy.ConcurrentValidationLimit);

    public int Capacity =>
        AuthenticationRateLimitPolicy.ConcurrentValidationLimit;

    /// <summary>
    /// Returns an instantaneous diagnostic snapshot.
    /// This value must not be used to authorize an acquisition.
    /// </summary>
    public int AvailablePermits => _semaphore.CurrentCount;

    /// <summary>
    /// Attempts to acquire a validation permit without waiting.
    /// Returns null when all permits are occupied.
    /// </summary>
    public Lease? TryAcquire()
    {
        if (!_semaphore.Wait(0))
        {
            return null;
        }

        try
        {
            return new Lease(_semaphore);
        }
        catch
        {
            _semaphore.Release();
            throw;
        }
    }

    /// <summary>
    /// Represents ownership of exactly one validation permit.
    /// Disposal is safe to repeat, including concurrently.
    /// </summary>
    public sealed class Lease : IDisposable
    {
        private SemaphoreSlim? _owner;

        internal Lease(SemaphoreSlim owner)
        {
            ArgumentNullException.ThrowIfNull(owner);
            _owner = owner;
        }

        public void Dispose()
        {
            SemaphoreSlim? owner =
                Interlocked.Exchange(ref _owner, null);

            owner?.Release();
        }
    }
}
