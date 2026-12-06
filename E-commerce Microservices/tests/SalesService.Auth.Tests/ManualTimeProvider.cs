using System;
using System.Threading;

namespace SalesService.Auth.Tests;

/// <summary>
/// Provides deterministic monotonic timestamps for tests.
/// This provider never waits for real time to advance.
/// </summary>
internal sealed class ManualTimeProvider : TimeProvider
{
    private long _timestamp;

    public override long TimestampFrequency =>
        TimeSpan.TicksPerSecond;

    public override long GetTimestamp()
    {
        return Interlocked.Read(ref _timestamp);
    }

    public void Advance(TimeSpan duration)
    {
        if (duration < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(duration),
                "Monotonic time cannot move backwards.");
        }

        while (true)
        {
            long current = Interlocked.Read(ref _timestamp);

            long next = checked(current + duration.Ticks);

            long observed = Interlocked.CompareExchange(
                ref _timestamp,
                next,
                current);

            if (observed == current)
            {
                return;
            }
        }
    }
}
