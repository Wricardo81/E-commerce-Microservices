using System;

namespace SalesService.Auth;

/// <summary>
/// Represents the result of an authentication permit acquisition.
/// This type does not acquire permits or activate rate limiting.
/// </summary>
public sealed class AuthenticationPermitDecision
{
    private AuthenticationPermitDecision(
        bool isAllowed,
        int remainingPermits,
        TimeSpan? retryAfter)
    {
        IsAllowed = isAllowed;
        RemainingPermits = remainingPermits;
        RetryAfter = retryAfter;
    }

    public bool IsAllowed { get; }

    public int RemainingPermits { get; }

    public TimeSpan? RetryAfter { get; }

    public static AuthenticationPermitDecision Allowed(
        int remainingPermits)
    {
        if (remainingPermits < 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(remainingPermits));
        }

        return new AuthenticationPermitDecision(
            true,
            remainingPermits,
            null);
    }

    public static AuthenticationPermitDecision Rejected(
        TimeSpan retryAfter)
    {
        if (retryAfter <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(
                nameof(retryAfter));
        }

        return new AuthenticationPermitDecision(
            false,
            0,
            retryAfter);
    }
}
