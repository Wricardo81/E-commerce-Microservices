using System;

namespace SalesService.Auth;

/// <summary>
/// Initial security limits for the authentication endpoint.
/// This policy defines values only and does not activate
/// rate limiting or authentication.
/// </summary>
public static class AuthenticationRateLimitPolicy
{
    public const string PolicyName = "authentication-login";

    public const int PerIpPermitLimit = 5;

    public const int GlobalPermitLimit = 30;

    public const int ConcurrentValidationLimit = 2;

    public const int QueueLimit = 0;

    public const int WindowSeconds = 60;

    public const int MaxTrackedIpPartitions = 1_024;

    public const long MaxRequestBodyBytes = 16 * 1024;

    public static TimeSpan Window =>
        TimeSpan.FromSeconds(WindowSeconds);
}
