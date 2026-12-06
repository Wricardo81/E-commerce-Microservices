using System;
using System.Globalization;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace SalesService.Auth;

/// <summary>
/// Creates isolated HTTP rate limit rejection responses.
/// This component does not activate the authentication endpoint.
/// </summary>
public static class AuthenticationRateLimitHttpResponse
{
    /// <summary>
    /// Creates a rejection response for an exhausted temporal quota.
    /// The supplied decision must represent a rejected acquisition.
    /// </summary>
    public static IResult CreateQuotaRejection(
        AuthenticationPermitDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);

        if (decision.IsAllowed)
        {
            throw new ArgumentException(
                "An allowed permit cannot produce a rejection.",
                nameof(decision));
        }

        if (decision.RetryAfter is not TimeSpan retryAfter ||
            retryAfter <= TimeSpan.Zero ||
            retryAfter > AuthenticationRateLimitPolicy.Window)
        {
            throw new ArgumentOutOfRangeException(
                nameof(decision),
                "The retry interval is outside the supported window.");
        }

        long seconds =
            retryAfter.Ticks / TimeSpan.TicksPerSecond;

        if (retryAfter.Ticks % TimeSpan.TicksPerSecond != 0)
        {
            seconds++;
        }

        return new RateLimitProblemResult(
            seconds.ToString(CultureInfo.InvariantCulture));
    }

    /// <summary>
    /// Creates a rejection response for KDF saturation.
    /// No retry interval is promised because permit release
    /// depends on completion of an ongoing operation.
    /// </summary>
    public static IResult CreateKdfSaturation()
    {
        return new RateLimitProblemResult(null);
    }

    private sealed class RateLimitProblemResult : IResult
    {
        private readonly string? _retryAfter;

        public RateLimitProblemResult(string? retryAfter)
        {
            _retryAfter = retryAfter;
        }

        public Task ExecuteAsync(HttpContext httpContext)
        {
            ArgumentNullException.ThrowIfNull(httpContext);

            var response = httpContext.Response;

            response.Headers["Cache-Control"] = "no-store";
            response.Headers["Pragma"] = "no-cache";

            if (_retryAfter is null)
            {
                response.Headers.Remove("Retry-After");
            }
            else
            {
                response.Headers["Retry-After"] = _retryAfter;
            }

            var problem = new ProblemDetails
            {
                Type = "about:blank",
                Title = "Too Many Requests",
                Status = StatusCodes.Status429TooManyRequests
            };

            return Results.Json(
                problem,
                contentType: "application/problem+json",
                statusCode: problem.Status
            ).ExecuteAsync(httpContext);
        }
    }
}
