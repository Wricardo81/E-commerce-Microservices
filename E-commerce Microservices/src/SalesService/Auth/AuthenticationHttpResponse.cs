using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace SalesService.Auth;

/// <summary>
/// Creates uniform, non-cacheable unavailable responses.
/// Token issuance is intentionally disabled.
/// </summary>
public static class AuthenticationHttpResponse
{
    /// <summary>
    /// Creates the same HTTP result for every authentication outcome
    /// without exposing credentials or internal configuration.
    /// </summary>
    public static IResult Create(AuthenticationOutcome outcome)
    {
        var problem = new ProblemDetails
        {
            Type = "about:blank",
            Status = AuthenticationHttpContract.GetStatusCode(outcome),
            Title = "Service Unavailable"
        };

        return new NonCacheableProblemResult(problem);
    }

    private sealed class NonCacheableProblemResult : IResult
    {
        private readonly ProblemDetails _problem;

        public NonCacheableProblemResult(ProblemDetails problem)
        {
            _problem = problem;
        }

        public Task ExecuteAsync(HttpContext httpContext)
        {
            ArgumentNullException.ThrowIfNull(httpContext);

            httpContext.Response.Headers["Cache-Control"] = "no-store";
            httpContext.Response.Headers["Pragma"] = "no-cache";

            return Results.Json(
                _problem,
                contentType: "application/problem+json",
                statusCode: _problem.Status
            ).ExecuteAsync(httpContext);
        }
    }
}
