using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;

namespace SalesService.Auth;

/// <summary>
/// Applies authentication transport protections before
/// the login endpoint is reached.
/// </summary>
public sealed class AuthenticationProtectionMiddleware
{
    private readonly RequestDelegate _next;

    public AuthenticationProtectionMiddleware(RequestDelegate next)
    {
        ArgumentNullException.ThrowIfNull(next);
        _next = next;
    }

    public async Task InvokeAsync(
        HttpContext context,
        AuthenticationPermitCoordinator coordinator)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(coordinator);

        if (!IsLoginRequest(context.Request))
        {
            await _next(context);
            return;
        }

        context.Response.Headers["Cache-Control"] = "no-store";
        context.Response.Headers["Pragma"] = "no-cache";

        var decision = coordinator.TryAcquire(
            context.Connection.RemoteIpAddress);

        if (!decision.IsAllowed)
        {
            await AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(decision)
                .ExecuteAsync(context);

            return;
        }

        long maximum =
            AuthenticationRateLimitPolicy.MaxRequestBodyBytes;

        if (context.Request.ContentLength is long length &&
            length > maximum)
        {
            await RejectAsync(
                context,
                StatusCodes.Status413PayloadTooLarge,
                "Payload Too Large");

            return;
        }

        var feature = context.Features
            .Get<IHttpMaxRequestBodySizeFeature>();

        if (feature is null)
        {
            await RejectAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                "Service Unavailable");

            return;
        }

        if (feature.MaxRequestBodySize is not long existing ||
            existing > maximum)
        {
            if (feature.IsReadOnly)
            {
                await RejectAsync(
                    context,
                    StatusCodes.Status503ServiceUnavailable,
                    "Service Unavailable");

                return;
            }

            feature.MaxRequestBodySize = maximum;
        }

        // Continue only after transport protections succeed.
        // Credential parsing and token issuance belong to the endpoint.
        await _next(context);
    }

    private static bool IsLoginRequest(HttpRequest request)
    {
        if (!HttpMethods.IsPost(request.Method))
        {
            return false;
        }

        return string.Equals(
                   request.Path.Value,
                   "/auth/login",
                   StringComparison.OrdinalIgnoreCase)
            || string.Equals(
                   request.Path.Value,
                   "/auth/login/",
                   StringComparison.OrdinalIgnoreCase);
    }

    private static Task RejectAsync(
        HttpContext context,
        int status,
        string title)
    {
        context.Response.Headers["Cache-Control"] = "no-store";
        context.Response.Headers["Pragma"] = "no-cache";
        context.Response.Headers.Remove("Retry-After");

        var problem = new ProblemDetails
        {
            Type = "about:blank",
            Status = status,
            Title = title
        };

        return Results.Json(
            problem,
            contentType: "application/problem+json",
            statusCode: status
        ).ExecuteAsync(context);
    }
}
