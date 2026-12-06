using System;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SalesService.Auth;

/// <summary>
/// Connects protected HTTP login requests to credential
/// authentication and short-lived JWT issuance.
/// Disabled unless explicitly enabled by configuration.
/// </summary>
public static class AuthenticationLoginEndpoint
{
    public static async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var response = context.Response;

        response.Headers["Cache-Control"] = "no-store";
        response.Headers["Pragma"] = "no-cache";
        response.Headers.Remove("Retry-After");

        var configuration = context.RequestServices
            .GetRequiredService<IConfiguration>();

        if (!bool.TryParse(
                configuration["Auth:LoginEnabled"],
                out bool enabled) || !enabled)
        {
            await RejectAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                "Service Unavailable");

            return;
        }

        if (!context.Request.HasJsonContentType())
        {
            await RejectAsync(
                context,
                StatusCodes.Status415UnsupportedMediaType,
                "Unsupported Media Type");

            return;
        }

        LoginRequest? request;

        try
        {
            request = await context.Request
                .ReadFromJsonAsync<LoginRequest>(
                    cancellationToken: context.RequestAborted);
        }
        catch (BadHttpRequestException exception)
            when (exception.StatusCode ==
                StatusCodes.Status413PayloadTooLarge)
        {
            await RejectAsync(
                context,
                StatusCodes.Status413PayloadTooLarge,
                "Payload Too Large");

            return;
        }
        catch (JsonException)
        {
            await RejectAsync(
                context,
                StatusCodes.Status400BadRequest,
                "Bad Request");

            return;
        }
        catch (BadHttpRequestException exception)
            when (exception.StatusCode ==
                StatusCodes.Status400BadRequest)
        {
            await RejectAsync(
                context,
                StatusCodes.Status400BadRequest,
                "Bad Request");

            return;
        }
        catch (InvalidOperationException)
        {
            await RejectAsync(
                context,
                StatusCodes.Status415UnsupportedMediaType,
                "Unsupported Media Type");

            return;
        }

        if (request is null)
        {
            await RejectAsync(
                context,
                StatusCodes.Status400BadRequest,
                "Bad Request");

            return;
        }

        JwtTokenIssuer issuer;

        try
        {
            issuer = context.RequestServices
                .GetRequiredService<JwtTokenIssuer>();
        }
        catch (InvalidOperationException)
        {
            await RejectAsync(
                context,
                StatusCodes.Status503ServiceUnavailable,
                "Service Unavailable");

            return;
        }

        var result = issuer.AuthenticateAndIssue(request);

        switch (result.Outcome)
        {
            case AuthenticationOutcome.Authenticated
                when !string.IsNullOrWhiteSpace(result.AccessToken)
                    && result.ExpiresAt.HasValue:

                await Results.Json(
                    new
                    {
                        access_token = result.AccessToken,
                        token_type = "Bearer",
                        expires_in = (int)JwtTokenIssuer
                            .TokenLifetime.TotalSeconds,
                        expires_at = result.ExpiresAt.Value
                    },
                    statusCode: StatusCodes.Status200OK
                ).ExecuteAsync(context);

                return;

            case AuthenticationOutcome.InvalidCredentials:

                await RejectAsync(
                    context,
                    StatusCodes.Status401Unauthorized,
                    "Unauthorized");

                return;

            case AuthenticationOutcome.Saturated:

                await AuthenticationRateLimitHttpResponse
                    .CreateKdfSaturation()
                    .ExecuteAsync(context);

                return;

            default:

                await RejectAsync(
                    context,
                    StatusCodes.Status503ServiceUnavailable,
                    "Service Unavailable");

                return;
        }
    }

    private static Task RejectAsync(
        HttpContext context,
        int status,
        string title)
    {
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
