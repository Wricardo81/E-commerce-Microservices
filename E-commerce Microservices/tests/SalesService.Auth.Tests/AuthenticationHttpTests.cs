using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationHttpTests
{
    private sealed record ResponseSnapshot(
        int StatusCode,
        string ContentType,
        string CacheControl,
        string Pragma,
        string SetCookie,
        string Authorization,
        string WwwAuthenticate,
        string Body);

    private static async Task<ResponseSnapshot> ExecuteAsync(
        AuthenticationOutcome outcome,
        bool existingCacheHeaders = false)
    {
        using var services = new ServiceCollection()
            .AddLogging()
            .AddOptions()
            .BuildServiceProvider();

        using var body = new MemoryStream();

        var context = new DefaultHttpContext
        {
            RequestServices = services
        };

        context.Response.Body = body;

        if (existingCacheHeaders)
        {
            context.Response.Headers["Cache-Control"] =
                "public, max-age=3600";

            context.Response.Headers["Pragma"] = "cache";
        }

        await AuthenticationHttpResponse
            .Create(outcome)
            .ExecuteAsync(context);

        return new ResponseSnapshot(
            context.Response.StatusCode,
            context.Response.ContentType ?? string.Empty,
            context.Response.Headers["Cache-Control"].ToString(),
            context.Response.Headers["Pragma"].ToString(),
            context.Response.Headers["Set-Cookie"].ToString(),
            context.Response.Headers["Authorization"].ToString(),
            context.Response.Headers["WWW-Authenticate"].ToString(),
            Encoding.UTF8.GetString(body.ToArray()));
    }

    [Fact]
    public void AuthHttp_UnavailableMapsTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(
                AuthenticationOutcome.Unavailable));
    }

    [Fact]
    public void AuthHttp_InvalidCredentialsMapTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(
                AuthenticationOutcome.InvalidCredentials));
    }

    [Fact]
    public void AuthHttp_AuthenticatedMapsTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(
                AuthenticationOutcome.Authenticated));
    }

    [Fact]
    public void AuthHttp_DefaultOutcomeMapsTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(default));
    }

    [Fact]
    public void AuthHttp_NegativeUnknownOutcomeMapsTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(
                (AuthenticationOutcome)(-1)));
    }

    [Fact]
    public void AuthHttp_PositiveUnknownOutcomeMapsTo503()
    {
        Assert.Equal(
            503,
            AuthenticationHttpContract.GetStatusCode(
                (AuthenticationOutcome)int.MaxValue));
    }

    [Fact]
    public void AuthHttp_AllDeclaredOutcomesMapTo503()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            Assert.Equal(
                503,
                AuthenticationHttpContract.GetStatusCode(outcome));
        }
    }

    [Fact]
    public async Task AuthHttp_UnavailableResponseReturns503()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.Unavailable);

        Assert.Equal(503, response.StatusCode);
    }

    [Fact]
    public async Task AuthHttp_InvalidCredentialsResponseReturns503()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials);

        Assert.Equal(503, response.StatusCode);
    }

    [Fact]
    public async Task AuthHttp_AuthenticatedResponseReturns503()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.Authenticated);

        Assert.Equal(503, response.StatusCode);
    }

    [Fact]
    public async Task AuthHttp_UnknownResponseReturns503()
    {
        var response = await ExecuteAsync(
            (AuthenticationOutcome)999);

        Assert.Equal(503, response.StatusCode);
    }

    [Fact]
    public async Task AuthHttp_NullContextIsRejected()
    {
        var result = AuthenticationHttpResponse.Create(
            AuthenticationOutcome.Unavailable);

        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await result.ExecuteAsync(null!));
    }

    [Fact]
    public async Task AuthHttp_AllResponsesDisableCaching()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            Assert.Equal("no-store", response.CacheControl);
        }
    }

    [Fact]
    public async Task AuthHttp_AllResponsesIncludePragma()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            Assert.Equal("no-cache", response.Pragma);
        }
    }

    [Fact]
    public async Task AuthHttp_ExistingCacheHeadersAreReplaced()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials,
            existingCacheHeaders: true);

        Assert.Equal("no-store", response.CacheControl);
        Assert.Equal("no-cache", response.Pragma);
    }

    [Fact]
    public async Task AuthHttp_NoCookieAuthorizationOrChallengeIsIssued()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            Assert.Empty(response.SetCookie);
            Assert.Empty(response.Authorization);
            Assert.Empty(response.WwwAuthenticate);
        }
    }

    [Fact]
    public async Task AuthHttp_ContentTypeIsProblemJson()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            var mediaType = response.ContentType
                .Split(';')[0]
                .Trim();

            Assert.Equal(
                "application/problem+json",
                mediaType);
        }
    }

    [Fact]
    public async Task AuthHttp_BodyStatusMatchesHttpStatus()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            using var json = JsonDocument.Parse(response.Body);

            Assert.Equal(
                response.StatusCode,
                json.RootElement.GetProperty("status").GetInt32());
        }
    }

    [Fact]
    public async Task AuthHttp_InvalidCredentialsTitleIsServiceUnavailable()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials);

        using var json = JsonDocument.Parse(response.Body);

        Assert.Equal(
            "Service Unavailable",
            json.RootElement.GetProperty("title").GetString());
    }

    [Fact]
    public async Task AuthHttp_UnavailableTitleIsServiceUnavailable()
    {
        var response = await ExecuteAsync(
            AuthenticationOutcome.Unavailable);

        using var json = JsonDocument.Parse(response.Body);

        Assert.Equal(
            "Service Unavailable",
            json.RootElement.GetProperty("title").GetString());
    }

    [Fact]
    public async Task AuthHttp_BodyContainsOnlyAllowedProperties()
    {
        var expected = new[] { "status", "title", "type" };

        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            var response = await ExecuteAsync(outcome);

            using var json = JsonDocument.Parse(response.Body);

            var properties = json.RootElement
                .EnumerateObject()
                .Select(property => property.Name)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();

            Assert.Equal(expected, properties);

            Assert.Equal(
                JsonValueKind.String,
                json.RootElement.GetProperty("type").ValueKind);

            Assert.Equal(
                "about:blank",
                json.RootElement.GetProperty("type").GetString());
        }
    }

    [Fact]
    public async Task AuthHttp_AllDeclaredResponsesAreIdentical()
    {
        var authenticated = await ExecuteAsync(
            AuthenticationOutcome.Authenticated);

        var unavailable = await ExecuteAsync(
            AuthenticationOutcome.Unavailable);

        var invalid = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials);

        Assert.Equal(unavailable, authenticated);
        Assert.Equal(unavailable, invalid);
    }

    [Fact]
    public async Task AuthHttp_UnknownAndUnavailableAreIdentical()
    {
        var unknown = await ExecuteAsync(
            (AuthenticationOutcome)999);

        var unavailable = await ExecuteAsync(
            AuthenticationOutcome.Unavailable);

        Assert.Equal(unavailable, unknown);
    }

    [Fact]
    public async Task AuthHttp_SequentialResponsesRemainIndependent()
    {
        var first = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials);

        var second = await ExecuteAsync(
            AuthenticationOutcome.Authenticated);

        var third = await ExecuteAsync(
            AuthenticationOutcome.InvalidCredentials);

        Assert.Equal(503, first.StatusCode);
        Assert.Equal(503, second.StatusCode);
        Assert.Equal(first, third);
        Assert.Equal(first, second);
    }
}
