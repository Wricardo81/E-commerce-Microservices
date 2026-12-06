using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationRateLimitHttpAdvancedTests
{
    private sealed record Snapshot(
        int Status,
        string RetryAfter,
        bool HasRetryAfter,
        string CacheControl,
        string Pragma,
        string ContentType,
        string Body,
        string[] HeaderNames);

    private static IResult Quota(TimeSpan interval)
    {
        return AuthenticationRateLimitHttpResponse
            .CreateQuotaRejection(
                AuthenticationPermitDecision.Rejected(interval));
    }

    private static IResult Kdf()
    {
        return AuthenticationRateLimitHttpResponse
            .CreateKdfSaturation();
    }

    private static async Task<Snapshot> ExecuteAsync(
        IResult result,
        bool seedRetryAfter = false)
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

        if (seedRetryAfter)
        {
            context.Response.Headers["Retry-After"] = "999";
        }

        await result.ExecuteAsync(context);

        return new Snapshot(
            context.Response.StatusCode,
            context.Response.Headers["Retry-After"].ToString(),
            context.Response.Headers.ContainsKey("Retry-After"),
            context.Response.Headers["Cache-Control"].ToString(),
            context.Response.Headers["Pragma"].ToString(),
            context.Response.ContentType ?? string.Empty,
            Encoding.UTF8.GetString(body.ToArray()),
            context.Response.Headers.Keys.ToArray());
    }

    private static async Task AssertRetryAsync(
        TimeSpan interval,
        string expected)
    {
        var response = await ExecuteAsync(Quota(interval));

        Assert.Equal(429, response.Status);
        Assert.True(response.HasRetryAfter);
        Assert.Equal(expected, response.RetryAfter);
    }

    // GROUP 1: TEMPORAL BOUNDARIES

    [Fact]
    public async Task AuthRateAdvanced_Time_OneTickRoundsToOne()
    {
        await AssertRetryAsync(TimeSpan.FromTicks(1), "1");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_BelowOneSecondRoundsToOne()
    {
        await AssertRetryAsync(
            TimeSpan.FromTicks(TimeSpan.TicksPerSecond - 1),
            "1");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_ExactSecondIsPreserved()
    {
        await AssertRetryAsync(TimeSpan.FromSeconds(1), "1");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_OneSecondPlusTickRoundsToTwo()
    {
        await AssertRetryAsync(
            TimeSpan.FromTicks(TimeSpan.TicksPerSecond + 1),
            "2");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_FractionalIntervalRoundsUp()
    {
        await AssertRetryAsync(
            TimeSpan.FromMilliseconds(36400),
            "37");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_WindowMinusTickRoundsToSixty()
    {
        await AssertRetryAsync(
            AuthenticationRateLimitPolicy.Window -
            TimeSpan.FromTicks(1),
            "60");
    }

    [Fact]
    public async Task AuthRateAdvanced_Time_ExactWindowIsAccepted()
    {
        await AssertRetryAsync(
            AuthenticationRateLimitPolicy.Window,
            "60");
    }

    [Fact]
    public void AuthRateAdvanced_Time_AboveWindowIsRejected()
    {
        foreach (var interval in new[]
        {
            AuthenticationRateLimitPolicy.Window +
                TimeSpan.FromTicks(1),
            TimeSpan.MaxValue
        })
        {
            Assert.Throws<ArgumentOutOfRangeException>((Action)(() =>
            {
                Quota(interval);
            }));
        }
    }

    // GROUP 2: HEADERS AND PRIVACY

    [Fact]
    public async Task AuthRateAdvanced_Privacy_RetryAfterUsesInvariantDigits()
    {
        var previous = CultureInfo.CurrentCulture;

        try
        {
            CultureInfo.CurrentCulture =
                CultureInfo.GetCultureInfo("ar-SA");

            await AssertRetryAsync(
                TimeSpan.FromMilliseconds(12300),
                "13");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    [Fact]
    public async Task AuthRateAdvanced_Privacy_QuotaAndKdfBodiesAreIdentical()
    {
        var quota = await ExecuteAsync(
            Quota(TimeSpan.FromSeconds(25)));

        var kdf = await ExecuteAsync(Kdf());

        Assert.Equal(quota.Body, kdf.Body);
    }

    [Fact]
    public async Task AuthRateAdvanced_Privacy_NoAuthenticationOrCookieHeaders()
    {
        foreach (var result in new[]
        {
            Quota(TimeSpan.FromSeconds(15)),
            Kdf()
        })
        {
            var response = await ExecuteAsync(result);

            Assert.DoesNotContain("WWW-Authenticate", response.HeaderNames, StringComparer.OrdinalIgnoreCase);

            Assert.DoesNotContain("Set-Cookie", response.HeaderNames, StringComparer.OrdinalIgnoreCase);

            Assert.Equal("no-store", response.CacheControl);
            Assert.Equal("no-cache", response.Pragma);
        }
    }

    [Fact]
    public async Task AuthRateAdvanced_Privacy_BodyContainsOnlyPublicFields()
    {
        foreach (var result in new[]
        {
            Quota(TimeSpan.FromSeconds(42)),
            Kdf()
        })
        {
            var response = await ExecuteAsync(result);

            using var json = JsonDocument.Parse(response.Body);

            var fields = json.RootElement
                .EnumerateObject()
                .Select(property => property.Name)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();

            Assert.Equal(
                new[] { "status", "title", "type" },
                fields);

            Assert.Equal(
                429,
                json.RootElement.GetProperty("status").GetInt32());

            Assert.Equal(
                "Too Many Requests",
                json.RootElement.GetProperty("title").GetString());
        }
    }

    // GROUP 3: KDF SATURATION AND RECOVERY

    [Fact]
    public async Task AuthRateAdvanced_Kdf_SaturatedLimiterProduces429()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = limiter.TryAcquire();
        using var second = limiter.TryAcquire();

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Null(limiter.TryAcquire());

        var response = await ExecuteAsync(Kdf());

        Assert.Equal(429, response.Status);
        Assert.False(response.HasRetryAfter);
    }

    [Fact]
    public async Task AuthRateAdvanced_Kdf_ResponseDoesNotConsumePermits()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        int before = limiter.AvailablePermits;

        await ExecuteAsync(Kdf());

        Assert.Equal(before, limiter.AvailablePermits);
    }

    [Fact]
    public async Task AuthRateAdvanced_Kdf_StaleRetryHeaderIsRemoved()
    {
        var response = await ExecuteAsync(
            Kdf(),
            seedRetryAfter: true);

        Assert.Equal(429, response.Status);
        Assert.False(response.HasRetryAfter);
        Assert.Empty(response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateAdvanced_Kdf_PermitRecoveryAfterResponse()
    {
        var limiter = new AuthenticationKdfConcurrencyLimiter();

        using var first = limiter.TryAcquire();
        using var second = limiter.TryAcquire();

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.Null(limiter.TryAcquire());

        await ExecuteAsync(Kdf());

        first!.Dispose();

        using var recovered = limiter.TryAcquire();

        Assert.NotNull(recovered);
        Assert.Equal(0, limiter.AvailablePermits);
    }

    // GROUP 4: COORDINATOR INTEGRATION

    [Fact]
    public async Task AuthRateAdvanced_Coordinator_IndividualQuotaMapsTo429()
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);
        var ip = IPAddress.Parse("192.0.2.10");

        for (int i = 0;
            i < AuthenticationRateLimitPolicy.PerIpPermitLimit;
            i++)
        {
            Assert.True(coordinator.TryAcquire(ip).IsAllowed);
        }

        var denied = coordinator.TryAcquire(ip);

        Assert.False(denied.IsAllowed);

        var response = await ExecuteAsync(
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(denied));

        Assert.Equal(429, response.Status);
        Assert.Equal("60", response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateAdvanced_Coordinator_GlobalQuotaMapsTo429()
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);

        for (int i = 1;
            i <= AuthenticationRateLimitPolicy.GlobalPermitLimit;
            i++)
        {
            Assert.True(
                coordinator.TryAcquire(
                    IPAddress.Parse($"198.51.100.{i}"))
                    .IsAllowed);
        }

        var denied = coordinator.TryAcquire(
            IPAddress.Parse("203.0.113.1"));

        Assert.False(denied.IsAllowed);

        var response = await ExecuteAsync(
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(denied));

        Assert.Equal(429, response.Status);
        Assert.Equal("60", response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateAdvanced_Coordinator_RemainingWindowRoundsUp()
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);
        var ip = IPAddress.Parse("192.0.2.20");

        for (int i = 0;
            i < AuthenticationRateLimitPolicy.PerIpPermitLimit;
            i++)
        {
            Assert.True(coordinator.TryAcquire(ip).IsAllowed);
        }

        clock.Advance(TimeSpan.FromMilliseconds(23400));

        var denied = coordinator.TryAcquire(ip);

        Assert.False(denied.IsAllowed);

        var response = await ExecuteAsync(
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(denied));

        Assert.Equal("37", response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateAdvanced_Coordinator_WindowRenewalAllowsRequest()
    {
        var clock = new ManualTimeProvider();
        var coordinator = new AuthenticationPermitCoordinator(clock);
        var ip = IPAddress.Parse("192.0.2.30");

        for (int i = 0;
            i < AuthenticationRateLimitPolicy.PerIpPermitLimit;
            i++)
        {
            Assert.True(coordinator.TryAcquire(ip).IsAllowed);
        }

        var denied = coordinator.TryAcquire(ip);

        var response = await ExecuteAsync(
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(denied));

        Assert.Equal(429, response.Status);

        clock.Advance(AuthenticationRateLimitPolicy.Window);

        var allowed = coordinator.TryAcquire(ip);

        Assert.True(allowed.IsAllowed);

        Assert.Throws<ArgumentException>((Action)(() =>
        {
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(allowed);
        }));
    }
}
