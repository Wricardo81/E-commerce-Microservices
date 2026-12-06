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

public sealed class AuthenticationRateLimitHttpResponseTests
{
    private sealed record ResponseSnapshot(
        int StatusCode,
        string ContentType,
        string CacheControl,
        string Pragma,
        string RetryAfter,
        string Body);

    private static IResult QuotaResult()
    {
        return AuthenticationRateLimitHttpResponse
            .CreateQuotaRejection(
                AuthenticationPermitDecision.Rejected(
                    TimeSpan.FromSeconds(30)));
    }

    private static IResult KdfResult()
    {
        return AuthenticationRateLimitHttpResponse
            .CreateKdfSaturation();
    }

    private static async Task<ResponseSnapshot> ExecuteAsync(
        IResult result,
        bool existingHeaders = false)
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

        if (existingHeaders)
        {
            context.Response.Headers["Cache-Control"] =
                "public, max-age=3600";

            context.Response.Headers["Pragma"] = "cache";
            context.Response.Headers["Retry-After"] = "999";
        }

        await result.ExecuteAsync(context);

        return new ResponseSnapshot(
            context.Response.StatusCode,
            context.Response.ContentType ?? string.Empty,
            context.Response.Headers["Cache-Control"].ToString(),
            context.Response.Headers["Pragma"].ToString(),
            context.Response.Headers["Retry-After"].ToString(),
            Encoding.UTF8.GetString(body.ToArray()));
    }

    // GROUP 1: CONTRACT

    [Fact]
    public void AuthRateHttp_Contract_NullDecisionIsRejected()
    {
        Assert.Throws<ArgumentNullException>((Action)(() =>
        {
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(null!);
        }));
    }

    [Fact]
    public void AuthRateHttp_Contract_AllowedDecisionIsRejected()
    {
        var decision = AuthenticationPermitDecision.Allowed(4);

        Assert.Throws<ArgumentException>((Action)(() =>
        {
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(decision);
        }));
    }

    [Fact]
    public void AuthRateHttp_Contract_AllowedZeroRemainingIsRejected()
    {
        var decision = AuthenticationPermitDecision.Allowed(0);

        Assert.Throws<ArgumentException>((Action)(() =>
        {
            AuthenticationRateLimitHttpResponse
                .CreateQuotaRejection(decision);
        }));
    }

    [Fact]
    public void AuthRateHttp_Contract_RejectedDecisionCreatesResult()
    {
        Assert.NotNull(QuotaResult());
    }

    [Fact]
    public void AuthRateHttp_Contract_KdfSaturationCreatesResult()
    {
        Assert.NotNull(KdfResult());
    }

    // GROUP 2: STATUS

    [Fact]
    public async Task AuthRateHttp_Status_QuotaReturns429()
    {
        var response = await ExecuteAsync(QuotaResult());

        Assert.Equal(
            StatusCodes.Status429TooManyRequests,
            response.StatusCode);
    }

    [Fact]
    public async Task AuthRateHttp_Status_KdfReturns429()
    {
        var response = await ExecuteAsync(KdfResult());

        Assert.Equal(
            StatusCodes.Status429TooManyRequests,
            response.StatusCode);
    }

    [Fact]
    public async Task AuthRateHttp_Status_QuotaNullContextIsRejected()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await QuotaResult().ExecuteAsync(null!));
    }

    [Fact]
    public async Task AuthRateHttp_Status_KdfNullContextIsRejected()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            async () => await KdfResult().ExecuteAsync(null!));
    }

    [Fact]
    public async Task AuthRateHttp_Status_LegacyContractRemains503()
    {
        foreach (var outcome in Enum.GetValues<AuthenticationOutcome>())
        {
            Assert.Equal(
                StatusCodes.Status503ServiceUnavailable,
                AuthenticationHttpContract.GetStatusCode(outcome));

            var response = await ExecuteAsync(
                AuthenticationHttpResponse.Create(outcome));

            Assert.Equal(
                StatusCodes.Status503ServiceUnavailable,
                response.StatusCode);
        }
    }

    // GROUP 3: PROBLEM DETAILS

    [Fact]
    public async Task AuthRateHttp_Problem_QuotaBodyStatusMatchesHttp()
    {
        var response = await ExecuteAsync(QuotaResult());

        using var json = JsonDocument.Parse(response.Body);

        Assert.Equal(
            response.StatusCode,
            json.RootElement.GetProperty("status").GetInt32());
    }

    [Fact]
    public async Task AuthRateHttp_Problem_KdfBodyStatusMatchesHttp()
    {
        var response = await ExecuteAsync(KdfResult());

        using var json = JsonDocument.Parse(response.Body);

        Assert.Equal(
            response.StatusCode,
            json.RootElement.GetProperty("status").GetInt32());
    }

    [Fact]
    public async Task AuthRateHttp_Problem_BothTitlesAreGeneric()
    {
        foreach (var result in new[] { QuotaResult(), KdfResult() })
        {
            var response = await ExecuteAsync(result);

            using var json = JsonDocument.Parse(response.Body);

            Assert.Equal(
                "Too Many Requests",
                json.RootElement.GetProperty("title").GetString());
        }
    }

    [Fact]
    public async Task AuthRateHttp_Problem_BothTypesAreAboutBlank()
    {
        foreach (var result in new[] { QuotaResult(), KdfResult() })
        {
            var response = await ExecuteAsync(result);

            using var json = JsonDocument.Parse(response.Body);

            Assert.Equal(
                "about:blank",
                json.RootElement.GetProperty("type").GetString());
        }
    }

    [Fact]
    public async Task AuthRateHttp_Problem_OnlyExpectedPropertiesExist()
    {
        var expected = new[] { "status", "title", "type" };

        foreach (var result in new[] { QuotaResult(), KdfResult() })
        {
            var response = await ExecuteAsync(result);

            using var json = JsonDocument.Parse(response.Body);

            var actual = json.RootElement
                .EnumerateObject()
                .Select(property => property.Name)
                .OrderBy(name => name, StringComparer.Ordinal)
                .ToArray();

            Assert.Equal(expected, actual);
        }
    }

    // GROUP 4: HEADERS

    [Fact]
    public async Task AuthRateHttp_Headers_BothDisableCaching()
    {
        foreach (var result in new[] { QuotaResult(), KdfResult() })
        {
            var response = await ExecuteAsync(result);

            Assert.Equal("no-store", response.CacheControl);
            Assert.Equal("no-cache", response.Pragma);
        }
    }

    [Fact]
    public async Task AuthRateHttp_Headers_BothUseProblemJson()
    {
        foreach (var result in new[] { QuotaResult(), KdfResult() })
        {
            var response = await ExecuteAsync(result);

            string mediaType = response.ContentType
                .Split(';')[0]
                .Trim();

            Assert.Equal(
                "application/problem+json",
                mediaType);
        }
    }

    [Fact]
    public async Task AuthRateHttp_Headers_QuotaIncludesRetryAfter()
    {
        var response = await ExecuteAsync(QuotaResult());

        Assert.Equal("30", response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateHttp_Headers_KdfOmitsRetryAfter()
    {
        var response = await ExecuteAsync(KdfResult());

        Assert.Empty(response.RetryAfter);
    }

    [Fact]
    public async Task AuthRateHttp_Headers_ExistingValuesAreReplaced()
    {
        var quota = await ExecuteAsync(
            QuotaResult(),
            existingHeaders: true);

        var kdf = await ExecuteAsync(
            KdfResult(),
            existingHeaders: true);

        Assert.Equal("no-store", quota.CacheControl);
        Assert.Equal("no-cache", quota.Pragma);
        Assert.Equal("30", quota.RetryAfter);

        Assert.Equal("no-store", kdf.CacheControl);
        Assert.Equal("no-cache", kdf.Pragma);
        Assert.Empty(kdf.RetryAfter);
    }
}
