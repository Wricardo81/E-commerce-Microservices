using System;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationProtectionMiddlewareTests
{
    private const long Maximum =
        AuthenticationRateLimitPolicy.MaxRequestBodyBytes;

    private sealed class BodySizeFeature :
        IHttpMaxRequestBodySizeFeature
    {
        private long? _maximum;

        public BodySizeFeature(
            long? maximum,
            bool isReadOnly = false)
        {
            _maximum = maximum;
            IsReadOnly = isReadOnly;
        }

        public bool IsReadOnly { get; }

        public long? MaxRequestBodySize
        {
            get => _maximum;
            set
            {
                if (IsReadOnly)
                {
                    throw new InvalidOperationException(
                        "The feature is read-only.");
                }

                _maximum = value;
            }
        }
    }

    private sealed record Observation(
        int Status,
        bool NextCalled,
        long? BodyLimit,
        string CacheControl,
        string Pragma,
        string RetryAfter,
        string ContentType,
        string Body);

    private static async Task<Observation> SendAsync(
        AuthenticationPermitCoordinator coordinator,
        string path = "/auth/login",
        string method = "POST",
        string? ip = "192.0.2.10",
        long? contentLength = 128,
        long? existingLimit = null,
        bool readOnly = false,
        bool includeFeature = true,
        string? forwardedFor = null)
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

        context.Request.Path = path;
        context.Request.Method = method;
        context.Request.ContentLength = contentLength;
        context.Connection.RemoteIpAddress =
            ip is null ? null : IPAddress.Parse(ip);

        context.Response.Body = body;

        if (forwardedFor is not null)
        {
            context.Request.Headers["X-Forwarded-For"] =
                forwardedFor;
        }

        BodySizeFeature? feature = null;

        if (includeFeature)
        {
            feature = new BodySizeFeature(
                existingLimit,
                readOnly);

            context.Features
                .Set<IHttpMaxRequestBodySizeFeature>(feature);
        }

        bool nextCalled = false;

        var middleware =
            new AuthenticationProtectionMiddleware(ctx =>
            {
                nextCalled = true;

                ctx.Response.StatusCode =
                    StatusCodes.Status503ServiceUnavailable;

                return Task.CompletedTask;
            });

        await middleware.InvokeAsync(context, coordinator);

        return new Observation(
            context.Response.StatusCode,
            nextCalled,
            feature?.MaxRequestBodySize,
            context.Response.Headers["Cache-Control"].ToString(),
            context.Response.Headers["Pragma"].ToString(),
            context.Response.Headers["Retry-After"].ToString(),
            context.Response.ContentType ?? string.Empty,
            System.Text.Encoding.UTF8.GetString(body.ToArray()));
    }

    private static AuthenticationPermitCoordinator CreateCoordinator()
    {
        return new AuthenticationPermitCoordinator(
            new ManualTimeProvider());
    }

    [Fact]
    public async Task AuthPipeline_UnrelatedPathPassesThrough()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            path: "/orders",
            contentLength: Maximum + 1,
            includeFeature: false);

        Assert.True(result.NextCalled);
        Assert.Empty(result.CacheControl);
    }

    [Fact]
    public async Task AuthPipeline_GetLoginPassesThrough()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            method: "GET",
            includeFeature: false);

        Assert.True(result.NextCalled);
        Assert.Empty(result.CacheControl);
    }

    [Fact]
    public async Task AuthPipeline_AllowedLoginRemainsUnavailable()
    {
        var result = await SendAsync(CreateCoordinator());

        Assert.True(result.NextCalled);
        Assert.Equal(503, result.Status);
        Assert.Equal("no-store", result.CacheControl);
        Assert.Equal("no-cache", result.Pragma);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_CaseInsensitivePathProtected()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            path: "/AUTH/LOGIN");

        Assert.Equal("no-store", result.CacheControl);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_TrailingSlashProtected()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            path: "/auth/login/");

        Assert.Equal("no-store", result.CacheControl);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_SixthAttemptRejected()
    {
        var coordinator = CreateCoordinator();

        for (int i = 0; i < 5; i++)
        {
            var allowed = await SendAsync(coordinator);
            Assert.True(allowed.NextCalled);
        }

        var rejected = await SendAsync(coordinator);

        Assert.Equal(429, rejected.Status);
        Assert.False(rejected.NextCalled);
        Assert.Equal("60", rejected.RetryAfter);
        Assert.Equal("no-store", rejected.CacheControl);
    }

    [Fact]
    public async Task AuthPipeline_GlobalQuotaEnforced()
    {
        var coordinator = CreateCoordinator();

        for (int i = 1; i <= 30; i++)
        {
            var allowed = await SendAsync(
                coordinator,
                ip: $"192.0.2.{i}");

            Assert.True(allowed.NextCalled);
        }

        var rejected = await SendAsync(
            coordinator,
            ip: "192.0.2.31");

        Assert.Equal(429, rejected.Status);
        Assert.False(rejected.NextCalled);
    }

    [Fact]
    public async Task AuthPipeline_WindowRenewalAllowsRequest()
    {
        var clock = new ManualTimeProvider();
        var coordinator =
            new AuthenticationPermitCoordinator(clock);

        for (int i = 0; i < 5; i++)
        {
            Assert.True(
                (await SendAsync(coordinator)).NextCalled);
        }

        Assert.Equal(
            429,
            (await SendAsync(coordinator)).Status);

        clock.Advance(TimeSpan.FromSeconds(60));

        Assert.True(
            (await SendAsync(coordinator)).NextCalled);
    }

    [Fact]
    public async Task AuthPipeline_ForwardedHeaderCannotChangeQuota()
    {
        var coordinator = CreateCoordinator();

        for (int i = 1; i <= 5; i++)
        {
            var allowed = await SendAsync(
                coordinator,
                forwardedFor: $"198.51.100.{i}");

            Assert.True(allowed.NextCalled);
        }

        var rejected = await SendAsync(
            coordinator,
            forwardedFor: "198.51.100.99");

        Assert.Equal(429, rejected.Status);
        Assert.False(rejected.NextCalled);
    }

    [Fact]
    public async Task AuthPipeline_UnknownIdentitySharesQuota()
    {
        var coordinator = CreateCoordinator();

        for (int i = 0; i < 5; i++)
        {
            var allowed = await SendAsync(
                coordinator,
                ip: null);

            Assert.True(allowed.NextCalled);
        }

        var rejected = await SendAsync(
            coordinator,
            ip: null);

        Assert.Equal(429, rejected.Status);
    }

    [Fact]
    public async Task AuthPipeline_OversizedDeclaredBodyRejected()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            contentLength: Maximum + 1);

        Assert.Equal(413, result.Status);
        Assert.False(result.NextCalled);
        Assert.Equal("no-store", result.CacheControl);
        Assert.Equal("no-cache", result.Pragma);
        Assert.Empty(result.RetryAfter);

        Assert.StartsWith(
            "application/problem+json",
            result.ContentType);

        using var json = JsonDocument.Parse(result.Body);

        Assert.Equal(
            413,
            json.RootElement.GetProperty("status").GetInt32());
    }

    [Fact]
    public async Task AuthPipeline_ExactMaximumAllowed()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            contentLength: Maximum);

        Assert.True(result.NextCalled);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_UnknownLengthConfiguresLimit()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            contentLength: null);

        Assert.True(result.NextCalled);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_LowerExistingLimitPreserved()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            existingLimit: 1024);

        Assert.True(result.NextCalled);
        Assert.Equal(1024L, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_HigherExistingLimitReduced()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            existingLimit: Maximum * 2);

        Assert.True(result.NextCalled);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_MissingFeatureFailsClosed()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            includeFeature: false);

        Assert.Equal(503, result.Status);
        Assert.False(result.NextCalled);
        Assert.Equal("no-store", result.CacheControl);
    }

    [Fact]
    public async Task AuthPipeline_ReadOnlyUnsafeLimitFailsClosed()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            existingLimit: Maximum * 2,
            readOnly: true);

        Assert.Equal(503, result.Status);
        Assert.False(result.NextCalled);
    }

    [Fact]
    public async Task AuthPipeline_ReadOnlySafeLimitPreserved()
    {
        var result = await SendAsync(
            CreateCoordinator(),
            existingLimit: Maximum,
            readOnly: true);

        Assert.True(result.NextCalled);
        Assert.Equal(Maximum, result.BodyLimit);
    }

    [Fact]
    public async Task AuthPipeline_OversizedRequestsConsumeQuota()
    {
        var coordinator = CreateCoordinator();

        for (int i = 0; i < 5; i++)
        {
            var rejected = await SendAsync(
                coordinator,
                contentLength: Maximum + 1);

            Assert.Equal(413, rejected.Status);
        }

        var exhausted = await SendAsync(coordinator);

        Assert.Equal(429, exhausted.Status);
        Assert.False(exhausted.NextCalled);
    }

    [Fact]
    public void AuthPipeline_CoordinatorSharedAcrossScopes()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        using var provider =
            services.BuildServiceProvider();

        using var first = provider.CreateScope();
        using var second = provider.CreateScope();

        var firstCoordinator = first.ServiceProvider
            .GetRequiredService<AuthenticationPermitCoordinator>();

        var secondCoordinator = second.ServiceProvider
            .GetRequiredService<AuthenticationPermitCoordinator>();

        Assert.Same(firstCoordinator, secondCoordinator);
    }

    [Fact]
    public void AuthPipeline_ProvidersHaveIndependentCoordinators()
    {
        var services = new ServiceCollection();

        services.AddCredentialValidation();

        using var first = services.BuildServiceProvider();
        using var second = services.BuildServiceProvider();

        Assert.NotSame(
            first.GetRequiredService<AuthenticationPermitCoordinator>(),
            second.GetRequiredService<AuthenticationPermitCoordinator>());
    }
}
