using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using SharedAuth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationLoginIntegrationTests
{
    private const string Email = "integration@example.invalid";
    private const string Password = "Synthetic-Integration-Password-2026!";

    private sealed class TestHost : IAsyncDisposable
    {
        public WebApplication App { get; }
        public HttpClient Client { get; }

        private TestHost(WebApplication app, HttpClient client)
        {
            App = app;
            Client = client;
        }

        public static async Task<TestHost> StartAsync(
            bool enabled = true,
            bool validCredentialsConfiguration = true)
        {
            var builder = WebApplication.CreateBuilder(
                new WebApplicationOptions
                {
                    Args = Array.Empty<string>(),
                    EnvironmentName = "Testing"
                });

            builder.Configuration.Sources.Clear();
            builder.Logging.ClearProviders();

            var hasher = new PasswordHasher<string>(
                Options.Create(new PasswordHasherOptions
                {
                    CompatibilityMode =
                        PasswordHasherCompatibilityMode.IdentityV3,
                    IterationCount = PasswordHashPolicy.IterationCount
                }));

            var hash = hasher.HashPassword(
                "local-demo-account",
                Password);

            builder.Configuration.AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["Auth:LoginEnabled"] =
                        enabled ? "true" : "false",

                    ["Auth:Email"] = Email,

                    ["Auth:PasswordHash"] =
                        validCredentialsConfiguration ? hash : "",

                    ["Jwt:Key"] = Convert.ToBase64String(
                        RandomNumberGenerator.GetBytes(32)),

                    ["Jwt:Issuer"] = "integration-test-issuer",
                    ["Jwt:Audience"] = "integration-test-audience"
                });

            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0);
            });

            builder.Services.AddJwtAuth(builder.Configuration);
            builder.Services.AddCredentialValidation();

            var app = builder.Build();

            app.UseMiddleware<AuthenticationProtectionMiddleware>();
            app.UseAuthentication();
            app.UseAuthorization();

            app.MapPost(
                "/auth/login",
                (RequestDelegate)AuthenticationLoginEndpoint.HandleAsync
            ).AllowAnonymous();

            app.MapGet(
                "/protected",
                () => Results.Ok(new { status = "ok" })
            ).RequireAuthorization();

            try
            {
                await app.StartAsync();

                var address = Assert.Single(app.Urls);

                var client = new HttpClient(
                    new HttpClientHandler
                    {
                        AllowAutoRedirect = false,
                        UseProxy = false,
                        UseCookies = false
                    })
                {
                    BaseAddress = new Uri(address),
                    Timeout = TimeSpan.FromSeconds(15)
                };

                return new TestHost(app, client);
            }
            catch
            {
                await app.DisposeAsync();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            Client.Dispose();

            try
            {
                using var timeout =
                    new CancellationTokenSource(
                        TimeSpan.FromSeconds(10));

                await App.StopAsync(timeout.Token);
            }
            finally
            {
                await App.DisposeAsync();
            }
        }
    }

    private static Task<HttpResponseMessage> LoginAsync(
        TestHost host,
        string email = Email,
        string password = Password)
    {
        return host.Client.PostAsJsonAsync(
            "/auth/login",
            new LoginRequest(email, password));
    }

    private static async Task AssertProblemAsync(
        HttpResponseMessage response,
        HttpStatusCode expected)
    {
        Assert.Equal(expected, response.StatusCode);

        Assert.Equal(
            "application/problem+json",
            response.Content.Headers.ContentType?.MediaType);

        Assert.True(response.Headers.CacheControl?.NoStore);

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        var root = document.RootElement;

        Assert.Equal(
            (int)expected,
            root.GetProperty("status").GetInt32());

        Assert.False(root.TryGetProperty("access_token", out _));
        Assert.False(root.TryGetProperty("password", out _));
    }

    private static async Task<string> GetTokenAsync(TestHost host)
    {
        using var response = await LoginAsync(host);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);

        using var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());

        var root = document.RootElement;

        Assert.Equal(
            "Bearer",
            root.GetProperty("token_type").GetString());

        Assert.Equal(
            900,
            root.GetProperty("expires_in").GetInt32());

        Assert.True(
            root.GetProperty("expires_at").GetDateTimeOffset() >
            DateTimeOffset.UtcNow);

        var token = root.GetProperty("access_token").GetString();

        Assert.False(string.IsNullOrWhiteSpace(token));

        return token!;
    }

    [Fact]
    public async Task AuthLive_Disabled_Returns503()
    {
        await using var host =
            await TestHost.StartAsync(enabled: false);

        using var response = await LoginAsync(host);

        await AssertProblemAsync(
            response,
            HttpStatusCode.ServiceUnavailable);
    }

    [Fact]
    public async Task AuthLive_ValidCredentials_Return200AndJwt()
    {
        await using var host = await TestHost.StartAsync();

        var token = await GetTokenAsync(host);

        Assert.Equal(3, token.Split('.').Length);
    }

    [Fact]
    public async Task AuthLive_WrongPassword_Returns401()
    {
        await using var host = await TestHost.StartAsync();

        using var response = await LoginAsync(
            host,
            password: "incorrect-synthetic-password");

        await AssertProblemAsync(
            response,
            HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AuthLive_WrongEmail_Returns401()
    {
        await using var host = await TestHost.StartAsync();

        using var response = await LoginAsync(
            host,
            email: "wrong@example.invalid");

        await AssertProblemAsync(
            response,
            HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task AuthLive_MalformedJson_Returns400()
    {
        await using var host = await TestHost.StartAsync();

        using var content = new StringContent(
            "{",
            Encoding.UTF8,
            "application/json");

        using var response = await host.Client.PostAsync(
            "/auth/login",
            content);

        await AssertProblemAsync(
            response,
            HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task AuthLive_NullJson_Returns400()
    {
        await using var host = await TestHost.StartAsync();

        using var content = new StringContent(
            "null",
            Encoding.UTF8,
            "application/json");

        using var response = await host.Client.PostAsync(
            "/auth/login",
            content);

        await AssertProblemAsync(
            response,
            HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task AuthLive_UnsupportedMedia_Returns415()
    {
        await using var host = await TestHost.StartAsync();

        using var content = new StringContent(
            "synthetic",
            Encoding.UTF8,
            "text/plain");

        using var response = await host.Client.PostAsync(
            "/auth/login",
            content);

        await AssertProblemAsync(
            response,
            HttpStatusCode.UnsupportedMediaType);
    }

    [Fact]
    public async Task AuthLive_OversizedBody_Returns413()
    {
        await using var host = await TestHost.StartAsync();

        var body = JsonSerializer.Serialize(
            new LoginRequest(
                Email,
                new string('x', 20 * 1024)));

        using var content = new StringContent(
            body,
            Encoding.UTF8,
            "application/json");

        using var response = await host.Client.PostAsync(
            "/auth/login",
            content);

        await AssertProblemAsync(
            response,
            HttpStatusCode.RequestEntityTooLarge);
    }

    [Fact]
    public async Task AuthLive_QuotaExhausted_Returns429()
    {
        await using var host = await TestHost.StartAsync();

        for (int i = 0;
            i < AuthenticationRateLimitPolicy.PerIpPermitLimit;
            i++)
        {
            using var response = await LoginAsync(
                host,
                password: "incorrect-synthetic-password");

            Assert.Equal(
                HttpStatusCode.Unauthorized,
                response.StatusCode);
        }

        using var rejected = await LoginAsync(host);

        await AssertProblemAsync(
            rejected,
            HttpStatusCode.TooManyRequests);

        Assert.NotNull(rejected.Headers.RetryAfter);
    }

    [Fact]
    public async Task AuthLive_KdfSaturated_Returns429()
    {
        await using var host = await TestHost.StartAsync();

        var limiter = host.App.Services
            .GetRequiredService<AuthenticationKdfConcurrencyLimiter>();

        using var first = limiter.TryAcquire();
        using var second = limiter.TryAcquire();

        Assert.NotNull(first);
        Assert.NotNull(second);

        using var response = await LoginAsync(host);

        await AssertProblemAsync(
            response,
            HttpStatusCode.TooManyRequests);

        Assert.Null(response.Headers.RetryAfter);
    }

    [Fact]
    public async Task AuthLive_InvalidConfiguration_Returns503()
    {
        await using var host =
            await TestHost.StartAsync(
                validCredentialsConfiguration: false);

        using var response = await LoginAsync(host);

        await AssertProblemAsync(
            response,
            HttpStatusCode.ServiceUnavailable);
    }

    [Fact]
    public async Task AuthLive_ValidToken_ProtectedRouteReturns200()
    {
        await using var host = await TestHost.StartAsync();

        var token = await GetTokenAsync(host);

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "/protected");

        request.Headers.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        using var response = await host.Client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task AuthLive_MissingToken_ProtectedRouteReturns401()
    {
        await using var host = await TestHost.StartAsync();

        using var response =
            await host.Client.GetAsync("/protected");

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }

    [Fact]
    public async Task AuthLive_TamperedToken_ProtectedRouteReturns401()
    {
        await using var host = await TestHost.StartAsync();

        var token = await GetTokenAsync(host);
        var parts = token.Split('.');

        Assert.Equal(3, parts.Length);

        parts[2] =
            (parts[2][0] == 'A' ? "B" : "A") +
            parts[2][1..];

        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "/protected");

        request.Headers.Authorization =
            new AuthenticationHeaderValue(
                "Bearer",
                string.Join(".", parts));

        using var response = await host.Client.SendAsync(request);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            response.StatusCode);
    }
}
