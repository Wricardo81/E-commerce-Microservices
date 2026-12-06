using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SalesService.Auth;
using SharedAuth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class JwtTokenIssuerTests
{
    private const string Email = "jwt-test@example.invalid";
    private const string Password = "Synthetic-test-password-2026!";
    private const string Issuer = "ecommerce-test-issuer";
    private const string Audience = "ecommerce-test-audience";

    private sealed class Fixture : IDisposable
    {
        public byte[] Key { get; } =
            RandomNumberGenerator.GetBytes(32);

        public AuthenticationKdfConcurrencyLimiter Limiter { get; } =
            new();

        public IConfiguration Configuration { get; }

        public AuthenticationService Authentication { get; }

        public JwtTokenIssuer TokenIssuer { get; }

        private readonly ServiceProvider _provider;

        public Fixture(bool configured = true)
        {
            var hasher = new PasswordHasher<string>(
                Options.Create(new PasswordHasherOptions
                {
                    CompatibilityMode =
                        PasswordHasherCompatibilityMode.IdentityV3,
                    IterationCount = PasswordHashPolicy.IterationCount
                }));

            var hash = hasher.HashPassword(
                "local-demo-account", Password);

            Configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(
                    new Dictionary<string, string?>
                    {
                        ["Jwt:Key"] = Convert.ToBase64String(Key),
                        ["Jwt:Issuer"] = Issuer,
                        ["Jwt:Audience"] = Audience,
                        ["Auth:Email"] = Email,
                        ["Auth:PasswordHash"] =
                            configured ? hash : ""
                    })
                .Build();

            var validator = new CredentialValidator(
                Email,
                configured ? hash : null,
                Limiter);

            Authentication = new AuthenticationService(validator);

            TokenIssuer = new JwtTokenIssuer(
                Configuration,
                Authentication,
                TimeProvider.System);

            var services = new ServiceCollection();

            services.AddLogging();
            services.AddJwtAuth(Configuration);

            _provider = services.BuildServiceProvider();
        }

        public TokenValidationParameters Parameters =>
            _provider
                .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
                .Get(JwtBearerDefaults.AuthenticationScheme)
                .TokenValidationParameters.Clone();

        public string Issue()
        {
            var result = TokenIssuer.AuthenticateAndIssue(
                new LoginRequest(Email, Password));

            Assert.Equal(
                AuthenticationOutcome.Authenticated,
                result.Outcome);

            Assert.NotNull(result.AccessToken);

            return result.AccessToken!;
        }

        public JwtSecurityToken Validate(string token)
        {
            var handler = new JwtSecurityTokenHandler
            {
                MapInboundClaims = false
            };

            handler.ValidateToken(
                token,
                Parameters,
                out var validated);

            return Assert.IsType<JwtSecurityToken>(validated);
        }

        public string CreateSyntheticToken(
            string? issuer = null,
            string? audience = null,
            byte[]? key = null,
            string algorithm = SecurityAlgorithms.HmacSha256,
            DateTime? expires = null,
            bool unsigned = false,
            bool withoutExpiration = false)
        {
            var now = DateTime.UtcNow;

            var token = new JwtSecurityToken(
                issuer: issuer ?? Issuer,
                audience: audience ?? Audience,
                notBefore: now.AddMinutes(-10),
                expires: withoutExpiration
                    ? null
                    : expires ?? now.AddMinutes(5),
                signingCredentials: unsigned
                    ? null
                    : new SigningCredentials(
                        new SymmetricSecurityKey(key ?? Key),
                        algorithm));

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        public void Dispose()
        {
            _provider.Dispose();
            CryptographicOperations.ZeroMemory(Key);
        }
    }

    [Fact]
    public void AuthJwt_ValidCredentials_IssueToken()
    {
        using var f = new Fixture();

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest(Email, Password));

        Assert.Equal(
            AuthenticationOutcome.Authenticated, result.Outcome);

        Assert.False(string.IsNullOrWhiteSpace(result.AccessToken));
        Assert.NotNull(result.ExpiresAt);
    }

    [Fact]
    public void AuthJwt_WrongPassword_NoToken()
    {
        using var f = new Fixture();

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest(Email, "incorrect-password"));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials, result.Outcome);

        Assert.Null(result.AccessToken);
        Assert.Null(result.ExpiresAt);
    }

    [Fact]
    public void AuthJwt_WrongEmail_NoToken()
    {
        using var f = new Fixture();

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest("other@example.invalid", Password));

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials, result.Outcome);

        Assert.Null(result.AccessToken);
        Assert.Null(result.ExpiresAt);
    }

    [Fact]
    public void AuthJwt_NullRequest_NoToken()
    {
        using var f = new Fixture();

        var result = f.TokenIssuer.AuthenticateAndIssue(null);

        Assert.Equal(
            AuthenticationOutcome.InvalidCredentials, result.Outcome);

        Assert.Null(result.AccessToken);
    }

    [Fact]
    public void AuthJwt_Unavailable_NoToken()
    {
        using var f = new Fixture(configured: false);

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest(Email, Password));

        Assert.Equal(
            AuthenticationOutcome.Unavailable, result.Outcome);

        Assert.Null(result.AccessToken);
        Assert.Null(result.ExpiresAt);
    }

    [Fact]
    public void AuthJwt_Saturated_NoToken()
    {
        using var f = new Fixture();
        using var first = f.Limiter.TryAcquire();
        using var second = f.Limiter.TryAcquire();

        Assert.NotNull(first);
        Assert.NotNull(second);

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest(Email, Password));

        Assert.Equal(
            AuthenticationOutcome.Saturated, result.Outcome);

        Assert.Null(result.AccessToken);
        Assert.Null(result.ExpiresAt);
    }

    [Fact]
    public void AuthJwt_ValidSignature_Accepted()
    {
        using var f = new Fixture();

        var token = f.Validate(f.Issue());

        Assert.Equal(SecurityAlgorithms.HmacSha256, token.Header.Alg);
        Assert.Equal(Issuer, token.Issuer);
        Assert.Contains(Audience, token.Audiences);
    }

    [Fact]
    public void AuthJwt_StableSubject_NoEmail()
    {
        using var f = new Fixture();

        var result = f.TokenIssuer.AuthenticateAndIssue(
            new LoginRequest(Email.ToUpperInvariant(), Password));

        Assert.NotNull(result.AccessToken);

        var token = f.Validate(result.AccessToken!);

        Assert.Equal("local-demo-account", token.Subject);
        Assert.DoesNotContain(
            token.Claims,
            claim => claim.Value.Contains(
                Email, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void AuthJwt_UniqueJti()
    {
        using var f = new Fixture();

        var first = f.Validate(f.Issue());
        var second = f.Validate(f.Issue());

        Assert.False(string.IsNullOrWhiteSpace(first.Id));
        Assert.False(string.IsNullOrWhiteSpace(second.Id));
        Assert.NotEqual(first.Id, second.Id);
    }

    [Fact]
    public void AuthJwt_Lifetime_FifteenMinutes()
    {
        using var f = new Fixture();

        var token = f.Validate(f.Issue());

        Assert.Equal(
            TimeSpan.FromMinutes(15),
            token.ValidTo - token.ValidFrom);

        Assert.Equal(
            TimeSpan.FromMinutes(15),
            JwtTokenIssuer.TokenLifetime);
    }

    [Fact]
    public void AuthJwt_NoCredentialClaims()
    {
        using var f = new Fixture();

        var token = f.Validate(f.Issue());

        Assert.DoesNotContain(
            token.Claims,
            claim => claim.Value.Contains(
                Password, StringComparison.Ordinal));

        Assert.DoesNotContain(
            token.Claims,
            claim => claim.Value ==
                f.Configuration["Auth:PasswordHash"]);

        Assert.DoesNotContain(
            token.Claims,
            claim => claim.Value ==
                f.Configuration["Jwt:Key"]);
    }

    [Fact]
    public void AuthJwt_TamperedSignature_Rejected()
    {
        using var f = new Fixture();

        var parts = f.Issue().Split('.');

        var signature = Base64UrlEncoder.DecodeBytes(parts[2]);

        signature[0] ^= 1;

        parts[2] = Base64UrlEncoder.Encode(signature);

        var tampered = string.Join(".", parts);

        Assert.ThrowsAny<SecurityTokenException>(
            () => { f.Validate(tampered); });
    }

    [Fact]
    public void AuthJwt_WrongKey_Rejected()
    {
        using var f = new Fixture();

        var otherKey = RandomNumberGenerator.GetBytes(32);

        var token = f.CreateSyntheticToken(key: otherKey);

        Assert.ThrowsAny<SecurityTokenException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_WrongIssuer_Rejected()
    {
        using var f = new Fixture();

        var token = f.CreateSyntheticToken(
            issuer: "unexpected-issuer");

        Assert.Throws<SecurityTokenInvalidIssuerException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_WrongAudience_Rejected()
    {
        using var f = new Fixture();

        var token = f.CreateSyntheticToken(
            audience: "unexpected-audience");

        Assert.Throws<SecurityTokenInvalidAudienceException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_ExpiredToken_Rejected()
    {
        using var f = new Fixture();

        var token = f.CreateSyntheticToken(
            expires: DateTime.UtcNow.AddMinutes(-2));

        Assert.Throws<SecurityTokenExpiredException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_MissingExpiration_Rejected()
    {
        using var f = new Fixture();

        var token = f.CreateSyntheticToken(
            withoutExpiration: true);

        Assert.ThrowsAny<SecurityTokenException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_UnsignedToken_Rejected()
    {
        using var f = new Fixture();

        var token = f.CreateSyntheticToken(unsigned: true);

        Assert.ThrowsAny<SecurityTokenException>(
            () => { f.Validate(token); });
    }

    [Fact]
    public void AuthJwt_AlternativeAlgorithm_Rejected()
    {
        using var f = new Fixture();

        var key = RandomNumberGenerator.GetBytes(64);

        Array.Copy(f.Key, key, f.Key.Length);

        var token = f.CreateSyntheticToken(
            key: key,
            algorithm: SecurityAlgorithms.HmacSha512);

        var parameters = f.Parameters;
        parameters.IssuerSigningKey = new SymmetricSecurityKey(key);

        var handler = new JwtSecurityTokenHandler();

        Assert.ThrowsAny<SecurityTokenException>(
            () =>
            {
                handler.ValidateToken(
                    token, parameters, out _);
            });
    }

    [Fact]
    public void AuthJwt_ValidationPolicy_Explicit()
    {
        using var f = new Fixture();

        var p = f.Parameters;

        Assert.True(p.ValidateIssuer);
        Assert.True(p.ValidateAudience);
        Assert.True(p.ValidateIssuerSigningKey);
        Assert.True(p.ValidateLifetime);
        Assert.True(p.RequireSignedTokens);
        Assert.True(p.RequireExpirationTime);
        Assert.False(p.IgnoreTrailingSlashWhenValidatingAudience);

        Assert.Equal(TimeSpan.FromSeconds(30), p.ClockSkew);
        Assert.Equal("sub", p.NameClaimType);

        Assert.Equal(
            SecurityAlgorithms.HmacSha256,
            Assert.Single(p.ValidAlgorithms!));
    }

    [Fact]
    public void AuthJwt_InvalidBase64_ConfigurationRejected()
    {
        using var f = new Fixture();

        f.Configuration["Jwt:Key"] = "invalid-base64!";

        Assert.Throws<InvalidOperationException>(
            () =>
            {
                _ = new JwtTokenIssuer(
                    f.Configuration,
                    f.Authentication,
                    TimeProvider.System);
            });

        var services = new ServiceCollection();

        Assert.Throws<InvalidOperationException>(
            () => { services.AddJwtAuth(f.Configuration); });
    }

    [Fact]
    public void AuthJwt_ShortKey_ConfigurationRejected()
    {
        using var f = new Fixture();

        f.Configuration["Jwt:Key"] =
            Convert.ToBase64String(new byte[31]);

        Assert.Throws<InvalidOperationException>(
            () =>
            {
                _ = new JwtTokenIssuer(
                    f.Configuration,
                    f.Authentication,
                    TimeProvider.System);
            });

        var services = new ServiceCollection();

        Assert.Throws<InvalidOperationException>(
            () => { services.AddJwtAuth(f.Configuration); });
    }

    [Fact]
    public void AuthJwt_MissingIssuer_ConfigurationRejected()
    {
        using var f = new Fixture();

        f.Configuration["Jwt:Issuer"] = "";

        Assert.Throws<InvalidOperationException>(
            () =>
            {
                _ = new JwtTokenIssuer(
                    f.Configuration,
                    f.Authentication,
                    TimeProvider.System);
            });

        var services = new ServiceCollection();

        Assert.Throws<InvalidOperationException>(
            () => { services.AddJwtAuth(f.Configuration); });
    }

    [Fact]
    public void AuthJwt_MissingAudience_ConfigurationRejected()
    {
        using var f = new Fixture();

        f.Configuration["Jwt:Audience"] = "";

        Assert.Throws<InvalidOperationException>(
            () =>
            {
                _ = new JwtTokenIssuer(
                    f.Configuration,
                    f.Authentication,
                    TimeProvider.System);
            });

        var services = new ServiceCollection();

        Assert.Throws<InvalidOperationException>(
            () => { services.AddJwtAuth(f.Configuration); });
    }
}
