using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace SalesService.Auth;

/// <summary>
/// Issues short-lived access tokens only after successful
/// credential authentication.
/// </summary>
public sealed class JwtTokenIssuer
{
    public static readonly TimeSpan TokenLifetime =
        TimeSpan.FromMinutes(15);

    private readonly AuthenticationService _authentication;
    private readonly TimeProvider _clock;
    private readonly string _issuer;
    private readonly string _audience;
    private readonly string _subject;
    private readonly SigningCredentials _signingCredentials;

    public JwtTokenIssuer(
        IConfiguration configuration,
        AuthenticationService authentication,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(authentication);
        ArgumentNullException.ThrowIfNull(clock);

        _authentication = authentication;
        _clock = clock;

        _issuer = ReadRequired(configuration, "Jwt:Issuer", 256);
        _audience = ReadRequired(configuration, "Jwt:Audience", 256);

        var account = configuration["Auth:Email"]?.Trim();

        if (string.IsNullOrWhiteSpace(account) ||
            account.Length > 254)
        {
            throw new InvalidOperationException(
                "Authentication account is missing or invalid.");
        }

        // Use a stable server-defined identity for this single-account demo.
        // Never derive the subject from the submitted login request.
        _subject = "local-demo-account";

        var encodedKey = ReadRequired(
            configuration, "Jwt:Key", 4096);

        byte[] keyBytes;

        try
        {
            keyBytes = Convert.FromBase64String(encodedKey);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException(
                "JWT signing key must use valid Base64.");
        }

        if (keyBytes.Length < 32 ||
            Convert.ToBase64String(keyBytes) != encodedKey)
        {
            throw new InvalidOperationException(
                "JWT signing key is invalid.");
        }

        _signingCredentials = new SigningCredentials(
            new SymmetricSecurityKey(keyBytes),
            SecurityAlgorithms.HmacSha256);
    }

    /// <summary>
    /// Authenticates credentials and issues a token only on success.
    /// </summary>
    public TokenIssuanceResult AuthenticateAndIssue(
        LoginRequest? request)
    {
        var outcome = _authentication.Authenticate(request);

        if (outcome != AuthenticationOutcome.Authenticated)
        {
            return new TokenIssuanceResult(outcome, null, null);
        }

        var now = _clock.GetUtcNow();
        var expires = now.Add(TokenLifetime);

        var claims = new[]
        {
            new Claim(
                JwtRegisteredClaimNames.Sub,
                _subject),

            new Claim(
                JwtRegisteredClaimNames.Jti,
                Guid.NewGuid().ToString("N")),

            new Claim(
                JwtRegisteredClaimNames.Iat,
                now.ToUnixTimeSeconds().ToString(
                    System.Globalization.CultureInfo.InvariantCulture),
                ClaimValueTypes.Integer64)
        };

        var token = new JwtSecurityToken(
            issuer: _issuer,
            audience: _audience,
            claims: claims,
            notBefore: now.UtcDateTime,
            expires: expires.UtcDateTime,
            signingCredentials: _signingCredentials);

        var encoded = new JwtSecurityTokenHandler()
            .WriteToken(token);

        return new TokenIssuanceResult(
            outcome,
            encoded,
            expires);
    }

    private static string ReadRequired(
        IConfiguration configuration,
        string name,
        int maxLength)
    {
        var value = configuration[name];

        if (string.IsNullOrWhiteSpace(value) ||
            value.Length > maxLength ||
            value != value.Trim())
        {
            throw new InvalidOperationException(
                "JWT configuration is missing or invalid.");
        }

        return value;
    }

    /// <summary>
    /// Contains the internal outcome and optional access token.
    /// Do not serialize or log this object directly.
    /// </summary>
    public sealed class TokenIssuanceResult
    {
        internal TokenIssuanceResult(
            AuthenticationOutcome outcome,
            string? accessToken,
            DateTimeOffset? expiresAt)
        {
            Outcome = outcome;
            AccessToken = accessToken;
            ExpiresAt = expiresAt;
        }

        public AuthenticationOutcome Outcome { get; }

        public string? AccessToken { get; }

        public DateTimeOffset? ExpiresAt { get; }
    }
}
