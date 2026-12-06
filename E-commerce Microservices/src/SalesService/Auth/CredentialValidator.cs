using System;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace SalesService.Auth;

public sealed class CredentialValidator
{
    private const int MaxEmailLength = 254;
    private const int MaxPasswordLength = 1024;

    private readonly string _email;
    private readonly string _passwordHash;
    private readonly bool _isConfigured;

    private readonly AuthenticationKdfConcurrencyLimiter _kdfLimiter;

    private readonly PasswordHasher<string> _hasher =
        new(Options.Create(new PasswordHasherOptions
        {
            CompatibilityMode =
                PasswordHasherCompatibilityMode.IdentityV3,
            IterationCount = PasswordHashPolicy.IterationCount
        }));

    public CredentialValidator(
        string? email,
        string? passwordHash)
        : this(
            email,
            passwordHash,
            new AuthenticationKdfConcurrencyLimiter())
    {
    }

    public CredentialValidator(
        string? email,
        string? passwordHash,
        AuthenticationKdfConcurrencyLimiter kdfLimiter)
    {
        ArgumentNullException.ThrowIfNull(kdfLimiter);

        _kdfLimiter = kdfLimiter;
        _email = email?.Trim() ?? string.Empty;
        _passwordHash = passwordHash ?? string.Empty;

        _isConfigured =
            !string.IsNullOrWhiteSpace(_email) &&
            _email.Length <= MaxEmailLength &&
            PasswordHashPolicy.IsSupported(_passwordHash);
    }

    public bool IsConfigured => _isConfigured;

    /// <summary>
    /// Preserves the boolean validation contract.
    /// Only successful credential verification returns true.
    /// </summary>
    public bool Validate(LoginRequest? request)
    {
        return ValidateWithOutcome(request) ==
            AuthenticationOutcome.Authenticated;
    }

    /// <summary>
    /// Evaluates credentials without waiting for a KDF permit.
    /// Configuration and structural input checks precede acquisition.
    /// </summary>
    public AuthenticationOutcome ValidateWithOutcome(
        LoginRequest? request)
    {
        if (!IsConfigured)
        {
            return AuthenticationOutcome.Unavailable;
        }

        if (request is null ||
            string.IsNullOrWhiteSpace(request.Email) ||
            string.IsNullOrWhiteSpace(request.Password))
        {
            return AuthenticationOutcome.InvalidCredentials;
        }

        if (request.Email.Length > MaxEmailLength ||
            request.Password.Length > MaxPasswordLength)
        {
            return AuthenticationOutcome.InvalidCredentials;
        }

        var emailMatches = string.Equals(
            request.Email.Trim(),
            _email,
            StringComparison.OrdinalIgnoreCase);

        using var lease = _kdfLimiter.TryAcquire();

        if (lease is null)
        {
            return AuthenticationOutcome.Saturated;
        }

        PasswordVerificationResult result;

        try
        {
            result = _hasher.VerifyHashedPassword(
                _email,
                _passwordHash,
                request.Password);
        }
        catch (FormatException)
        {
            return AuthenticationOutcome.InvalidCredentials;
        }
        catch (ArgumentException)
        {
            return AuthenticationOutcome.InvalidCredentials;
        }

        return emailMatches &&
            result == PasswordVerificationResult.Success
            ? AuthenticationOutcome.Authenticated
            : AuthenticationOutcome.InvalidCredentials;
    }
}
