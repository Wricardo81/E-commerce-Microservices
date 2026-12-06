using System;

namespace SalesService.Auth;

/// <summary>
/// Coordinates credential authentication without issuing tokens
/// or depending on the HTTP transport.
/// </summary>
public sealed class AuthenticationService
{
    private readonly CredentialValidator _credentialValidator;

    public AuthenticationService(
        CredentialValidator credentialValidator)
    {
        ArgumentNullException.ThrowIfNull(credentialValidator);

        _credentialValidator = credentialValidator;
    }

    /// <summary>
    /// Propagates the credential validation outcome, including
    /// unavailable configuration and KDF saturation.
    /// </summary>
    public AuthenticationOutcome Authenticate(LoginRequest? request)
    {
        return _credentialValidator.ValidateWithOutcome(request);
    }
}
