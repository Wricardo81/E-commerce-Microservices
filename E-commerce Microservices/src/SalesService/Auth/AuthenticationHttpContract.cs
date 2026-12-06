using Microsoft.AspNetCore.Http;

namespace SalesService.Auth;

/// <summary>
/// Keeps authentication responses unavailable while token issuance
/// is disabled during security hardening.
/// </summary>
public static class AuthenticationHttpContract
{
    /// <summary>
    /// Returns the same unavailable status for every internal outcome,
    /// including unknown values.
    /// </summary>
    public static int GetStatusCode(AuthenticationOutcome outcome)
    {
        return StatusCodes.Status503ServiceUnavailable;
    }
}
