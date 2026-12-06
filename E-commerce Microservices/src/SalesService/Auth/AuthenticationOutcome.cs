namespace SalesService.Auth;

/// <summary>
/// Represents the outcome of credential authentication.
/// The default value deliberately denies authentication.
/// </summary>
public enum AuthenticationOutcome
{
    /// <summary>
    /// Authentication is unavailable because its configuration
    /// is missing or unsupported.
    /// </summary>
    Unavailable = 0,

    /// <summary>
    /// The supplied credentials were rejected.
    /// </summary>
    InvalidCredentials = 1,

    /// <summary>
    /// The supplied credentials were successfully verified.
    /// This outcome does not represent token issuance.
    /// </summary>
    Authenticated = 2,

    /// <summary>
    /// Authentication could not proceed because all
    /// concurrent password validation permits were occupied.
    /// No password verification was performed.
    /// </summary>
    Saturated = 3
}
