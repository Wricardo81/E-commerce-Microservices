namespace SalesService.Auth;

public sealed record LoginRequest(
    string? Email,
    string? Password
);
