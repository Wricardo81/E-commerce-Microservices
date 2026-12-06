# Password Hash Generator

Interactive .NET 10 utility for the single-account demonstration authentication policy.

From this directory:

```powershell
dotnet run --project PasswordHashGenerator.csproj --configuration Release
```

Enter and confirm a private password (16–1,024 characters) in an interactive terminal. Input is masked. The utility generates and verifies an Identity V3 hash using PBKDF2-HMAC-SHA512, 210,000 iterations, a 16-byte salt and 32-byte subkey. Binary length is 61 bytes; canonical Base64 length is 84 characters.

Store the result privately as `AUTH_PASSWORD_HASH` for Compose or `Auth__PasswordHash` for SalesService. Configure the authorized email separately. Login remains disabled by default. See the [technical guide](../../README.md).

Do not pass passwords as arguments, commit hashes, record terminal output or reuse production passwords. The utility does not issue JWTs or access databases and is not a production identity management system.
