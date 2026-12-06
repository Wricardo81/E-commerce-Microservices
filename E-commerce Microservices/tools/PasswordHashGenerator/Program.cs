using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

const int MinPasswordLength = 16;
const int MaxPasswordLength = 1024;
const int IterationCount = 210_000;

if (Console.IsInputRedirected || Console.IsOutputRedirected)
{
    Console.Error.WriteLine(
        "An interactive terminal is required.");

    return 1;
}

Console.WriteLine("Identity V3 Password Hash Generator");
Console.WriteLine("Use a unique password for this project.");
Console.WriteLine("Never commit passwords or generated hashes.");
Console.WriteLine();

try
{
    var password = ReadPassword("Password: ");

    if (string.IsNullOrWhiteSpace(password) ||
        password.Length < MinPasswordLength)
    {
        Console.Error.WriteLine(
            "Password must contain at least 16 characters.");

        return 1;
    }

    var confirmation = ReadPassword("Confirm password: ");

    if (!string.Equals(
        password,
        confirmation,
        StringComparison.Ordinal))
    {
        Console.Error.WriteLine("Passwords do not match.");

        return 1;
    }

    var options = Options.Create(
        new PasswordHasherOptions
        {
            CompatibilityMode =
                PasswordHasherCompatibilityMode.IdentityV3,

            IterationCount = IterationCount
        });

    var hasher = new PasswordHasher<string>(options);

    const string context = "local-demo-account";

    var hash = hasher.HashPassword(context, password);

    var verification = hasher.VerifyHashedPassword(
        context,
        hash,
        password);

    if (verification != PasswordVerificationResult.Success)
    {
        Console.Error.WriteLine("Hash verification failed.");

        return 1;
    }

    Console.WriteLine();
    Console.WriteLine("Hash generated and verified.");
    Console.WriteLine("Treat the hash as sensitive configuration.");
    Console.WriteLine();
    Console.WriteLine(hash);

    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Operation cancelled.");

    return 1;
}
catch (Exception)
{
    Console.Error.WriteLine("Hash generation failed.");

    return 1;
}

static string ReadPassword(string prompt)
{
    Console.Write(prompt);

    var buffer = new StringBuilder();

    try
    {
        while (true)
        {
            var key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();

                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Escape)
            {
                Console.WriteLine();

                throw new OperationCanceledException();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                if (buffer.Length >= MaxPasswordLength)
                {
                    Console.WriteLine();

                    throw new OperationCanceledException();
                }

                buffer.Append(key.KeyChar);
            }
        }
    }
    finally
    {
        for (var i = 0; i < buffer.Length; i++)
        {
            buffer[i] = '\0';
        }

        buffer.Clear();
    }
}
