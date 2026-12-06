using System.Buffers.Binary;
using System.Security.Cryptography;

namespace SalesService.Auth;

/// <summary>
/// Defines the supported password hash format for the local
/// demonstration account. This policy validates structure only;
/// password verification remains the responsibility of PasswordHasher.
/// </summary>
public static class PasswordHashPolicy
{
    public const int IterationCount = 210_000;

    public const int SaltLength = 16;

    public const int SubkeyLength = 32;

    public const int HeaderLength = 13;

    public const int BinaryLength =
        HeaderLength + SaltLength + SubkeyLength;

    public const int EncodedLength =
        ((BinaryLength + 2) / 3) * 4;

    private const byte IdentityV3Marker = 0x01;

    private const uint HmacSha512Identifier = 2;

    /// <summary>
    /// Returns whether the supplied hash matches the supported
    /// Identity V3 format without performing password derivation.
    /// </summary>
    public static bool IsSupported(string? encodedHash)
    {
        if (encodedHash is null ||
            encodedHash.Length != EncodedLength)
        {
            return false;
        }

        Span<byte> decoded = stackalloc byte[BinaryLength];

        try
        {
            if (!Convert.TryFromBase64String(
                    encodedHash,
                    decoded,
                    out int bytesWritten) ||
                bytesWritten != BinaryLength)
            {
                return false;
            }

            if (!string.Equals(
                    Convert.ToBase64String(decoded),
                    encodedHash,
                    StringComparison.Ordinal))
            {
                return false;
            }

            if (decoded[0] != IdentityV3Marker)
            {
                return false;
            }

            uint prf = BinaryPrimitives.ReadUInt32BigEndian(
                decoded.Slice(1, 4));

            if (prf != HmacSha512Identifier)
            {
                return false;
            }

            uint iterations = BinaryPrimitives.ReadUInt32BigEndian(
                decoded.Slice(5, 4));

            if (iterations != IterationCount)
            {
                return false;
            }

            uint saltLength = BinaryPrimitives.ReadUInt32BigEndian(
                decoded.Slice(9, 4));

            if (saltLength != SaltLength)
            {
                return false;
            }

            int subkeyLength =
                bytesWritten - HeaderLength - (int)saltLength;

            return subkeyLength == SubkeyLength;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decoded);
        }
    }
}
