using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class PasswordHashPolicyTests
{
    private static byte[] CreateStructure(
        byte marker = 1,
        uint prf = 2,
        uint iterations = 210_000,
        uint saltLength = 16,
        int binaryLength = 61)
    {
        byte[] bytes = new byte[binaryLength];

        bytes[0] = marker;

        BinaryPrimitives.WriteUInt32BigEndian(
            bytes.AsSpan(1, 4), prf);

        BinaryPrimitives.WriteUInt32BigEndian(
            bytes.AsSpan(5, 4), iterations);

        BinaryPrimitives.WriteUInt32BigEndian(
            bytes.AsSpan(9, 4), saltLength);

        RandomNumberGenerator.Fill(
            bytes.AsSpan(13));

        return bytes;
    }

    private static string Encode(
        byte marker = 1,
        uint prf = 2,
        uint iterations = 210_000,
        uint saltLength = 16,
        int binaryLength = 61)
    {
        return Convert.ToBase64String(
            CreateStructure(
                marker,
                prf,
                iterations,
                saltLength,
                binaryLength));
    }

    private static string GenerateHash(
        PasswordHasherCompatibilityMode mode,
        int iterations)
    {
        var hasher = new PasswordHasher<string>(
            Options.Create(new PasswordHasherOptions
            {
                CompatibilityMode = mode,
                IterationCount = iterations
            }));

        string password = Convert.ToHexString(
            RandomNumberGenerator.GetBytes(32));

        return hasher.HashPassword(
            "synthetic-policy-test",
            password);
    }

    // Supported formats: 4 tests.

    [Fact]
    public void PolicyConstants_MatchExpectedFormat()
    {
        Assert.Equal(210_000, PasswordHashPolicy.IterationCount);
        Assert.Equal(16, PasswordHashPolicy.SaltLength);
        Assert.Equal(32, PasswordHashPolicy.SubkeyLength);
        Assert.Equal(13, PasswordHashPolicy.HeaderLength);
        Assert.Equal(61, PasswordHashPolicy.BinaryLength);
        Assert.Equal(84, PasswordHashPolicy.EncodedLength);
    }

    [Fact]
    public void ValidSyntheticStructure_IsAccepted()
    {
        Assert.True(
            PasswordHashPolicy.IsSupported(Encode()));
    }

    [Fact]
    public void RealIdentityV3SyntheticHash_IsAccepted()
    {
        string hash = GenerateHash(
            PasswordHasherCompatibilityMode.IdentityV3,
            210_000);

        Assert.True(
            PasswordHashPolicy.IsSupported(hash));
    }

    [Fact]
    public void RealIdentityV2SyntheticHash_IsRejected()
    {
        string hash = GenerateHash(
            PasswordHasherCompatibilityMode.IdentityV2,
            210_000);

        Assert.False(
            PasswordHashPolicy.IsSupported(hash));
    }

    // Invalid inputs and Base64: 8 tests.

    [Fact]
    public void NullHash_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(null));
    }

    [Fact]
    public void EmptyHash_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(string.Empty));
    }

    [Fact]
    public void WhitespaceOnlyHash_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                new string(' ', 84)));
    }

    [Fact]
    public void ShortEncodedHash_IsRejected()
    {
        string hash = Encode();

        Assert.False(
            PasswordHashPolicy.IsSupported(hash[..^1]));
    }

    [Fact]
    public void OversizedEncodedHash_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                new string('A', 4096)));
    }

    [Fact]
    public void InvalidBase64Character_IsRejected()
    {
        string hash = Encode();

        Assert.False(
            PasswordHashPolicy.IsSupported(
                "!" + hash[1..]));
    }

    [Fact]
    public void HashWithOuterWhitespace_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                " " + Encode() + " "));
    }

    [Fact]
    public void NonCanonicalBase64PaddingBits_IsRejected()
    {
        string canonical = Encode();

        const string alphabet =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        char[] characters = canonical.ToCharArray();

        int position = characters.Length - 3;

        int index = alphabet.IndexOf(
            characters[position]);

        Assert.True(index >= 0);
        Assert.Equal(0, index & 15);

        characters[position] =
            alphabet[index | 1];

        string nonCanonical =
            new string(characters);

        Assert.NotEqual(
            canonical,
            nonCanonical);

        Assert.False(
            PasswordHashPolicy.IsSupported(
                nonCanonical));
    }

    // Format markers and PRF: 5 tests.

    [Fact]
    public void LegacyMarkerInV3Structure_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(marker: 0)));
    }

    [Fact]
    public void UnknownFormatMarker_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(marker: 255)));
    }

    [Fact]
    public void HmacSha1Identifier_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(prf: 0)));
    }

    [Fact]
    public void HmacSha256Identifier_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(prf: 1)));
    }

    [Fact]
    public void UnknownPrfIdentifier_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(prf: uint.MaxValue)));
    }

    // Iteration boundaries: 6 tests.
    // Header mutations do not execute PBKDF2.

    [Fact]
    public void ZeroIterations_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: 0)));
    }

    [Fact]
    public void LegacyIterationCount_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: 100_000)));
    }

    [Fact]
    public void OneIterationBelowPolicy_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: 209_999)));
    }

    [Fact]
    public void OneIterationAbovePolicy_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: 210_001)));
    }

    [Fact]
    public void HigherIterationCount_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: 220_000)));
    }

    [Fact]
    public void MaximumUnsignedIterationCount_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(iterations: uint.MaxValue)));
    }

    // Salt and binary dimensions: 5 tests.

    [Fact]
    public void ZeroSaltLength_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(saltLength: 0)));
    }

    [Fact]
    public void ShortSaltLength_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(saltLength: 15)));
    }

    [Fact]
    public void LongSaltLength_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(saltLength: 17)));
    }

    [Fact]
    public void MaximumUnsignedSaltLength_IsRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(saltLength: uint.MaxValue)));
    }

    [Fact]
    public void IncorrectBinaryLengths_AreRejected()
    {
        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(binaryLength: 60)));

        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(binaryLength: 62)));

        Assert.False(
            PasswordHashPolicy.IsSupported(
                Encode(binaryLength: 63)));
    }
}
