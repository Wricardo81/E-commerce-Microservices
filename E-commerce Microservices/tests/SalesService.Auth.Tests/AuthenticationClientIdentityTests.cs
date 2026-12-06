using System;
using System.Net;
using Microsoft.AspNetCore.Http;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationClientIdentityTests
{
    private static string Resolve(string address)
    {
        return AuthenticationClientIdentity.FromAddress(
            IPAddress.Parse(address));
    }

    private static DefaultHttpContext CreateContext(
        string? address)
    {
        var context = new DefaultHttpContext();

        context.Connection.RemoteIpAddress =
            address is null
                ? null
                : IPAddress.Parse(address);

        return context;
    }

    [Fact]
    public void AuthIp_NullAddressUsesUnknownPartition()
    {
        Assert.Equal(
            "ip:unknown",
            AuthenticationClientIdentity.FromAddress(null));
    }

    [Fact]
    public void AuthIp_IPv4AnyUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("0.0.0.0"));
    }

    [Fact]
    public void AuthIp_IPv4BroadcastUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("255.255.255.255"));
    }

    [Fact]
    public void AuthIp_IPv4MulticastUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("224.0.0.1"));
    }

    [Fact]
    public void AuthIp_IPv4ReservedRangeUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("240.0.0.1"));
    }

    [Fact]
    public void AuthIp_IPv6AnyUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("::"));
    }

    [Fact]
    public void AuthIp_IPv6MulticastUsesUnknownPartition()
    {
        Assert.Equal("ip:unknown", Resolve("ff02::1"));
    }

    [Fact]
    public void AuthIp_IPv4UsesCanonicalIdentity()
    {
        Assert.Equal(
            "ipv4:192.0.2.10",
            Resolve("192.0.2.10"));
    }

    [Fact]
    public void AuthIp_PrivateIPv4UsesCanonicalIdentity()
    {
        Assert.Equal(
            "ipv4:10.0.0.20",
            Resolve("10.0.0.20"));
    }

    [Fact]
    public void AuthIp_IPv4LoopbackUsesCanonicalIdentity()
    {
        Assert.Equal(
            "ipv4:127.0.0.1",
            Resolve("127.0.0.1"));
    }

    [Fact]
    public void AuthIp_MappedIPv4MatchesNativeIPv4()
    {
        Assert.Equal(
            Resolve("192.0.2.10"),
            Resolve("::ffff:192.0.2.10"));
    }

    [Fact]
    public void AuthIp_MappedAnyUsesUnknownPartition()
    {
        Assert.Equal(
            "ip:unknown",
            Resolve("::ffff:0.0.0.0"));
    }

    [Fact]
    public void AuthIp_MappedBroadcastUsesUnknownPartition()
    {
        Assert.Equal(
            "ip:unknown",
            Resolve("::ffff:255.255.255.255"));
    }

    [Fact]
    public void AuthIp_MappedMulticastUsesUnknownPartition()
    {
        Assert.Equal(
            "ip:unknown",
            Resolve("::ffff:224.0.0.1"));
    }

    [Fact]
    public void AuthIp_DifferentIPv4AddressesRemainDistinct()
    {
        Assert.NotEqual(
            Resolve("192.0.2.10"),
            Resolve("192.0.2.11"));
    }

    [Fact]
    public void AuthIp_IPv6UsesCanonical64BitPrefix()
    {
        Assert.Equal(
            "ipv6:2001:db8:1:2::/64",
            Resolve("2001:db8:1:2:abcd:1234:5678:9abc"));
    }

    [Fact]
    public void AuthIp_IPv6SamePrefixSharesIdentity()
    {
        Assert.Equal(
            Resolve("2001:db8:1:2::10"),
            Resolve("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    }

    [Fact]
    public void AuthIp_IPv6DifferentPrefixesRemainDistinct()
    {
        Assert.NotEqual(
            Resolve("2001:db8:1:2::10"),
            Resolve("2001:db8:1:3::10"));
    }

    [Fact]
    public void AuthIp_IPv6LoopbackHasDedicatedIdentity()
    {
        Assert.Equal("ipv6:loopback", Resolve("::1"));
    }

    [Fact]
    public void AuthIp_IPv6ScopeDoesNotChangeIdentity()
    {
        var first = IPAddress.Parse("fe80::1234%2");
        var second = IPAddress.Parse("fe80::1234%3");

        Assert.Equal(
            AuthenticationClientIdentity.FromAddress(first),
            AuthenticationClientIdentity.FromAddress(second));
    }

    [Fact]
    public void AuthIp_LinkLocalIPv6UsesNetworkPrefix()
    {
        Assert.Equal(
            "ipv6:fe80::/64",
            Resolve("fe80::1234%2"));
    }

    [Fact]
    public void AuthIp_NullHttpContextIsRejected()
    {
        Assert.Throws<ArgumentNullException>(() =>
            AuthenticationClientIdentity.FromHttpContext(null!));
    }

    [Fact]
    public void AuthIp_HttpContextUsesConnectionAddress()
    {
        var context = CreateContext("192.0.2.10");

        Assert.Equal(
            "ipv4:192.0.2.10",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_HttpContextWithoutAddressUsesUnknown()
    {
        var context = CreateContext(null);

        Assert.Equal(
            "ip:unknown",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_XForwardedForDoesNotOverrideConnection()
    {
        var context = CreateContext("192.0.2.10");

        context.Request.Headers["X-Forwarded-For"] =
            "198.51.100.20";

        Assert.Equal(
            "ipv4:192.0.2.10",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_XRealIpDoesNotOverrideConnection()
    {
        var context = CreateContext("192.0.2.10");

        context.Request.Headers["X-Real-IP"] =
            "198.51.100.20";

        Assert.Equal(
            "ipv4:192.0.2.10",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_ForwardedDoesNotOverrideConnection()
    {
        var context = CreateContext("192.0.2.10");

        context.Request.Headers["Forwarded"] =
            "for=198.51.100.20";

        Assert.Equal(
            "ipv4:192.0.2.10",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_HeadersCannotReplaceMissingConnection()
    {
        var context = CreateContext(null);

        context.Request.Headers["X-Forwarded-For"] =
            "198.51.100.20, 203.0.113.30";

        context.Request.Headers["X-Real-IP"] =
            "198.51.100.20";

        context.Request.Headers["Forwarded"] =
            "for=203.0.113.30";

        Assert.Equal(
            "ip:unknown",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_HttpContextNormalizesMappedIPv4()
    {
        var context = CreateContext("::ffff:192.0.2.10");

        Assert.Equal(
            "ipv4:192.0.2.10",
            AuthenticationClientIdentity.FromHttpContext(context));
    }

    [Fact]
    public void AuthIp_HttpContextNormalizesIPv6Prefix()
    {
        var context = CreateContext("2001:db8:1:2::abcd");

        Assert.Equal(
            "ipv6:2001:db8:1:2::/64",
            AuthenticationClientIdentity.FromHttpContext(context));
    }
}
