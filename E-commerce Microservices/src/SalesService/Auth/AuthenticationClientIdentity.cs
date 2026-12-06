using System;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;

namespace SalesService.Auth;

/// <summary>
/// Produces normalized network identities for authentication
/// rate limiting without parsing untrusted forwarding headers.
/// </summary>
public static class AuthenticationClientIdentity
{
    public const string UnknownPartition = "ip:unknown";

    public const int IPv6PrefixLength = 64;

    public static string FromHttpContext(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        return FromAddress(
            context.Connection.RemoteIpAddress);
    }

    public static string FromAddress(IPAddress? address)
    {
        if (address is null)
        {
            return UnknownPartition;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (address.Equals(IPAddress.Any) ||
                address.Equals(IPAddress.Broadcast))
            {
                return UnknownPartition;
            }

            byte[] bytes = address.GetAddressBytes();

            if (bytes[0] >= 224)
            {
                return UnknownPartition;
            }

            return $"ipv4:{address}";
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] bytes = address.GetAddressBytes();

            var normalizedAddress = new IPAddress(bytes);

            if (normalizedAddress.Equals(IPAddress.IPv6Any) ||
                address.IsIPv6Multicast)
            {
                return UnknownPartition;
            }

            if (IPAddress.IsLoopback(normalizedAddress))
            {
                return "ipv6:loopback";
            }

            Array.Clear(
                bytes,
                IPv6PrefixLength / 8,
                bytes.Length - IPv6PrefixLength / 8);

            var network = new IPAddress(bytes);

            return $"ipv6:{network}/{IPv6PrefixLength}";
        }

        return UnknownPartition;
    }
}
