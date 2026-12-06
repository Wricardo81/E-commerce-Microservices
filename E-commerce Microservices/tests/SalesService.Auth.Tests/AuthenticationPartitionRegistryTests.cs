using System.Net;
using SalesService.Auth;
using Xunit;

namespace SalesService.Auth.Tests;

public sealed class AuthenticationPartitionRegistryTests
{
    private static IPAddress AddressFor(int index)
    {
        return new IPAddress(new byte[]
        {
            10,
            42,
            (byte)(index / 256),
            (byte)(index % 256)
        });
    }

    private static void Fill(
        AuthenticationPartitionRegistry registry,
        int count)
    {
        for (int index = 0; index < count; index++)
        {
            registry.ResolvePartition(AddressFor(index));
        }
    }

    [Fact]
    public void AuthPartition_InitialCountIsZero()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_CapacityIs1024()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Assert.Equal(1024, registry.Capacity);
    }

    [Fact]
    public void AuthPartition_CapacityMatchesCentralPolicy()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Assert.Equal(
            AuthenticationRateLimitPolicy.MaxTrackedIpPartitions,
            registry.Capacity);
    }

    [Fact]
    public void AuthPartition_OverflowKeyIsStable()
    {
        Assert.Equal(
            "ip:overflow",
            AuthenticationPartitionRegistry.OverflowPartition);
    }

    [Fact]
    public void AuthPartition_ReservedKeysAreDistinct()
    {
        Assert.NotEqual(
            AuthenticationClientIdentity.UnknownPartition,
            AuthenticationPartitionRegistry.OverflowPartition);
    }

    [Fact]
    public void AuthPartition_FirstIpv4CreatesIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string result = registry.ResolvePartition(
            IPAddress.Parse("192.0.2.10"));

        Assert.Equal("ipv4:192.0.2.10", result);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_RepeatedIpv4ReusesIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        var address = IPAddress.Parse("192.0.2.20");

        string first = registry.ResolvePartition(address);
        string second = registry.ResolvePartition(address);

        Assert.Equal(first, second);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_DistinctIpv4CreatesDistinctIdentities()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string first = registry.ResolvePartition(
            IPAddress.Parse("192.0.2.21"));

        string second = registry.ResolvePartition(
            IPAddress.Parse("192.0.2.22"));

        Assert.NotEqual(first, second);
        Assert.Equal(2, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_MappedIpv4ReusesNativeIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        var address = IPAddress.Parse("192.0.2.30");

        string native = registry.ResolvePartition(address);

        string mapped = registry.ResolvePartition(
            address.MapToIPv6());

        Assert.Equal(native, mapped);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_MappedIpv4FirstReusesNativeIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        var address = IPAddress.Parse("192.0.2.31");

        string mapped = registry.ResolvePartition(
            address.MapToIPv6());

        string native = registry.ResolvePartition(address);

        Assert.Equal(mapped, native);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_Ipv6SamePrefixReusesIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string first = registry.ResolvePartition(
            IPAddress.Parse("2001:db8:1:2::10"));

        string second = registry.ResolvePartition(
            IPAddress.Parse("2001:db8:1:2::20"));

        Assert.Equal(first, second);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_Ipv6DistinctPrefixesAreSeparate()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string first = registry.ResolvePartition(
            IPAddress.Parse("2001:db8:1:2::10"));

        string second = registry.ResolvePartition(
            IPAddress.Parse("2001:db8:1:3::10"));

        Assert.NotEqual(first, second);
        Assert.Equal(2, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_Ipv6ScopeDoesNotCreateNewIdentity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string first = registry.ResolvePartition(
            IPAddress.Parse("fe80::1234%1"));

        string second = registry.ResolvePartition(
            IPAddress.Parse("fe80::1234%2"));

        Assert.Equal(first, second);
        Assert.Equal(1, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_NullUsesUnknownPartition()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string result = registry.ResolvePartition(null);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            result);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_Ipv4AnyUsesUnknownPartition()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string result = registry.ResolvePartition(
            IPAddress.Any);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            result);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_Ipv6AnyUsesUnknownPartition()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string result = registry.ResolvePartition(
            IPAddress.IPv6Any);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            result);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_BroadcastUsesUnknownPartition()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string result = registry.ResolvePartition(
            IPAddress.Broadcast);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            result);

        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_MulticastDoesNotConsumeCapacity()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        string ipv4 = registry.ResolvePartition(
            IPAddress.Parse("224.0.0.1"));

        string ipv6 = registry.ResolvePartition(
            IPAddress.Parse("ff02::1"));

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            ipv4);

        Assert.Equal(ipv4, ipv6);
        Assert.Equal(0, registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_HalfCapacityIsAccepted()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity / 2);

        Assert.Equal(
            registry.Capacity / 2,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_CapacityMinusOneIsAccepted()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity - 1);

        Assert.Equal(
            registry.Capacity - 1,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_LastAvailableSlotIsAccepted()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity - 1);

        var address = AddressFor(registry.Capacity - 1);

        string result = registry.ResolvePartition(address);

        Assert.Equal(
            AuthenticationClientIdentity.FromAddress(address),
            result);

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_ExactCapacityIsSupported()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_FirstExcessIdentityUsesOverflow()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        string result = registry.ResolvePartition(
            AddressFor(registry.Capacity));

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            result);
    }

    [Fact]
    public void AuthPartition_ExcessIdentityDoesNotIncreaseCount()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        registry.ResolvePartition(
            AddressFor(registry.Capacity));

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_ManyExcessIdentitiesRemainBounded()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        for (int index = registry.Capacity;
            index < registry.Capacity + 2048;
            index++)
        {
            string result = registry.ResolvePartition(
                AddressFor(index));

            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                result);
        }

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_KnownIdentitySurvivesSaturation()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        var address = AddressFor(0);

        string original = registry.ResolvePartition(address);

        Fill(registry, registry.Capacity);

        string result = registry.ResolvePartition(address);

        Assert.Equal(original, result);
        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_UnknownRemainsReservedWhenFull()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        string result = registry.ResolvePartition(null);

        Assert.Equal(
            AuthenticationClientIdentity.UnknownPartition,
            result);

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_OverflowIdentitiesShareOneKey()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        string first = registry.ResolvePartition(
            AddressFor(registry.Capacity));

        string second = registry.ResolvePartition(
            AddressFor(registry.Capacity + 1));

        Assert.Equal(first, second);

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            first);
    }

    [Fact]
    public void AuthPartition_RepeatedOverflowDoesNotAllocateSlot()
    {
        var registry = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(registry, registry.Capacity);

        var address = AddressFor(registry.Capacity);

        for (int index = 0; index < 100; index++)
        {
            Assert.Equal(
                AuthenticationPartitionRegistry.OverflowPartition,
                registry.ResolvePartition(address));
        }

        Assert.Equal(
            registry.Capacity,
            registry.TrackedCount);
    }

    [Fact]
    public void AuthPartition_RegistryInstancesAreIndependent()
    {
        var first = new AuthenticationPartitionRegistry(new ManualTimeProvider());
        var second = new AuthenticationPartitionRegistry(new ManualTimeProvider());

        Fill(first, first.Capacity);

        var address = AddressFor(first.Capacity);

        Assert.Equal(
            AuthenticationPartitionRegistry.OverflowPartition,
            first.ResolvePartition(address));

        Assert.Equal(
            AuthenticationClientIdentity.FromAddress(address),
            second.ResolvePartition(address));

        Assert.Equal(first.Capacity, first.TrackedCount);
        Assert.Equal(1, second.TrackedCount);
    }
}
