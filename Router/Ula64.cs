using System.Net;
using System.Net.Sockets;

namespace Router;

// A locally assigned /64 for the LAN. RFC 4193 §3.2 gives fd00::/8 to local assignment; keeping the
// prefix independent of DHCPv6-PD means a delegation's expiry cannot take the LAN's address away.
public sealed class Ula64
{
    public const int Length = 64;
    public const uint LifetimeSeconds = 1800;

    private Ula64(IPAddress prefix)
    {
        Prefix = prefix;
        var bytes = (byte[])prefix.GetAddressBytes();
        bytes[15] |= 1;
        Address = new IPAddress(bytes);
    }

    public IPAddress Prefix { get; }
    public IPAddress Address { get; }
    public Dhcp6Prefix PrefixInformation => new(Length, Prefix.GetAddressBytes());

    public static Ula64? Parse(string? text)
    {
        if (text is null || !text.EndsWith("/64", StringComparison.Ordinal) ||
            !IPAddress.TryParse(text[..^3], out var prefix) ||
            prefix.AddressFamily != AddressFamily.InterNetworkV6 || prefix.ScopeId != 0)
            return null;

        var bytes = prefix.GetAddressBytes();
        if (bytes[0] != 0xFD || bytes.AsSpan(8, 8).IndexOfAnyExcept((byte)0) >= 0)
            return null;
        return new Ula64(prefix);
    }

    // RFC 4861 §6.2.1 permits a fixed Valid Lifetime; three MaxRtrAdvIntervals is the same 1800 s used
    // for the default router and RFC 8106 §5.1's resolver, so one missed advertisement expires none early.
    public RaAdvertisement Advertisement(byte[] linkLayer, uint mtu, IReadOnlyList<byte[]> recursiveDns,
        Pref64Config? pref64) => new()
    {
        LinkLayerAddress = linkLayer,
        Prefix = PrefixInformation,
        PreferredLifetime = LifetimeSeconds,
        ValidLifetime = LifetimeSeconds,
        Mtu = mtu,
        RouterLifetime = LifetimeSeconds,
        RecursiveDns = recursiveDns,
        DnsLifetime = LifetimeSeconds,
        Pref64 = pref64 is { } advertised ? new Pref64Advertisement(advertised, LifetimeSeconds) : null,
    };

    public override string ToString() => $"{Prefix}/{Length}";
}
