using System.Net;

namespace TlsMitm;

/// <summary>
/// One IP endpoint in the two-ulong shape FlowKey already uses: v4 keeps its host-order 32-bit value in
/// Hi, v6 keeps the same little-endian halves PacketRewrite.ReadV6 returns. Keeping the convention means
/// a UDP key can later be compared with a TCP key without converting through IPAddress.
/// </summary>
internal readonly record struct UdpAddress(bool V6, ulong Hi, ulong Lo)
{
    public static UdpAddress FromV4(uint value) => new(false, value, 0);
    public static UdpAddress FromV6(ulong hi, ulong lo) => new(true, hi, lo);

    public bool IsWildcard => Hi == 0 && Lo == 0;

    public IPAddress ToIPAddress()
    {
        if (!V6) return new IPAddress(BitConverter.GetBytes(unchecked((uint)Hi)));
        var bytes = new byte[16];
        BitConverter.TryWriteBytes(bytes.AsSpan(0, 8), Hi);
        BitConverter.TryWriteBytes(bytes.AsSpan(8, 8), Lo);
        return new IPAddress(bytes);
    }

    /// <summary>The AF_INET6 form Windows also lists for a dual-stack socket (::ffff:a.b.c.d).</summary>
    public UdpAddress AsV4Mapped()
    {
        if (V6) return this;
        Span<byte> bytes = stackalloc byte[16];
        bytes[10] = 0xFF;
        bytes[11] = 0xFF;
        BitConverter.TryWriteBytes(bytes.Slice(12, 4), unchecked((uint)Hi));
        return new UdpAddress(true,
            BitConverter.ToUInt64(bytes.Slice(0, 8)),
            BitConverter.ToUInt64(bytes.Slice(8, 8)));
    }
}

internal enum UdpChecksumState
{
    Missing,
    Valid,
    Invalid
}

/// <summary>
/// A structurally parsed UDP datagram. All offsets refer to the original IP packet handed to the parser;
/// payload bytes are not copied. The checksum is reported separately because a capture leg may see a
/// packet before NIC offload has completed it, and that must not turn into a policy drop.
/// </summary>
internal readonly struct UdpPacket
{
    public required UdpAddress Source { get; init; }
    public required UdpAddress Destination { get; init; }
    public required ushort SourcePort { get; init; }
    public required ushort DestinationPort { get; init; }
    public required int TransportOffset { get; init; }
    public required int PayloadOffset { get; init; }
    public required int PayloadLength { get; init; }
    public required int DatagramLength { get; init; }
    public required UdpChecksumState Checksum { get; init; }
}
