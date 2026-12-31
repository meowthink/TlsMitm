using System.Buffers.Binary;

namespace TlsMitm;

internal enum UdpParseStatus
{
    Ok,
    NotUdp,
    Fragment,
    Malformed
}

/// <summary>
/// The one IPv4/IPv6 walk the UDP plane reads its transport header through. IPv4 options and
/// the RFC 8200 extension chain are skipped; a fragmented datagram is reported as Fragment and never
/// interpreted as a complete UDP payload (RFC 791 §3.2, RFC 8200 §4.5). The QUIC reader will share this
/// walk once the blocker moves onto the UDP plane, so the two families and both protocols cannot disagree.
/// </summary>
internal static class UdpPacketParser
{
    public const int UdpHeaderLength = 8;

    public static UdpParseStatus Parse(ReadOnlySpan<byte> packet, out UdpPacket udp)
    {
        udp = default;
        if (packet.Length == 0) return UdpParseStatus.Malformed;
        return (packet[0] >> 4) switch
        {
            4 => ParseV4(packet, out udp),
            6 => ParseV6(packet, out udp),
            _ => UdpParseStatus.Malformed
        };
    }

    private static UdpParseStatus ParseV4(ReadOnlySpan<byte> packet, out UdpPacket udp)
    {
        udp = default;
        if (packet.Length < 20) return UdpParseStatus.Malformed;
        var ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > packet.Length) return UdpParseStatus.Malformed;
        if (packet[9] != 17) return UdpParseStatus.NotUdp;

        var totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        if (totalLength < ihl || totalLength > packet.Length) return UdpParseStatus.Malformed;

        // Bit 0x2000 is MF, the low 13 bits are the offset in eight-octet units (RFC 791 §3.1).
        // Either one means the UDP header cannot describe the whole datagram here.
        var flagsAndOffset = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if ((flagsAndOffset & 0x3FFF) != 0) return UdpParseStatus.Fragment;
        if (totalLength < ihl + UdpHeaderLength) return UdpParseStatus.Malformed;

        var transport = ihl;
        if (!TryReadUdpHeader(packet, transport, totalLength, out var srcPort, out var dstPort,
                out var udpLength)) return UdpParseStatus.Malformed;

        udp = MakePacket(packet, UdpAddress.FromV4(BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(12, 4))),
            UdpAddress.FromV4(BinaryPrimitives.ReadUInt32LittleEndian(packet.Slice(16, 4))),
            srcPort, dstPort, transport, udpLength, totalLength);
        return UdpParseStatus.Ok;
    }

    private static UdpParseStatus ParseV6(ReadOnlySpan<byte> packet, out UdpPacket udp)
    {
        udp = default;
        if (packet.Length < Ipv6Chain.HeaderLength) return UdpParseStatus.Malformed;
        var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        // RFC 8200 §3: zero here is a jumbogram unless it is the (also illegal here) zero-length
        // payload. Jumbograms are not supported by this plane and are not guessed at.
        if (payloadLength == 0) return UdpParseStatus.Malformed;
        var end = Ipv6Chain.HeaderLength + payloadLength;
        if (end > packet.Length) return UdpParseStatus.Malformed;
        var datagram = packet.Slice(0, end);

        if (!Ipv6Chain.TryFind(datagram, out var chain))
        {
            return HasFragmentHeader(datagram) ? UdpParseStatus.Fragment : UdpParseStatus.Malformed;
        }
        if (chain.Protocol != 17) return UdpParseStatus.NotUdp;
        if (chain.AddressDependent) return UdpParseStatus.Malformed;

        var transport = chain.Transport;
        if (!TryReadUdpHeader(packet, transport, chain.DatagramEnd, out var srcPort, out var dstPort,
                out var udpLength)) return UdpParseStatus.Malformed;

        var src = packet.Slice(8, 16);
        var dst = packet.Slice(24, 16);
        udp = MakePacket(packet,
            UdpAddress.FromV6(BitConverter.ToUInt64(src.Slice(0, 8)), BitConverter.ToUInt64(src.Slice(8, 8))),
            UdpAddress.FromV6(BitConverter.ToUInt64(dst.Slice(0, 8)), BitConverter.ToUInt64(dst.Slice(8, 8))),
            srcPort, dstPort, transport, udpLength, end);
        return UdpParseStatus.Ok;
    }

    private static bool TryReadUdpHeader(ReadOnlySpan<byte> packet, int transport, int datagramEnd,
        out ushort srcPort, out ushort dstPort, out int udpLength)
    {
        srcPort = 0;
        dstPort = 0;
        udpLength = 0;
        if (transport + UdpHeaderLength > datagramEnd || transport + UdpHeaderLength > packet.Length)
            return false;
        srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(transport, 2));
        dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(transport + 2, 2));
        udpLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(transport + 4, 2));
        // RFC 768: the length covers header and data, and both zero and a value past the IP datagram
        // are invalid. It is normally not a jumbogram because IPv6 has its own length.
        return udpLength >= UdpHeaderLength && transport + udpLength <= datagramEnd;
    }

    private static UdpPacket MakePacket(ReadOnlySpan<byte> packet, UdpAddress source, UdpAddress destination,
        ushort srcPort, ushort dstPort, int transport, int udpLength, int datagramLength)
    {
        var checksum = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(transport + 6, 2));
        UdpChecksumState state;
        if (checksum == 0)
            state = source.V6 ? UdpChecksumState.Invalid : UdpChecksumState.Missing;
        else
            state = ChecksumMatches(packet, source, destination, transport, udpLength) ? UdpChecksumState.Valid
                : UdpChecksumState.Invalid;

        return new UdpPacket
        {
            Source = source,
            Destination = destination,
            SourcePort = srcPort,
            DestinationPort = dstPort,
            TransportOffset = transport,
            PayloadOffset = transport + UdpHeaderLength,
            PayloadLength = udpLength - UdpHeaderLength,
            DatagramLength = datagramLength,
            Checksum = state
        };
    }

    /// <summary>
    /// RFC 768 / RFC 8200 §8.1 pseudo-header plus UDP header and payload. The checksum field itself is part
    /// of the sum, so a valid sum folds to 0xFFFF. Returns false for an invalid checksum; a zero IPv4
    /// checksum was already reported as Missing before this is called.
    /// </summary>
    private static bool ChecksumMatches(ReadOnlySpan<byte> packet, UdpAddress source, UdpAddress destination,
        int transport, int udpLength)
    {
        ulong sum = 0;
        if (source.V6)
        {
            sum += SumWords(packet.Slice(8, 16));
            sum += SumWords(packet.Slice(24, 16));
            sum += (uint)(udpLength >> 16);
            sum += (uint)(udpLength & 0xFFFF);
            sum += 17;
        }
        else
        {
            sum += SumWords(packet.Slice(12, 8));
            sum += 17;
            sum += (uint)udpLength;
        }
        sum += SumWords(packet.Slice(transport, udpLength));
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return sum == 0xFFFF;
    }

    private static uint SumWords(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        var i = 0;
        for (; i + 1 < data.Length; i += 2)
            sum += (uint)((data[i] << 8) | data[i + 1]);
        if (i < data.Length) sum += (uint)(data[i] << 8);
        return sum;
    }

    /// <summary>
    /// Ipv6Chain.TryFind refuses a fragment header because the transport header behind it is not all
    /// there. The walk here exists only to tell that expected refusal apart from a malformed chain:
    /// it follows the same RFC 8200 length rules and returns true as soon as header 44 appears.
    /// </summary>
    private static bool HasFragmentHeader(ReadOnlySpan<byte> datagram)
    {
        var next = datagram[6];
        var offset = Ipv6Chain.HeaderLength;
        for (var hops = 0; hops <= 8; hops++)
        {
            if (next == 44) return true;
            if (next is 6 or 17 or 59) return false;
            if (offset + 2 > datagram.Length) return false;
            var following = datagram[offset];
            var length = next switch
            {
                0 or 43 or 60 => (datagram[offset + 1] + 1) * 8,
                51 => (datagram[offset + 1] + 2) * 4,
                _ => -1
            };
            if (length < 8 || offset + length > datagram.Length) return false;
            offset += length;
            next = following;
        }
        return false;
    }
}
