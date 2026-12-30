using static TlsMitm.WinDivertPInvoke;

namespace TlsMitm;

/// <summary>
/// Recognises version-bearing QUIC datagrams across both header families. IETF QUIC and newer GQUIC
/// normally use a long header with Header Form = 1, Fixed Bit = 1, then the four-byte Version (RFC 9000
/// §17.2). Legacy GQUIC uses Public Flags, a variable-length Connection ID, then Version. Version
/// matching is family-based: IETF v1/v2, IETF draft codepoints, and Google QUIC Q/T labels are recognised
/// without enumerating every deployed release.
/// </summary>
internal static unsafe class QuicSignature
{
    private const uint QuicV1 = 0x00000001;
    private const uint QuicV2 = 0x6b3343cf;
    private const uint LegacyGQuicMax = 0x51303435; // "Q045": Q046 and later use the long header.

    public static bool IsQuicDatagram(byte* packet, int recvLen, out ushort dstPort)
    {
        dstPort = 0;

        NativeUdpHeader* udp;
        int headerLen;
        if ((*packet >> 4) == 4)
        {
            var ip4 = (NativeIpv4Header*)packet;
            if (ip4->Protocol != 17) return false;
            headerLen = ip4->HeaderLength;
            if (recvLen < headerLen + sizeof(NativeUdpHeader)) return false;
            udp = (NativeUdpHeader*)(packet + headerLen);
        }
        else if ((*packet >> 4) == 6)
        {
            // RFC 8200 §4.1 lets §4.3's hop-by-hop sit in front of the transport, so §17.2's datagram is
            // not always at octet 40; the same walk the redirector swaps by finds it here too. Dropping a
            // packet falsifies nothing, but a chain whose own headers name addresses is one this reader
            // will not call a QUIC datagram.
            if (!Ipv6Chain.TryFind(new ReadOnlySpan<byte>(packet, recvLen), out var chain)
                || chain.Protocol != 17 || chain.AddressDependent) return false;
            headerLen = chain.Transport;
            udp = (NativeUdpHeader*)(packet + headerLen);
        }
        else return false;

        dstPort = WinDivertPInvoke.NetToHost(udp->DstPort);
        var payload = (byte*)udp + sizeof(NativeUdpHeader);
        return IsQuicPacket(payload, recvLen - headerLen - sizeof(NativeUdpHeader));
    }

    public static bool IsQuicPacket(byte* payload, int payloadLen)
    {
        if (payloadLen < 5) return false;

        // GQUIC through Q045 predates the IETF long header. Its client Initial carries PUBLIC_FLAG_VERSION
        // (0x01); bits 2-3 then encode a 0-, 1-, 4- or 8-byte Connection ID, so Version follows that CID
        // rather than sitting at one fixed offset. This covers Q039/Q042/Q043/Q044/Q045 deployments that
        // shortened the CID after negotiation, without a separate constant for every release.
        if (IsLegacyGQuicPacket(payload, payloadLen)) return true;

        // IETF QUIC and newer GQUIC put Version immediately after the Header Form byte. Header Form is
        // the version-independent discriminator; the final RFC's Fixed Bit requirement is kept for v1/v2,
        // but older draft/Google encodings are still recognised when that bit is clear. The structured
        // version value is what keeps accidental UDP matches rare.
        if ((payload[0] & 0x80) == 0) return false;
        var version = ReadUInt32BigEndian(payload + 1);
        if (version is not (QuicV1 or QuicV2)
            && !IsGoogleQuicVersion(version)
            && !IsIetfDraftVersion(version)) return false;
        return (payload[0] & 0x40) != 0 || (version != QuicV1 && version != QuicV2);
    }

    private static bool IsLegacyGQuicPacket(byte* payload, int payloadLen)
    {
        // Public Flags (1) + Connection ID (0/1/4/8) + Version (4). The two high bits must be clear in
        // this header format; requiring VERSION and rejecting RESET keeps an arbitrary UDP payload
        // containing a Q label from matching. Legacy Google labels run from Q000 through Q045; Q046 and
        // later moved to the long-header layout. T labels are long-header-only.
        var flags = payload[0];
        if ((flags & 0xC0) != 0 || (flags & 0x03) != 0x01) return false;
        var cidLength = (flags & 0x0C) switch
        {
            0x00 => 0,
            0x04 => 1,
            0x08 => 4,
            _ => 8
        };
        var versionOffset = 1 + cidLength;
        if (payloadLen < versionOffset + 4) return false;
        var version = ReadUInt32BigEndian(payload + versionOffset);
        return version <= LegacyGQuicMax && IsGoogleQuicVersion(version)
            && (byte)(version >> 24) == (byte)'Q';
    }

    private static bool IsGoogleQuicVersion(uint version)
    {
        // Google QUIC wire labels are four printable bytes matching [QT]0dd. Q names the QUIC-Crypto
        // handshake and T the QUIC+TLS handshake; examples are Q042, Q046, Q050, T050 and T051.
        var b0 = (byte)(version >> 24);
        var b1 = (byte)(version >> 16);
        var b2 = (byte)(version >> 8);
        var b3 = (byte)version;
        return (b0 is (byte)'Q' or (byte)'T') && b1 == (byte)'0'
            && IsAsciiDigit(b2) && IsAsciiDigit(b3);
    }

    private static bool IsIetfDraftVersion(uint version) =>
        // draft-ietf-quic-transport-N is encoded as 0xff000000 + N (draft-29 §15). Draft numbers in
        // deployments fit in the low byte; draft 0 and values outside 0xff000001..0xff0000ff are not
        // treated as draft QUIC merely because they start with 0xff.
        version is > 0xff000000 and <= 0xff0000ff;

    private static bool IsAsciiDigit(byte value) => value is >= (byte)'0' and <= (byte)'9';

    private static uint ReadUInt32BigEndian(byte* value) =>
        ((uint)value[0] << 24) | ((uint)value[1] << 16) | ((uint)value[2] << 8) | value[3];
}
