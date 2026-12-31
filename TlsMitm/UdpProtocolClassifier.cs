using System.Buffers.Binary;

namespace TlsMitm;

/// <summary>
/// The RFC 7983 first-octet demultiplexer, with one deliberate exception above it: a version-bearing
/// QUIC long header is recognised first and keeps its version family. A native flow can carry STUN, then
/// DTLS, then SRTP on the same allocation, so the flags are cumulative on UdpFlowState rather than one
/// exclusive protocol.
/// </summary>
[Flags]
internal enum UdpProtocol : byte
{
    Unknown = 0,
    Stun = 1 << 0,
    Zrtp = 1 << 1,
    Dtls = 1 << 2,
    TurnChannelData = 1 << 3,
    Rtp = 1 << 4,
    Rtcp = 1 << 5,
    Quic = 1 << 6
}

internal readonly record struct UdpClassification
{
    public UdpProtocol Protocol { get; init; }
    public QuicVersionFamily QuicFamily { get; init; }
    public uint QuicVersion { get; init; }
    public bool QuicLongHeader { get; init; }
    public bool IsQuic => Protocol == UdpProtocol.Quic;
}

internal static class UdpProtocolClassifier
{
    private const uint StunMagicCookie = 0x2112A442;

    public static UdpClassification Classify(ReadOnlySpan<byte> payload)
    {
        if (payload.Length == 0) return default;

        // Existing QuicBlocker runs before every other UDP policy, and the merged plane has to keep that
        // precedence. TryDescribe owns all family knowledge; the classifier only carries it forward.
        if (QuicSignature.TryDescribe(payload, out var quic))
        {
            return new UdpClassification
            {
                Protocol = UdpProtocol.Quic,
                QuicFamily = quic.Family,
                QuicVersion = quic.Version,
                QuicLongHeader = quic.LongHeader
            };
        }

        var first = payload[0];
        if (first <= 3 && payload.Length >= 20
            && BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4)) == StunMagicCookie)
            return new UdpClassification { Protocol = UdpProtocol.Stun };

        // RFC 7983's first-octet ranges.
        if (first is >= 16 and <= 19) return new UdpClassification { Protocol = UdpProtocol.Zrtp };
        if (first is >= 20 and <= 63) return new UdpClassification { Protocol = UdpProtocol.Dtls };

        // ChannelData has a four-byte header whose channel number is 0x4000..0x4FFF (RFC 8656 §12.4).
        if (first is >= 64 and <= 79 && payload.Length >= 4)
        {
            var channel = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(0, 2));
            if (channel is >= 0x4000 and <= 0x4FFF)
                return new UdpClassification { Protocol = UdpProtocol.TurnChannelData };
        }

        if (first is >= 128 and <= 191 && payload.Length >= 2)
        {
            // RFC 5761 §4 gives RTCP's packet-type field the same second-octet position as RTP's marker
            // bit plus payload type. With its mandated payload-type restrictions, 192..223 is RTCP and
            // anything else in this first-octet range is RTP.
            return payload[1] is >= 192 and <= 223
                ? new UdpClassification { Protocol = UdpProtocol.Rtcp }
                : new UdpClassification { Protocol = UdpProtocol.Rtp };
        }

        return default;
    }
}
