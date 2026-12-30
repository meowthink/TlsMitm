using System.Buffers.Binary;
using TlsMitm;

// Offline judgement for the QUIC signature the blocker drops on: no driver, no sockets. Each case
// builds the datagram the RFC describes and asserts what QuicSignature makes of it, so a version read
// from the wrong offset cannot pass unnoticed.

var failures = new List<string>();
var cases = 0;

void Expect(bool condition, string what)
{
    cases++;
    Console.WriteLine((condition ? "ok   " : "FAIL ") + what);
    if (!condition) failures.Add(what);
}

bool Judge(byte[] packet, out ushort dstPort)
{
    unsafe
    {
        fixed (byte* p = packet) return QuicSignature.IsQuicDatagram(p, packet.Length, out dstPort);
    }
}

// RFC 9000 §17.2: Long Header, Fixed Bit, type Initial, packet-number length 3 -> 0xc3, then Version.
// The remaining bytes only have to be long enough for the version test.
var v1 = new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x44, 0x9E };
var v2 = new byte[] { 0xC3, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x44, 0x9E };
// Legacy GQUIC: Public Flags, a 0/1/4/8-byte CID selected by bits 2-3, then the ASCII Version. The
// recogniser accepts the Q000-Q045 family, so Q042/Q044/Q045 do not need individual constants.
var gquicQ039 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x33, 0x39, 0, 0, 0, 0 };
var gquicQ042 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ042Cid0 = new byte[] { 0x01, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ042Cid1 = new byte[] { 0x05, 0xAA, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ042Cid4 = new byte[] { 0x09, 0xAA, 0xBB, 0xCC, 0xDD, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ042Cid8LongSeq = new byte[] { 0x3D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ043 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x33, 0, 0, 0, 0 };
var gquicQ044 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x34, 0, 0, 0, 0 };
var gquicQ045 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x35, 0, 0, 0, 0 };
// Q046 uses the IETF-style long header with packed DCIL/SCIL; Q050 and T050/T051 use separate lengths.
var gquicQ046 = new byte[] { 0xC3, 0x51, 0x30, 0x34, 0x36, 0x50, 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0 };
var gquicQ042LongHeaderNoFixedBit = new byte[] { 0x83, 0x51, 0x30, 0x34, 0x32, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
var gquicQ044LongHeaderNoFixedBit = new byte[] { 0x83, 0x51, 0x30, 0x34, 0x34, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
var gquicQ046NoFixedBit = new byte[] { 0x83, 0x51, 0x30, 0x34, 0x36, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
var gquicQ050 = new byte[] { 0xC3, 0x51, 0x30, 0x35, 0x30, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0, 0, 0 };
var gquicQ550 = new byte[] { 0xC3, 0x51, 0x35, 0x35, 0x30, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
var gquicT050 = new byte[] { 0xC3, 0x54, 0x30, 0x35, 0x30, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0, 0, 0 };
var gquicT051 = new byte[] { 0xC3, 0x54, 0x30, 0x35, 0x31, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0, 0, 0 };
// IETF draft-N uses 0xff000000 + N (draft-29 §15); draft-29 is 0xff00001d.
var draft27 = new byte[] { 0xC3, 0xFF, 0x00, 0x00, 0x1B, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00 };
var draft29 = new byte[] { 0xC3, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00 };
var draft29NoFixedBit = new byte[] { 0x83, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00 };
// Type Handshake (0b10) with the same fixed bits: still a long header, so still QUIC.
var handshake = new byte[] { 0xE3, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
// The same first byte with a version that belongs to no QUIC specification.
var notQuicVersion = new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x02, 0x08, 0, 1, 2 };
// A DTLS record: handshake content type, epoch 0, sequence number, version ff fe fd.
var dtls = new byte[] { 0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
// A QUIC 1-RTT short header (Header Form = 0): deliberately not recognised, see QuicSignature.
var shortHeader = new byte[] { 0x43, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };

var ok = Judge(V4(17, 50000, 443, v1, ihl: 5), out var port);
Expect(ok && port == 443, $"a QUIC v1 Initial to UDP/443 is QUIC (port {port})");

ok = Judge(V4(17, 50000, 9999, v1, ihl: 5), out port);
Expect(ok && port == 9999, $"a QUIC v1 Initial on an unrelated port is QUIC too (port {port})");

Expect(Judge(V4(17, 50000, 443, v2, ihl: 5), out _), "a QUIC v2 Initial is QUIC");

Expect(Judge(V4(17, 50000, 443, gquicQ039, ihl: 5), out _), "a legacy GQUIC Q039 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042, ihl: 5), out _), "a legacy GQUIC Q042 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042Cid0, ihl: 5), out _), "legacy GQUIC Q042 with a zero-length CID is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042Cid1, ihl: 5), out _), "legacy GQUIC Q042 with a one-byte CID is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042Cid4, ihl: 5), out _), "legacy GQUIC Q042 with a four-byte CID is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042Cid8LongSeq, ihl: 5), out _), "legacy GQUIC Q042 with an eight-byte CID and six-byte sequence field is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ043, ihl: 5), out _), "a legacy GQUIC Q043 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ044, ihl: 5), out _), "a legacy GQUIC Q044 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ045, ihl: 5), out _), "a legacy GQUIC Q045 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ046, ihl: 5), out _), "a long-header GQUIC Q046 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ042LongHeaderNoFixedBit, ihl: 5), out _), "a long-header GQUIC Q042 with the fixed bit cleared is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ044LongHeaderNoFixedBit, ihl: 5), out _), "a long-header GQUIC Q044 with the fixed bit cleared is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ046NoFixedBit, ihl: 5), out _), "a long-header GQUIC Q046 with the fixed bit cleared is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicQ050, ihl: 5), out _), "a long-header GQUIC Q050 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicT050, ihl: 5), out _), "a long-header GQUIC T050 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, gquicT051, ihl: 5), out _), "a long-header GQUIC T051 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, draft27, ihl: 5), out _), "an IETF draft-27 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, draft29, ihl: 5), out _), "an IETF draft-29 Initial is QUIC");
Expect(Judge(V4(17, 50000, 443, draft29NoFixedBit, ihl: 5), out _), "an IETF draft-29 Initial with the fixed bit cleared is QUIC");

Expect(Judge(V4(17, 50000, 443, handshake, ihl: 5), out _), "a QUIC long header of type Handshake is QUIC");

Expect(!Judge(V4(17, 50000, 443, notQuicVersion, ihl: 5), out _),
    "the same first byte with an unrelated version is not QUIC");

// The legacy recogniser must require the old header shape and PUBLIC_FLAG_VERSION; the ASCII string
// "Q043" by itself is not enough to classify an arbitrary UDP payload as QUIC.
var q043NoVersion = (byte[])gquicQ043.Clone();
q043NoVersion[0] = 0x0C;
Expect(!Judge(V4(17, 50000, 443, q043NoVersion, ihl: 5), out _),
    "legacy GQUIC without PUBLIC_FLAG_VERSION is not matched");

var q043Cid1 = new byte[] { 0x05, 0xAA, 0x51, 0x30, 0x34, 0x33, 0, 0, 0, 0 };
Expect(Judge(V4(17, 50000, 443, q043Cid1, ihl: 5), out _),
    "legacy GQUIC with a one-byte CID is matched at the shifted Version offset");

var q043Reset = (byte[])gquicQ043.Clone();
q043Reset[0] = 0x0F;
Expect(!Judge(V4(17, 50000, 443, q043Reset, ihl: 5), out _),
    "a legacy public reset packet is not matched as a version-bearing Initial");

Expect(!Judge(V4(17, 50000, 443, gquicQ042Cid4[..8], ihl: 5), out _),
    "a legacy GQUIC packet cut inside Version after a four-byte CID is not matched");

var q043LongHeaderBits = (byte[])gquicQ043.Clone();
q043LongHeaderBits[0] = 0x8D;
Expect(!Judge(V4(17, 50000, 443, q043LongHeaderBits, ihl: 5), out _),
    "Q043 with IETF long-header bits is not treated as legacy GQUIC");

Expect(!Judge(V4(17, 50000, 443, gquicQ043[..12], ihl: 5), out _),
    "a legacy GQUIC packet cut inside Version is not matched");

var q046InLegacyShape = (byte[])gquicQ043.Clone();
q046InLegacyShape[12] = (byte)'6'; // Q046 is the first long-header Google QUIC release.
Expect(!Judge(V4(17, 50000, 443, q046InLegacyShape, ihl: 5), out _),
    "Q046 in the legacy Public Flags shape is not matched as legacy GQUIC");

var q050InLegacyShape = (byte[])gquicQ043.Clone();
q050InLegacyShape[10] = (byte)'5';
q050InLegacyShape[12] = (byte)'0'; // Q050 belongs to the long-header family, not Public Flags.
Expect(!Judge(V4(17, 50000, 443, q050InLegacyShape, ihl: 5), out _),
    "Q050 in the legacy Public Flags shape is not matched as legacy GQUIC");

var nonDigitLegacy = (byte[])gquicQ043.Clone();
nonDigitLegacy[12] = (byte)'X';
Expect(!Judge(V4(17, 50000, 443, nonDigitLegacy, ihl: 5), out _),
    "a Q04X label is not a Google QUIC version");

var tLabelInLegacyShape = (byte[])gquicQ043.Clone();
tLabelInLegacyShape[9] = (byte)'T';
Expect(!Judge(V4(17, 50000, 443, tLabelInLegacyShape, ihl: 5), out _),
    "a T label in the legacy Public Flags shape is not matched as legacy GQUIC");

var nonDigitLongHeader = (byte[])gquicQ050.Clone();
nonDigitLongHeader[4] = (byte)'X';
Expect(!Judge(V4(17, 50000, 443, nonDigitLongHeader, ihl: 5), out _),
    "a Q05X long-header label is not a Google QUIC version");

Expect(!Judge(V4(17, 50000, 443, gquicQ550, ihl: 5), out _),
    "a Q550 label is not a Google QUIC version because the second byte is not zero");

var draftZero = (byte[])draft29.Clone();
draftZero[4] = 0;
Expect(!Judge(V4(17, 50000, 443, draftZero, ihl: 5), out _),
    "IETF draft codepoint zero is not matched");

var draftOutsideLowByte = (byte[])draft29.Clone();
draftOutsideLowByte[3] = 1; // 0xff01001d, outside the 0xff0000NN draft family.
Expect(!Judge(V4(17, 50000, 443, draftOutsideLowByte, ihl: 5), out _),
    "a near-miss 0xff01001d value is not treated as an IETF draft");

Expect(!Judge(V4(17, 50000, 443, dtls, ihl: 5), out _), "a DTLS record is not QUIC");

Expect(!Judge(V4(17, 50000, 443, shortHeader, ihl: 5), out _),
    "a QUIC short header is not matched (it carries no version)");

Expect(!Judge(V4(6, 50000, 443, v1, ihl: 5), out _), "a TCP packet carrying a QUIC-looking payload is not QUIC");

ok = Judge(V4(17, 50000, 443, v1, ihl: 6), out port);
Expect(ok && port == 443, "IPv4 options do not shift the UDP header out of place");

ok = Judge(V6(17, 443, v1), out port);
Expect(ok && port == 443, $"an IPv6 UDP datagram carrying a QUIC v1 Initial is QUIC (port {port})");

// RFC 9000 §17.2 puts the version immediately after the flags byte, so the same four bytes one place
// later describe no QUIC version at all. Reading from the wrong offset would judge both.
var versionShifted = new byte[] { 0xC3, 0x00, 0x00, 0x01, 0x00, 0x08, 0, 1, 2, 3 };
Expect(!Judge(V4(17, 50000, 443, versionShifted, ihl: 5), out _),
    "version 1 read from bytes 2-5 instead of 1-4 is not accepted");

// A Version Negotiation packet carries version 0 with a non-empty Destination Connection ID (RFC 9000
// §17.2.1). It is left relayed: the blocker stops the handshakes that would otherwise complete over
// QUIC, and a datagram this host has no way to answer is not one of them.
var versionNegotiation = new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x00, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
Expect(!Judge(V4(17, 50000, 443, versionNegotiation, ihl: 5), out _),
    "a version negotiation packet (version 0) is relayed, not dropped");

// Header Form set with the Fixed Bit cleared: RFC 9000 §17.2 makes a final v1 receiver discard it, so
// it is not a session worth dropping either. Older draft/Google families are handled more tolerantly
// above because their deployed encodings predate the final RFC's invariant.
Expect(!Judge(V4(17, 50000, 443, new byte[] { 0x83, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3 }, ihl: 5), out _),
    "a final QUIC v1 long header with the fixed bit cleared is not QUIC");

// RFC 8200 §4.1 puts §4.3's hop-by-hop header in front of the transport, so the datagram §17.2 describes
// is not always at octet 40. The walk the redirector swaps by (TlsMitm/Ipv6Chain.cs) is what finds it
// here, which is the difference between blocking an HTTP/3 handshake and letting it walk past.
ok = Judge(V6Chain(0, ExtHeader(17), 443, v1), out port);
Expect(ok && port == 443,
    "a QUIC Initial behind a hop-by-hop header is found, so the chain is walked and not just index 6 read");

// The two chains this reader declines: §4.4's routing header, whose own contents are addresses the way
// §4.6's options are not, and §4.5's fragment header, which says the datagram is not all here.
Expect(!Judge(V6Chain(43, ExtHeader(17), 443, v1), out _),
    "an IPv6 datagram whose chain carries a routing header is not judged");
Expect(!Judge(V6Chain(44, ExtHeader(17), 443, v1), out _),
    "and one whose chain carries a fragment header is not judged either");

// --- what a short buffer must never do: read past it ---------------------------------------------

// IPv4 IHL is in 4-byte words (RFC 791 §3.1), so 15 claims a 60-byte header. A packet that short
// cannot hold a UDP header, and the length guard is what keeps the parser off the bytes after it.
var overrun = V4(17, 50000, 443, v1, ihl: 15);
Expect(!Judge(overrun[..30], out _), "an IPv4 header length past the end of the packet is not read");

// The 8-byte UDP header itself (RFC 768) has to be whole before its port fields are used.
Expect(!Judge(V4(17, 50000, 443, v1, ihl: 5)[..(20 + 4)], out _),
    "a packet cut inside the UDP header is not QUIC");
Expect(!Judge(V6(17, 443, v1)[..(40 + 7)], out _),
    "an IPv6 packet cut inside the UDP header is not QUIC");
Expect(!Judge(V6(17, 443, v1)[..20], out _),
    "an IPv6 packet shorter than its fixed header is not read");

Expect(!Judge(V4(17, 50000, 443, v1[..4], ihl: 5), out _), "a payload shorter than the version field is not QUIC");

// The same boundary from the other side: flags plus the four version bytes is the shortest datagram
// that can be judged, and nothing shorter is needed to call it.
Expect(Judge(V4(17, 50000, 443, new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x01 }, ihl: 5), out _),
    "five payload bytes are enough to recognise QUIC");

if (failures.Count > 0)
{
    Console.WriteLine($"\nquiccheck FAIL ({failures.Count})");
    return 1;
}
Console.WriteLine($"\nquiccheck PASS - {cases} cases");
return 0;

// --- datagram builders --------------------------------------------------------------------------
static byte[] V4(byte protocol, ushort sport, ushort dport, byte[] payload, int ihl)
{
    var headerLen = ihl * 4;
    var packet = new byte[headerLen + 8 + payload.Length];
    packet[0] = (byte)(0x40 | ihl);
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
    packet[8] = 64;
    packet[9] = protocol;
    BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12, 4), 0xC0A80032); // 192.168.0.50
    BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16, 4), 0x0E000203); // 14.0.2.3
    Udp(sport, dport, payload.Length).CopyTo(packet, headerLen);
    payload.CopyTo(packet, headerLen + 8);
    return packet;
}

static byte[] V6(byte nextHeader, ushort dport, byte[] payload)
{
    var packet = new byte[40 + 8 + payload.Length];
    packet[0] = 0x60;
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(8 + payload.Length));
    packet[6] = nextHeader;
    packet[7] = 64;
    packet[8] = 0x20;
    packet[23] = 1;
    packet[24] = 0x20;
    packet[39] = 2;
    Udp(50000, dport, payload.Length).CopyTo(packet, 40);
    payload.CopyTo(packet, 48);
    return packet;
}

// The same datagram with one of §4.1's headers in front of the UDP one. Its octets are the shape §4.3
// and §4.6 and §4.4 all share - the number behind it, then the length in 8-octet units not counting the
// first eight - and the base header's length counts it, because §3 puts extension headers "part of the
// payload". What the walk has to do is find the UDP header behind them and read its port.
static byte[] V6Chain(byte first, byte[] ext, ushort dport, byte[] payload)
{
    var packet = new byte[40 + ext.Length + 8 + payload.Length];
    packet[0] = 0x60;
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)(ext.Length + 8 + payload.Length));
    packet[6] = first;
    packet[7] = 64;
    packet[8] = 0x20;
    packet[23] = 1;
    packet[24] = 0x20;
    packet[39] = 2;
    ext.CopyTo(packet, 40);
    Udp(50000, dport, payload.Length).CopyTo(packet, 40 + ext.Length);
    payload.CopyTo(packet, 48 + ext.Length);
    return packet;
}

static byte[] ExtHeader(byte following) => [following, 0, 0, 0, 0, 0, 0, 0];

static byte[] Udp(ushort sport, ushort dport, int payloadLen)
{
    var header = new byte[8];
    BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(0, 2), sport);
    BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2, 2), dport);
    BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4, 2), (ushort)(8 + payloadLen));
    return header;
}
