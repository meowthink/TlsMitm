using System.Buffers.Binary;
using TlsMitm;

// Offline judgement for the Phase 1a UDP core: no WinDivert handle, no socket, no admin. Every packet is
// built from the fields its RFC describes, so an offset, a length rule or a verdict cannot pass by being
// accidentally right in the implementation being judged.

var failures = new List<string>();
var cases = 0;

void Expect(bool condition, string what)
{
    cases++;
    Console.WriteLine((condition ? "ok   " : "FAIL ") + what);
    if (!condition) failures.Add(what);
}

void Section(string name) => Console.WriteLine("\n== " + name + " ==");

// IETF v1 long header, the QUIC payload used by most cases below.
var v1 = new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x00, 0x00 };
var v2 = new byte[] { 0xC3, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x00, 0x00 };
var draft29 = new byte[] { 0xC3, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x00, 0x00 };
var gquicQ042 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };
var gquicQ046 = new byte[] { 0xC3, 0x51, 0x30, 0x34, 0x36, 0x50, 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0 };
var shortHeader = new byte[] { 0x73, 0x08, 0, 1, 2, 3, 4, 5, 6, 7 };
var dtls = new byte[] { 0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };

Section("IPv4 / UDP parse");
var p4 = V4(50000, 443, v1);
var status4 = UdpPacketParser.Parse(p4, out var udp4);
Expect(status4 == UdpParseStatus.Ok, "an IPv4/UDP datagram parses");
Expect(udp4.Source.ToIPAddress().ToString() == "192.0.2.50"
    && udp4.Destination.ToIPAddress().ToString() == "198.51.100.3", "the IPv4 source and destination are read big-endian");
Expect(udp4.SourcePort == 50000 && udp4.DestinationPort == 443, "the UDP ports are read big-endian");
Expect(udp4.TransportOffset == 20 && udp4.PayloadOffset == 28 && udp4.PayloadLength == v1.Length,
    "an IHL of 5 puts the UDP header at 20 and the payload at 28");
Expect(udp4.DatagramLength == p4.Length, "the declared IPv4 total length is the datagram boundary");
Expect(udp4.Checksum == UdpChecksumState.Valid, "a correctly summed IPv4 UDP checksum is Valid");

var p4Opts = V4(50000, 443, v1, ihl: 6);
var status4Opts = UdpPacketParser.Parse(p4Opts, out var udp4Opts);
Expect(status4Opts == UdpParseStatus.Ok && udp4Opts.TransportOffset == 24 && udp4Opts.PayloadOffset == 32
    && udp4Opts.PayloadLength == v1.Length, "IPv4 options move the UDP header to IHL*4 and do not misread the payload");

var p4Zero = V4(50000, 443, v1, zeroChecksum: true);
Expect(UdpPacketParser.Parse(p4Zero, out var udp4Zero) == UdpParseStatus.Ok
    && udp4Zero.Checksum == UdpChecksumState.Missing, "a zero IPv4 UDP checksum is Missing, not Invalid (RFC 768)");
var p4Bad = V4(50000, 443, v1, badChecksum: true);
Expect(UdpPacketParser.Parse(p4Bad, out var udp4Bad) == UdpParseStatus.Ok
    && udp4Bad.Checksum == UdpChecksumState.Invalid, "a corrupted UDP checksum is reported Invalid without dropping the parse");
Expect(UdpPacketParser.Parse(V4(50000, 443, v1, fragmentField: 0x4000), out _) == UdpParseStatus.Ok,
    "the IPv4 Don't Fragment bit alone is not a fragmented datagram");
Expect(UdpPacketParser.Parse(V4(50000, 443, v1, fragmentField: 0x2000), out _) == UdpParseStatus.Fragment,
    "MF set means the payload is not all here: Fragment");
Expect(UdpPacketParser.Parse(V4(50000, 443, v1, fragmentField: 0x0001), out _) == UdpParseStatus.Fragment,
    "a non-zero fragment offset is Fragment even without MF");
Expect(UdpPacketParser.Parse(V4(50000, 443, v1, protocol: 6), out _) == UdpParseStatus.NotUdp,
    "IPv4 protocol 6 is not UDP");
Expect(UdpPacketParser.Parse(new byte[10], out _) == UdpParseStatus.Malformed, "a 10-byte packet is Malformed");
var shortIhl = (byte[])p4.Clone();
shortIhl[0] = 0x44;
Expect(UdpPacketParser.Parse(shortIhl, out _) == UdpParseStatus.Malformed, "IHL below 5 is Malformed");
var tooLong4 = (byte[])p4.Clone();
BinaryPrimitives.WriteUInt16BigEndian(tooLong4.AsSpan(2, 2), (ushort)(p4.Length + 1));
Expect(UdpPacketParser.Parse(tooLong4, out _) == UdpParseStatus.Malformed, "a total length past the capture is Malformed");
var tinyTotal = (byte[])p4.Clone();
BinaryPrimitives.WriteUInt16BigEndian(tinyTotal.AsSpan(2, 2), 10);
Expect(UdpPacketParser.Parse(tinyTotal, out _) == UdpParseStatus.Malformed, "a total length below the IPv4 header is Malformed");
var tinyUdp = (byte[])p4.Clone();
BinaryPrimitives.WriteUInt16BigEndian(tinyUdp.AsSpan(24, 2), 7);
Expect(UdpPacketParser.Parse(tinyUdp, out _) == UdpParseStatus.Malformed, "a UDP length below 8 is Malformed");
var pastIp = (byte[])p4.Clone();
BinaryPrimitives.WriteUInt16BigEndian(pastIp.AsSpan(24, 2), (ushort)(v1.Length + 9));
Expect(UdpPacketParser.Parse(pastIp, out _) == UdpParseStatus.Malformed, "a UDP length past the IPv4 datagram is Malformed");

Section("IPv6 / extension / fragment parse");
var p6 = V6(50000, 443, v1);
var status6 = UdpPacketParser.Parse(p6, out var udp6);
Expect(status6 == UdpParseStatus.Ok, "an IPv6/UDP datagram parses");
Expect(udp6.Source.ToIPAddress().ToString() == "2001:db8::1"
    && udp6.Destination.ToIPAddress().ToString() == "2001:db8::2", "the IPv6 source and destination are read");
Expect(udp6.SourcePort == 50000 && udp6.DestinationPort == 443 && udp6.PayloadLength == v1.Length,
    "IPv6 UDP ports and length are read");
Expect(udp6.Checksum == UdpChecksumState.Valid, "an IPv6 UDP checksum with pseudo-header is Valid");
var p6Chain = V6(50000, 443, v1, Ext8(17), firstNext: 0);
var status6Chain = UdpPacketParser.Parse(p6Chain, out var udp6Chain);
Expect(status6Chain == UdpParseStatus.Ok && udp6Chain.TransportOffset == 48 && udp6Chain.PayloadOffset == 56,
    "a hop-by-hop header is walked to the UDP header at 48");
Expect(UdpPacketParser.Parse(V6(50000, 443, v1, Ext8(17), firstNext: 44), out _) == UdpParseStatus.Fragment,
    "an IPv6 fragment header is Fragment, never read as a complete datagram");
Expect(UdpPacketParser.Parse(V6(50000, 443, v1, firstNext: 6), out _) == UdpParseStatus.NotUdp,
    "IPv6 next header 6 is not UDP");
Expect(UdpPacketParser.Parse(p6[..^1], out _) == UdpParseStatus.Malformed, "an IPv6 datagram cut short is Malformed");
var zeroPayloadLength = (byte[])p6.Clone();
BinaryPrimitives.WriteUInt16BigEndian(zeroPayloadLength.AsSpan(4, 2), 0);
Expect(UdpPacketParser.Parse(zeroPayloadLength, out _) == UdpParseStatus.Malformed,
    "zero IPv6 payload length is a jumbogram marker and is not guessed at");
var p6Bad = (byte[])p6.Clone();
p6Bad[^1] ^= 0x01;
var p6BadStatus = UdpPacketParser.Parse(p6Bad, out var udp6Bad);
Expect(p6BadStatus == UdpParseStatus.Ok && udp6Bad.Checksum == UdpChecksumState.Invalid,
    "a corrupted IPv6 UDP checksum is Invalid");
var p6Zero = (byte[])p6.Clone();
BinaryPrimitives.WriteUInt16BigEndian(p6Zero.AsSpan(40 + 6, 2), 0);
Expect(UdpPacketParser.Parse(p6Zero, out var udp6Zero) == UdpParseStatus.Ok
    && udp6Zero.Checksum == UdpChecksumState.Invalid, "a zero IPv6 UDP checksum is Invalid (RFC 8200)");

Section("protocol classification / QUIC version family");
var cv1 = UdpProtocolClassifier.Classify(v1);
Expect(cv1.Protocol == UdpProtocol.Quic && cv1.QuicFamily == QuicVersionFamily.IetfV1 && cv1.QuicVersion == 1
    && cv1.QuicLongHeader, "v1 is QUIC with its IETF family, version and long-header flag");
var cv2 = UdpProtocolClassifier.Classify(v2);
Expect(cv2.Protocol == UdpProtocol.Quic && cv2.QuicFamily == QuicVersionFamily.IetfV2 && cv2.QuicVersion == 0x6B3343CF,
    "v2 is QUIC, family IetfV2");
var cdraft = UdpProtocolClassifier.Classify(draft29);
Expect(cdraft.Protocol == UdpProtocol.Quic && cdraft.QuicFamily == QuicVersionFamily.IetfDraft
    && cdraft.QuicVersion == 0xFF00001D, "draft-29 keeps its IETF-family metadata");
var cq042 = UdpProtocolClassifier.Classify(gquicQ042);
Expect(cq042.Protocol == UdpProtocol.Quic && cq042.QuicFamily == QuicVersionFamily.GQuic
    && cq042.QuicVersion == 0x51303432 && !cq042.QuicLongHeader, "legacy Q042 is GQuic and not a long header");
var cq046 = UdpProtocolClassifier.Classify(gquicQ046);
Expect(cq046.Protocol == UdpProtocol.Quic && cq046.QuicFamily == QuicVersionFamily.GQuic && cq046.QuicLongHeader,
    "Q046 is GQuic with a long header");
Expect(UdpProtocolClassifier.Classify(shortHeader).Protocol == UdpProtocol.Unknown,
    "a QUIC short header alone is Unknown; flow memory supplies the family");
var v1NoFixed = new byte[] { 0x83, 0, 0, 0, 1, 0 };
Expect(!QuicSignature.TryDescribe(v1NoFixed, out _), "IETF v1 with the Fixed Bit clear is still rejected");

var stun = new byte[20];
BinaryPrimitives.WriteUInt32BigEndian(stun.AsSpan(4, 4), 0x2112A442);
Expect(UdpProtocolClassifier.Classify(stun).Protocol == UdpProtocol.Stun, "STUN type + magic cookie classifies Stun");
var stunNoCookie = (byte[])stun.Clone();
stunNoCookie[7] = 0;
Expect(UdpProtocolClassifier.Classify(stunNoCookie).Protocol == UdpProtocol.Unknown,
    "first octet 0 without the STUN cookie is not Stun");
Expect(UdpProtocolClassifier.Classify(new byte[] { 0x10, 0, 0, 0 }).Protocol == UdpProtocol.Zrtp, "16..19 is Zrtp");
Expect(UdpProtocolClassifier.Classify(dtls).Protocol == UdpProtocol.Dtls, "20..63 is Dtls");
Expect(UdpProtocolClassifier.Classify(new byte[] { 0x40, 0x00, 0, 0 }).Protocol == UdpProtocol.TurnChannelData,
    "TURN ChannelData with channel 0x4000 classifies TurnChannelData");
Expect(UdpProtocolClassifier.Classify(new byte[] { 0x40 }).Protocol == UdpProtocol.Unknown,
    "a truncated TURN header is not guessed");
Expect(UdpProtocolClassifier.Classify(new byte[] { 0x80, 0x60, 0, 0 }).Protocol == UdpProtocol.Rtp,
    "RTP with payload type 96 is Rtp");
Expect(UdpProtocolClassifier.Classify(new byte[] { 0x80, 0xC8, 0, 0 }).Protocol == UdpProtocol.Rtcp,
    "second octet 200 after a 128..191 first octet is Rtcp (RFC 5761)");
Expect(UdpProtocolClassifier.Classify("hello"u8.ToArray()).Protocol == UdpProtocol.Unknown,
    "an unrelated payload stays Unknown");

Section("UDP flow table");
var flowClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var flows = new UdpFlowTable(capacity: 4, idleTimeout: TimeSpan.FromSeconds(10), clock: () => flowClock);
var key4 = UdpFlowKey.Create(udp4, 1, inbound: false);
var flow = flows.Track(key4, cv1, p4.Length);
Expect(flows.Count == 1 && flow.Protocols == UdpProtocol.Quic && flow.Packets == 1, "Track opens one flow with Quic");
Expect(flow.QuicFamily == QuicVersionFamily.IetfV1 && flow.QuicVersion == 1, "the flow remembers the QUIC version family");
var sameFlow = flows.Track(key4, cv1, p4.Length);
Expect(ReferenceEquals(flow, sameFlow) && sameFlow.Packets == 2 && sameFlow.Bytes == 2L * p4.Length,
    "the same key returns the same state and increments packets/bytes");
var inboundKey = UdpFlowKey.Create(udp4, 1, inbound: true);
var reversedKey = key4 with
{
    ClientHi = key4.ServerHi, ClientLo = key4.ServerLo, ClientPort = key4.ServerPort,
    ServerHi = key4.ClientHi, ServerLo = key4.ClientLo, ServerPort = key4.ClientPort
};
Expect(inboundKey == reversedKey, "inbound=true canonicalises the reverse direction to the same five-tuple");
var replyPacket = V4(443, 50000, v1, src: 0xC6336403, dst: 0xC0000232);
UdpPacketParser.Parse(replyPacket, out var replyParsed);
var replyKey = UdpFlowKey.Create(replyParsed, 1, inbound: true);
Expect(replyKey == key4, "an inbound reply packet canonicalises to the forward flow's key");
var reverseFlow = flows.Track(replyKey, cv1, 20);
Expect(ReferenceEquals(reverseFlow, flow) && reverseFlow.Packets == 3, "the reverse packet shares the flow state");
var flowIf2 = flows.Track(UdpFlowKey.Create(udp4, 2, inbound: false), cv1, p4.Length);
Expect(!ReferenceEquals(flowIf2, flow) && flows.Count == 2, "the interface index is part of the flow identity");
var flowLan = flows.Track(UdpFlowKey.Create(udp4, 1, inbound: false, lanSide: true), cv1, p4.Length);
Expect(!ReferenceEquals(flowLan, flow) && flows.Count == 3, "LAN and local legs are distinct flows");
var flowOther = flows.Track(UdpFlowKey.Create(udp4, 4, inbound: false), UdpProtocolClassifier.Classify(dtls), 20);
var flowOther2 = flows.Track(UdpFlowKey.Create(udp4, 4, inbound: false), UdpProtocolClassifier.Classify(stun), 20);
Expect(ReferenceEquals(flowOther, flowOther2) && (flowOther.Protocols & UdpProtocol.Dtls) != 0
    && (flowOther.Protocols & UdpProtocol.Stun) != 0 && (flowOther.Protocols & UdpProtocol.Quic) == 0,
    "protocol flags accumulate (STUN then DTLS then SRTP can share a tuple) without making it QUIC");

var expiryClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var expiryFlows = new UdpFlowTable(idleTimeout: TimeSpan.FromSeconds(10), clock: () => expiryClock);
var expiring = expiryFlows.Track(key4, cv1, p4.Length);
expiryClock = expiryClock.AddSeconds(10);
Expect(!expiryFlows.IsLive(expiring), "a flow exactly at its idle timeout is not live");
var swept = expiryFlows.Sweep();
Expect(swept.Count == 1 && ReferenceEquals(swept[0], expiring) && expiryFlows.Count == 0, "Sweep returns the expired flow");
var reborn = expiryFlows.Track(key4, UdpProtocolClassifier.Classify(shortHeader), 10);
Expect(!ReferenceEquals(reborn, expiring) && reborn.Generation > expiring.Generation
    && reborn.Protocols == UdpProtocol.Unknown, "a reused tuple after expiry gets a new generation without old Quic memory");

var lruClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var lruFlows = new UdpFlowTable(capacity: 2, idleTimeout: TimeSpan.FromHours(1), clock: () => lruClock);
var lru1 = lruFlows.Track(UdpFlowKey.Create(udp4, 1, inbound: false), cv1, p4.Length);
lruClock = lruClock.AddSeconds(1);
var lru2 = lruFlows.Track(UdpFlowKey.Create(udp4, 2, inbound: false), cv1, p4.Length);
lruClock = lruClock.AddSeconds(1);
lruFlows.Track(UdpFlowKey.Create(udp4, 1, inbound: false), cv1, p4.Length);
lruClock = lruClock.AddSeconds(1);
var lru3 = lruFlows.Track(UdpFlowKey.Create(udp4, 3, inbound: false), cv1, p4.Length);
Expect(lruFlows.Count == 2 && ReferenceEquals(lruFlows.Track(UdpFlowKey.Create(udp4, 1, inbound: false), cv1, p4.Length), lru1),
    "a full table evicts the least recently seen flow and keeps a touched one");
Expect(lruFlows.Evicted >= 1 && !ReferenceEquals(lru3, lru2), "the evicted flow is gone");
var lru2Again = lruFlows.Track(UdpFlowKey.Create(udp4, 2, inbound: false), cv1, p4.Length);
Expect(lru2Again.Generation > lru2.Generation, "a new flow after eviction has a fresh generation");

Section("verdict / flow memory / QUIC policy seam");
var decider = new UdpInterceptor();
var dQuic = Hit(decider, p4);
Expect(dQuic.Verdict == UdpVerdict.Drop && dQuic.Replacement is null, "default policy: v1 QUIC is Drop");
Expect(decider.Dropped == 1 && decider.QuicSeen == 1 && decider.Classifications == 1, "the default QUIC verdict increments stats");
var p4Short = V4(50000, 443, shortHeader);
var dShort = Hit(decider, p4Short);
Expect(dShort.Verdict == UdpVerdict.Drop, "a short-header follow-up in the same flow is still QUIC");
var shortFlow = decider.Flows.Track(UdpFlowKey.Create(udp4, 1, inbound: false), default, 0);
Expect(shortFlow.Protocols == UdpProtocol.Quic,
    "a short header that looks like TURN ChannelData does not add a false protocol flag to a known QUIC flow");
Expect(decider.QuicSeen == 2, "the flow-derived classification is counted as QUIC");
var dOtherInterface = Hit(decider, p4Short, ifIndex: 2);
Expect(dOtherInterface.Verdict == UdpVerdict.Accept, "the same short header on another interface has no Quic memory");
var plain = "hello"u8.ToArray();
var dPlain = Hit(decider, V4(50010, 443, plain));
Expect(dPlain.Verdict == UdpVerdict.Accept, "unrelated UDP is accepted");
var dFrag = Hit(decider, V4(50000, 443, v1, fragmentField: 0x2000));
Expect(dFrag.Verdict == UdpVerdict.Accept && decider.Fragments >= 1, "a fragment is accepted untouched before classification");
var dMalformed = Hit(decider, new byte[] { 0x45, 0, 0 });
Expect(dMalformed.Verdict == UdpVerdict.Accept && decider.Malformed >= 1, "a malformed packet fails open");
var dNotUdp = Hit(decider, V4(50000, 443, v1, protocol: 6));
Expect(dNotUdp.Verdict == UdpVerdict.Accept && decider.NotUdp >= 1, "a non-UDP packet is accepted by the UDP policy core");

var policyClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var policyFlows = new UdpFlowTable(clock: () => policyClock);
var ietfPolicy = new IetfTakePolicy();
var ietf = new UdpInterceptor(policyFlows, quicPolicy: ietfPolicy);
var takeV1 = Hit(ietf, p4);
Expect(takeV1.Verdict == UdpVerdict.ModifyAndTake && takeV1.Replacement is { } replacement
    && replacement.Length == 1 && replacement.Span[0] == 0xAA,
    "a version-selecting policy can return ModifyAndTake for IETF v1");
Expect(ietfPolicy.Calls == 1 && ietfPolicy.LastFamily == QuicVersionFamily.IetfV1 && !ietfPolicy.LastFromFlow,
    "the policy receives the classifier's family and is called only on QUIC");
var connectionState = ietfPolicy.LastFlow!.HandlerState;
Expect(connectionState != null, "the policy can attach QUIC connection state to the flow");
var takeShort = Hit(ietf, p4Short);
Expect(takeShort.Verdict == UdpVerdict.ModifyAndTake && ietfPolicy.LastFromFlow
    && ietfPolicy.LastFamily == QuicVersionFamily.IetfV1
    && ReferenceEquals(ietfPolicy.LastFlow!.HandlerState, connectionState),
    "a short-header packet reaches the same policy with Family from flow memory and the same handler state");
var beforeCalls = ietfPolicy.Calls;
var ignored = Hit(ietf, V4(60000, 443, plain));
Expect(ignored.Verdict == UdpVerdict.Accept && ietfPolicy.Calls == beforeCalls,
    "IQuicPolicy is not consulted for non-QUIC traffic");
var gquicDecision = Hit(ietf, V4(50001, 443, gquicQ042));
Expect(gquicDecision.Verdict == UdpVerdict.Drop && ietfPolicy.LastFamily == QuicVersionFamily.GQuic,
    "the same seam keeps legacy GQUIC on the Drop policy");
var draftDecision = Hit(ietf, V4(50002, 443, draft29));
Expect(draftDecision.Verdict == UdpVerdict.Drop && ietfPolicy.LastFamily == QuicVersionFamily.IetfDraft,
    "a policy can leave drafts unselected without changing the parser");

var expiryInterceptorClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var expiryInterceptorFlows = new UdpFlowTable(clock: () => expiryInterceptorClock);
var expiryInterceptor = new UdpInterceptor(expiryInterceptorFlows);
Expect(Hit(expiryInterceptor, p4).Verdict == UdpVerdict.Drop, "a QUIC flow is dropped before it expires");
expiryInterceptorClock = expiryInterceptorClock.AddSeconds(61);
Expect(Hit(expiryInterceptor, p4Short).Verdict == UdpVerdict.Accept,
    "after the flow idle timeout the old QUIC memory is gone and a short header is not guessed as QUIC");

Section("backend four-state plan");
var passPayload = "changed"u8.ToArray();
var passReplacement = V4(50000, 443, passPayload);
var passDecision = UdpDecision.ModifyAndPass(passReplacement);
var planForward = UdpBackendRules.Plan(p4, p4.Length, in passDecision, local: false);
Expect(planForward.Send == UdpBackendSend.Replacement && planForward.Length == passReplacement.Length
    && !planForward.Impostor && !planForward.UpgradedLocalPass && planForward.RejectReason is null,
    "forwarded ModifyAndPass with the same tuple is sent without Impostor so Router still NATs it");
var planLocal = UdpBackendRules.Plan(p4, p4.Length, in passDecision, local: true);
Expect(planLocal.Send == UdpBackendSend.Replacement && planLocal.Impostor && planLocal.UpgradedLocalPass,
    "local ModifyAndPass is upgraded to Take because a Network-layer packet has no Router below it");
var takeDecision = UdpDecision.ModifyAndTake(passReplacement);
var planTake = UdpBackendRules.Plan(p4, p4.Length, in takeDecision, local: false);
Expect(planTake.Send == UdpBackendSend.Replacement && planTake.Impostor && !planTake.UpgradedLocalPass,
    "forwarded ModifyAndTake sets Impostor and skips Router");
var changedTuple = V4(50001, 443, passPayload);
var planTuple = UdpBackendRules.Plan(p4, p4.Length, UdpDecision.ModifyAndPass(changedTuple), local: false);
Expect(planTuple.Send == UdpBackendSend.Drop && planTuple.RejectReason is not null,
    "ModifyAndPass that changes a UDP five-tuple is rejected instead of being sent through Router twice");
var acceptDecision = new UdpDecision { Verdict = UdpVerdict.Accept, Replacement = passReplacement };
var planAccept = UdpBackendRules.Plan(p4, 77, in acceptDecision, local: false);
Expect(planAccept.Send == UdpBackendSend.Original && planAccept.Length == 77 && !planAccept.Impostor,
    "Accept sends the original with the Recv length, ignoring any handler-provided replacement");
var noReplacement = new UdpDecision { Verdict = UdpVerdict.ModifyAndTake };
var planNoReplacement = UdpBackendRules.Plan(p4, p4.Length, in noReplacement, local: false);
Expect(planNoReplacement.Send == UdpBackendSend.Drop && planNoReplacement.RejectReason is not null,
    "a Modify verdict without a complete replacement is rejected");
var malformedReplacement = new UdpDecision { Verdict = UdpVerdict.ModifyAndTake, Replacement = new byte[] { 1, 2, 3 } };
var planMalformed = UdpBackendRules.Plan(p4, p4.Length, in malformedReplacement, local: false);
Expect(planMalformed.Send == UdpBackendSend.Drop && planMalformed.RejectReason is not null,
    "a replacement that is not a complete UDP/IP datagram is rejected");
var planDrop = UdpBackendRules.Plan(p4, p4.Length, UdpDecision.Drop, local: false);
Expect(planDrop.Send == UdpBackendSend.Drop && planDrop.RejectReason is null, "Drop is a silent no-send");
var ttl4 = (byte[])p4.Clone();
var beforeTtl = ttl4[8];
UdpBackendRules.CompensateImpostorTtl(ttl4);
Expect(ttl4[8] == beforeTtl + 1, "an Impostor IPv4 send compensates the TTL decrement by one");
var ttl6 = (byte[])p6.Clone();
var beforeHop = ttl6[7];
UdpBackendRules.CompensateImpostorTtl(ttl6);
Expect(ttl6[7] == beforeHop + 1, "an Impostor IPv6 send compensates the HopLimit decrement by one");
var ttl255 = (byte[])p4.Clone();
ttl255[8] = 255;
UdpBackendRules.CompensateImpostorTtl(ttl255);
Expect(ttl255[8] == 255, "a 255 TTL cannot be raised and stays at 255");

Section("LINKTYPE_RAW pcap writer");
var tempRoot = Path.Combine(Path.GetTempPath(), "udpcheck_" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(tempRoot);
try
{
    var stamp = new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.FromHours(8));
    var fixedClock = () => stamp;
    var oneDir = Path.Combine(tempRoot, "one");
    using (var writer = new UdpPcapWriter(oneDir, "udp", clock: fixedClock))
    {
        writer.WritePacket(p4);
        writer.Flush();
        var whole = ReadAllShared(writer.CurrentPath);
        Expect(whole.Length == 24 + 16 + p4.Length, "a record is the 24-byte global header, 16-byte record header, and the exact IP packet");
        Expect(BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(0, 4)) == UdpPcapWriter.Magic
            && BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(16, 4)) == UdpPcapWriter.SnapLength
            && BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(20, 4)) == UdpPcapWriter.LinkTypeRaw,
            "the global header says LINKTYPE_RAW and the chosen snaplen");
        Expect(BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(24, 4)) == (uint)stamp.ToUnixTimeSeconds()
            && BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(28, 4))
                == (uint)((stamp.UtcTicks % TimeSpan.TicksPerSecond) / 10),
            "the record timestamp is the injected UTC time in microseconds");
        Expect(BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(32, 4)) == p4.Length
            && BinaryPrimitives.ReadUInt32LittleEndian(whole.AsSpan(36, 4)) == p4.Length
            && whole.AsSpan(40).SequenceEqual(p4),
            "the record carries the full pre-policy IP packet, not an Ethernet or synthetic header");

        using var second = new UdpPcapWriter(oneDir, "udp", clock: fixedClock);
        Expect(second.CurrentPath != writer.CurrentPath && File.Exists(second.CurrentPath),
            "two writers in one millisecond use different CreateNew files");
        var secondWhole = new byte[24];
        second.Flush();
        using var fs = new FileStream(second.CurrentPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        fs.ReadExactly(secondWhole);
        Expect(BinaryPrimitives.ReadUInt32LittleEndian(secondWhole.AsSpan(0, 4)) == UdpPcapWriter.Magic,
            "the second writer starts its own pcap global header");
    }

    var rotateDir = Path.Combine(tempRoot, "rotate");
    using (var rot = new UdpPcapWriter(rotateDir, "udp", maxFileBytes: 60, clock: fixedClock))
    {
        rot.WritePacket(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        rot.WritePacket(new byte[] { 9, 2, 3, 4, 5, 6, 7, 8 });
        rot.Flush();
        Expect(rot.Files.Count == 2 && rot.Records == 2, "a record that would pass maxFileBytes opens a new segment");
        Expect(rot.Files.Distinct().Count() == 2, "rotated segments have distinct paths");
        Expect(rot.Files.All(file => ReadPcap(file).Records.Count == 1), "each rotated segment starts with a global header and has one record");
    }

    var captureDir = Path.Combine(tempRoot, "capture");
    using (var pcap = new UdpPcapWriter(captureDir, "udp", clock: fixedClock))
    {
        using var captureInterceptor = new UdpInterceptor(pcap: pcap);
        Hit(captureInterceptor, V4(50000, 443, plain));
        Expect(captureInterceptor.PcapWritten == 0, "an unclassified UDP packet is not captured");
        Hit(captureInterceptor, p4);
        Expect(captureInterceptor.PcapWritten == 1, "a classified QUIC packet is captured before its verdict");
        pcap.Flush();
        var recs = ReadPcap(pcap.CurrentPath).Records;
        Expect(recs.Count == 1 && recs[0].Data.SequenceEqual(p4), "the pcap record is the original pre-policy packet");
    }

    var failDir = Path.Combine(tempRoot, "fail");
    var deadWriter = new UdpPcapWriter(failDir, "udp", clock: fixedClock);
    var deadPath = deadWriter.CurrentPath;
    deadWriter.Dispose();
    using (var failInterceptor = new UdpInterceptor(pcap: deadWriter))
    {
        var afterDead = Hit(failInterceptor, p4);
        Expect(afterDead.Verdict == UdpVerdict.Drop && failInterceptor.PcapErrors == 1 && failInterceptor.PcapWritten == 0,
            "a pcap write failure is fail-open for the verdict and counted once");
        Hit(failInterceptor, p4);
        Expect(failInterceptor.PcapErrors == 1, "pcap stays disabled instead of failing on every packet");
    }
    Expect(File.Exists(deadPath), "the failed writer leaves the file it created");
}
finally
{
    try { Directory.Delete(tempRoot, recursive: true); } catch { }
}

Section("PID owner table lookup");
var ownerClock = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var addr4 = udp4.Source;
var port4 = udp4.SourcePort;
var exactOnly = new UdpOwnerTable(
    () => new[] { new UdpOwnerEntry(addr4, 0, port4, 123) },
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(exactOnly.TryLookup(addr4, 0, port4, out var pidExact) && pidExact == 123,
    "an exact local endpoint resolves to its PID");
var wildcardOnly = new UdpOwnerTable(
    () => new[] { new UdpOwnerEntry(UdpAddress.FromV4(0), 0, port4, 200) },
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(wildcardOnly.TryLookup(addr4, 0, port4, out var pidWildcard) && pidWildcard == 200,
    "a wildcard 0.0.0.0 binding is the fallback");
var exactWins = new UdpOwnerTable(
    () => new[]
    {
        new UdpOwnerEntry(addr4, 0, port4, 123),
        new UdpOwnerEntry(UdpAddress.FromV4(0), 0, port4, 200)
    }, TimeSpan.FromSeconds(1), () => ownerClock);
Expect(exactWins.TryLookup(addr4, 0, port4, out var pidExactWins) && pidExactWins == 123,
    "an exact binding beats a wildcard binding on the same port");
var ambiguousExact = new UdpOwnerTable(
    () => new[]
    {
        new UdpOwnerEntry(addr4, 0, port4, 101),
        new UdpOwnerEntry(addr4, 0, port4, 102),
        new UdpOwnerEntry(UdpAddress.FromV4(0), 0, port4, 200)
    }, TimeSpan.FromSeconds(1), () => ownerClock);
Expect(!ambiguousExact.TryLookup(addr4, 0, port4, out var pidAmbiguous) && pidAmbiguous == 0,
    "two PIDs on the most specific endpoint are ambiguous and do not fall through to a wildcard");
var ambiguousWildcard = new UdpOwnerTable(
    () => new[]
    {
        new UdpOwnerEntry(UdpAddress.FromV4(0), 0, port4, 201),
        new UdpOwnerEntry(UdpAddress.FromV4(0), 0, port4, 202)
    }, TimeSpan.FromSeconds(1), () => ownerClock);
Expect(!ambiguousWildcard.TryLookup(addr4, 0, port4, out var pidAmbiguousWild) && pidAmbiguousWild == 0,
    "two PIDs on a wildcard shared port are ambiguous");
var duplicatedPid = new UdpOwnerTable(
    () => new[]
    {
        new UdpOwnerEntry(addr4, 0, port4, 123),
        new UdpOwnerEntry(addr4, 0, port4, 123)
    }, TimeSpan.FromSeconds(1), () => ownerClock);
Expect(duplicatedPid.TryLookup(addr4, 0, port4, out var pidDup) && pidDup == 123,
    "duplicate rows for one PID are not ambiguity");

var addr6 = udp6.Source;
var port6 = udp6.SourcePort;
var scoped = new UdpOwnerTable(
    () => new[] { new UdpOwnerEntry(addr6, 7, port6, 600) },
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(scoped.TryLookup(addr6, 7, port6, out var pidScoped) && pidScoped == 600,
    "a link-local address matches its scope id");
Expect(!scoped.TryLookup(addr6, 8, port6, out _), "a link-local row with another scope id does not match");
var mapped = new UdpOwnerTable(
    () => new[] { new UdpOwnerEntry(addr4.AsV4Mapped(), 0, port4, 800) },
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(mapped.TryLookup(addr4, 0, port4, out var pidMapped) && pidMapped == 800,
    "a dual-stack IPv4-mapped AF_INET6 row is found from an IPv4 tuple");
var dualWildcard = new UdpOwnerTable(
    () => new[] { new UdpOwnerEntry(UdpAddress.FromV6(0, 0), 0, port4, 900) },
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(dualWildcard.TryLookup(addr4, 0, port4, out var pidDual) && pidDual == 900,
    "an IPv6 wildcard is the last fallback for an IPv4 lookup");

var ttlNow = new DateTime(2026, 12, 31, 0, 0, 0, DateTimeKind.Utc);
var reads = 0;
var ttlTable = new UdpOwnerTable(() =>
{
    reads++;
    return new[] { new UdpOwnerEntry(addr4, 0, port4, 123) };
}, TimeSpan.FromSeconds(1), () => ttlNow);
ttlTable.TryLookup(addr4, 0, port4, out _);
ttlTable.TryLookup(addr4, 0, port4, out _);
Expect(reads == 1, "the owner snapshot is cached within its TTL");
ttlNow = ttlNow.AddSeconds(1);
ttlTable.TryLookup(addr4, 0, port4, out _);
Expect(reads == 2, "the owner snapshot is re-read after its TTL");

var failingOwners = new UdpOwnerTable(
    () => throw new InvalidOperationException("udp table unavailable"),
    TimeSpan.FromSeconds(1), () => ownerClock);
Expect(!failingOwners.TryLookup(addr4, 0, port4, out var pidFailed) && pidFailed == 0,
    "an owner-table read failure returns no owner (fail-open), not an exception");
Expect(failingOwners.LastError?.Contains("udp table unavailable") == true && failingOwners.ReadFailures == 1,
    "the owner-table read failure is recorded once");
failingOwners.TryLookup(addr4, 0, port4, out _);
Expect(failingOwners.ReadFailures == 1, "a failed snapshot is not re-read on every packet within the TTL");

if (failures.Count > 0)
{
    Console.WriteLine($"\nudpcheck FAIL ({failures.Count} of {cases} cases)");
    return 1;
}
Console.WriteLine($"\nudpcheck PASS - {cases} cases");
return 0;

// ---------------------------------------------------------------------------------------------------

static byte[] V4(ushort sport, ushort dport, byte[] payload, int ihl = 5, ushort fragmentField = 0,
    byte protocol = 17, bool badChecksum = false, bool zeroChecksum = false,
    uint src = 0xC0000232, uint dst = 0xC6336403)
{
    var total = ihl * 4 + 8 + payload.Length;
    var p = new byte[total];
    p[0] = (byte)(0x40 | ihl);
    Write16(p, 2, (ushort)total);
    Write16(p, 6, fragmentField);
    p[8] = 64;
    p[9] = protocol;
    BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(12, 4), src);
    BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(16, 4), dst);
    var off = ihl * 4;
    Write16(p, off, sport);
    Write16(p, off + 2, dport);
    Write16(p, off + 4, (ushort)(8 + payload.Length));
    payload.CopyTo(p, off + 8);
    if (!zeroChecksum && protocol == 17)
    {
        var sum = UdpChecksumV4(p, off);
        if (badChecksum) sum ^= 0x1234;
        Write16(p, off + 6, sum);
    }
    return p;
}

static byte[] V6(ushort sport, ushort dport, byte[] payload, byte[]? ext = null, byte firstNext = 17)
{
    var extLength = ext?.Length ?? 0;
    var transport = 40 + extLength;
    var p = new byte[transport + 8 + payload.Length];
    p[0] = 0x60;
    Write16(p, 4, (ushort)(extLength + 8 + payload.Length));
    p[6] = firstNext;
    p[7] = 64;
    p[8] = 0x20;
    p[9] = 0x01;
    p[10] = 0x0D;
    p[11] = 0xB8;
    p[23] = 1;
    p[24] = 0x20;
    p[25] = 0x01;
    p[26] = 0x0D;
    p[27] = 0xB8;
    p[39] = 2;
    if (ext != null) ext.CopyTo(p, 40);
    Write16(p, transport, sport);
    Write16(p, transport + 2, dport);
    Write16(p, transport + 4, (ushort)(8 + payload.Length));
    payload.CopyTo(p, transport + 8);
    Write16(p, transport + 6, UdpChecksumV6(p, transport));
    return p;
}

static byte[] Ext8(byte following) => new byte[] { following, 0, 0, 0, 0, 0, 0, 0 };

static void Write16(byte[] packet, int offset, ushort value) =>
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(offset, 2), value);

static uint Sum16(ReadOnlySpan<byte> data)
{
    uint sum = 0;
    var i = 0;
    for (; i + 1 < data.Length; i += 2) sum += (uint)((data[i] << 8) | data[i + 1]);
    if (i < data.Length) sum += (uint)(data[i] << 8);
    return sum;
}

static ushort Finish(uint sum)
{
    while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
    var checksum = (ushort)~sum;
    return checksum == 0 ? (ushort)0xFFFF : checksum;
}

static ushort UdpChecksumV4(byte[] p, int off)
{
    var length = (int)BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(off + 4, 2));
    var sum = Sum16(p.AsSpan(12, 8)) + 17u + (uint)length + Sum16(p.AsSpan(off, length));
    return Finish(sum);
}

static ushort UdpChecksumV6(byte[] p, int off)
{
    var length = (int)BinaryPrimitives.ReadUInt16BigEndian(p.AsSpan(off + 4, 2));
    var sum = Sum16(p.AsSpan(8, 32)) + (uint)(length >> 16) + (uint)(length & 0xFFFF) + 17u
        + Sum16(p.AsSpan(off, length));
    return Finish(sum);
}

static UdpDecision Hit(UdpInterceptor interceptor, byte[] packet, int ifIndex = 1,
    bool inbound = false, bool lanSide = false)
{
    var captured = new UdpInterceptPacket(packet, ifIndex, inbound, lanSide);
    return interceptor.Intercept(in captured);
}

static (uint Snap, uint Link, List<Record> Records) ReadPcap(string path)
{
    var bytes = ReadAllShared(path);
    if (bytes.Length < 24) return (0, 0, new List<Record>());
    var snap = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(16, 4));
    var link = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(20, 4));
    var records = new List<Record>();
    var offset = 24;
    while (offset + 16 <= bytes.Length)
    {
        var incl = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset + 8, 4));
        if (offset + 16 + incl > bytes.Length) break;
        records.Add(new Record(bytes[(offset + 16)..(offset + 16 + (int)incl)]));
        offset += 16 + (int)incl;
    }
    return (snap, link, records);
}

static byte[] ReadAllShared(string path)
{
    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    using var copy = new MemoryStream();
    fs.CopyTo(copy);
    return copy.ToArray();
}

internal sealed class Record
{
    public Record(byte[] data) => Data = data;
    public byte[] Data { get; }
}

internal sealed class IetfTakePolicy : IQuicPolicy
{
    public int Calls;
    public QuicVersionFamily LastFamily;
    public bool LastFromFlow;
    public UdpFlowState? LastFlow;

    public UdpDecision Decide(in UdpQuicVisit visit)
    {
        Calls++;
        LastFamily = visit.Family;
        LastFromFlow = visit.FromFlow;
        LastFlow = visit.Flow;
        if (visit.Family is not (QuicVersionFamily.IetfV1 or QuicVersionFamily.IetfV2))
            return UdpDecision.Drop;
        visit.Flow.HandlerState ??= new ConnectionState();
        return UdpDecision.ModifyAndTake(new byte[] { 0xAA });
    }

    private sealed class ConnectionState;
}
