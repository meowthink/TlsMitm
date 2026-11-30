using System.Buffers.Binary;
using System.Net;
using Router;

var failures = new List<string>();
var notes = new List<string>();
var checks = 0;
void Expect(bool ok, string what)
{
    checks++;
    if (ok) return;
    failures.Add(what);
    notes.Add($"[nat66check] not ok {what}");
}

var lan = Ula64.Parse("fd12:3456:789a:bcde::/64")!;
var clientA = IPAddress.Parse("fd12:3456:789a:bcde:1111:2222:3333:4444");
var clientB = IPAddress.Parse("fd12:3456:789a:bcde:aaaa:bbbb:cccc:dddd");
var wan = IPAddress.Parse("2001:db8:1:f18::1");
var wanLater = IPAddress.Parse("2001:db8:1:f19::1");
var remote = IPAddress.Parse("2001:db8:ffff::42");
var remote2 = IPAddress.Parse("2001:db8:aaaa::99");
var now = new DateTime(2026, 11, 24, 0, 0, 0, DateTimeKind.Utc);
var clock = new FakeClock(now);
var held = new HashSet<ushort>();
var table = new Nat66(lan, wan, clock.Now, localPorts: _ => held);

var request = Udp(clientA, remote, 40000, 443, [1, 2, 3, 4]);
var original = (byte[])request.Clone();
var snat = table.Translate(request, 10, 10, true);
Expect(snat.Action == NatAction.Snat && table.FlowCount == 1, "a LAN UDP datagram creates one NAT66 mapping");
Expect(ReadIp(request, 8).Equals(wan) && ReadIp(request, 24).Equals(remote),
    "SNAT changes only the source address to the host-owned WAN GUA");
var mapped = BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(40, 2));
Expect(mapped >= NatTable.PortFirst && (mapped & 1) == 0, "the mapped UDP port is in the dynamic range and preserves parity");
Expect(BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(42, 2)) == 443,
    "the remote destination port is untouched");
Expect(ValidChecksum(request), "the rewritten UDP checksum validates over the new IPv6 pseudo-header");
Expect(table.IsMappedPort(17, mapped), "the reverse index names the mapped UDP port");

var secondRemote = Udp(clientA, remote2, 40000, 443, [5, 6]);
Expect(table.Translate(secondRemote, 10, 10, true).Action == NatAction.Snat &&
       BinaryPrimitives.ReadUInt16BigEndian(secondRemote.AsSpan(40, 2)) == mapped,
    "one client tuple keeps its mapping when the remote endpoint changes");
var otherClient = Udp(clientB, remote, 40000, 443, [7]);
Expect(table.Translate(otherClient, 10, 10, true).Action == NatAction.Snat &&
       BinaryPrimitives.ReadUInt16BigEndian(otherClient.AsSpan(40, 2)) != mapped,
    "two clients with the same source port receive different external ports");
Expect(table.FlowCount == 2, "endpoint-independent mapping still keeps one flow per client tuple");

var reply = Udp(remote, wan, 443, mapped, [9, 10, 11]);
var dnat = table.Translate(reply, 10, 10, false);
Expect(dnat.Action == NatAction.Dnat, "a reply to the mapped port takes the DNAT branch");
Expect(ReadIp(reply, 24).Equals(clientA) && BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(42, 2)) == 40000,
    "DNAT restores the client address and original destination port");
Expect(ReadIp(reply, 8).Equals(remote) && BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(40, 2)) == 443,
    "the peer's source endpoint is unchanged");
Expect(ValidChecksum(reply), "the return UDP checksum also validates after address and port restoration");

var tcp = Tcp(clientA, remote, 41000, 443, 0x02);
Expect(table.Translate(tcp, 10, 10, true).Action == NatAction.Snat, "TCP SYN is translated");
var tcpMapped = BinaryPrimitives.ReadUInt16BigEndian(tcp.AsSpan(40, 2));
Expect((tcpMapped & 1) == 0 && ValidChecksum(tcp), "TCP keeps parity and a valid pseudo-header checksum");
var tcpReply = Tcp(remote, wan, 443, tcpMapped, 0x12);
Expect(table.Translate(tcpReply, 10, 10, false).Action == NatAction.Dnat && ValidChecksum(tcpReply),
    "TCP SYN-ACK is returned with a valid checksum");
var fin = Tcp(clientA, remote, 41000, 443, 0x11);
table.Translate(fin, 10, 10, true);
clock.Advance(TimeSpan.FromMinutes(5));
table.Sweep();
Expect(!table.IsMappedPort(6, tcpMapped), "a closing TCP mapping expires on the four-minute transitory timer");

var echo = Icmp(clientA, remote, 128, 0x1234, 7);
Expect(table.Translate(echo, 10, 10, true).Action == NatAction.Snat && ValidChecksum(echo),
    "an Echo Request maps its Identifier and recomputes the ICMPv6 checksum");
var echoMapped = BinaryPrimitives.ReadUInt16BigEndian(echo.AsSpan(44, 2));
var echoReply = Icmp(remote, wan, 129, echoMapped, 7);
Expect(table.Translate(echoReply, 10, 10, false).Action == NatAction.Dnat &&
       BinaryPrimitives.ReadUInt16BigEndian(echoReply.AsSpan(44, 2)) == 0x1234 && ValidChecksum(echoReply),
    "an Echo Reply restores the Identifier and validates its ICMPv6 checksum");

var heldTable = new Nat66(lan, wan, clock.Now, localPorts: _ => new HashSet<ushort> { 49152 });
var heldPacket = Udp(clientA, remote, 40000, 443, [1]);
heldTable.Translate(heldPacket, 10, 10, true);
Expect(BinaryPrimitives.ReadUInt16BigEndian(heldPacket.AsSpan(40, 2)) == 49154 && heldTable.PortHeld > 0,
    "a mapped port held by an IPv6 socket is skipped without losing parity");
var portReadFails = false;
var stablePorts = new LocalPorts(_ =>
{
    if (portReadFails) throw new InvalidOperationException("table unavailable");
    return new HashSet<ushort> { 50000 };
}, ttl: TimeSpan.FromSeconds(5), now: clock.Now);
var heldSnapshot = stablePorts.Held(6);
portReadFails = true;
clock.Advance(TimeSpan.FromSeconds(6));
var refreshRetained = false;
try
{
    refreshRetained = ReferenceEquals(heldSnapshot, stablePorts.Held(6)) && heldSnapshot.Contains(50000);
}
catch (InvalidOperationException)
{
}
Expect(refreshRetained, "a failed host-port refresh retains the last complete snapshot");
var initialReadFailed = false;
try
{
    _ = new LocalPorts(_ => throw new InvalidOperationException("table unavailable"), now: clock.Now).Held(6);
}
catch (InvalidOperationException)
{
    initialReadFailed = true;
}
Expect(initialReadFailed, "an unavailable initial host-port table refuses allocation instead of excluding nothing");
var unavailablePorts = new Nat66(lan, wan, clock.Now,
    localPorts: _ => throw new InvalidOperationException("table unavailable"));
var unavailablePacket = Udp(clientA, remote, 40002, 443, []);
var unavailableOutcome = unavailablePorts.Translate(unavailablePacket, 10, 10, true);
Expect(unavailableOutcome.Action == NatAction.Discard &&
       unavailablePorts.FlowCount == 0 && ReadIp(unavailablePacket, 8).Equals(clientA),
    "an initial host-port-table failure refuses NAT66 allocation without throwing or leaking a half mapping");
Expect(unavailableOutcome.Reason == "NAT66 allocation refused: this host's port table is unavailable",
    "and the refusal names the missing table rather than borrowing the full-pool wording");
var parity = new Nat66(lan, wan, clock.Now);
var oddPacket = Udp(clientA, remote, 41001, 443, []);
var parityOutcome = parity.Translate(oddPacket, 10, 10, true);
var oddMapped = BinaryPrimitives.ReadUInt16BigEndian(oddPacket.AsSpan(40, 2));
Expect(parityOutcome.Action == NatAction.Snat && (oddMapped & 1) == 1 && ValidChecksum(oddPacket),
    "an odd source port receives an odd external port with a valid checksum");
var exhaustedPorts = Enumerable.Range(NatTable.PortFirst, 16384).Where(value => value % 2 == 0)
    .Select(value => (ushort)value).ToArray();
var exhausted = new Nat66(lan, wan, clock.Now, localPorts: _ => exhaustedPorts);
Expect(exhausted.Translate(Udp(clientA, remote, 40000, 443, []), 10, 10, true).Action == NatAction.Discard &&
       exhausted.Exhausted == 1 && exhausted.FlowCount == 0,
    "an exhausted external pool refuses the packet without creating half a mapping");
try
{
    _ = new Nat66(lan, wan, udpIdle: TimeSpan.FromSeconds(119));
    Expect(false, "a UDP lifetime below two minutes is refused");
}
catch (ArgumentOutOfRangeException)
{
    Expect(true, "a UDP lifetime below two minutes is refused");
}

var mappedWan = IPAddress.Parse("::ffff:192.0.2.1");
try
{
    _ = new Nat66(lan, mappedWan);
    Expect(false, "an IPv4-mapped address is refused as the NAT66 WAN address");
}
catch (ArgumentException)
{
    Expect(true, "an IPv4-mapped address is refused as the NAT66 WAN address");
}
var mappedRenewal = new Nat66(lan, wan, clock.Now);
try
{
    mappedRenewal.SetWanAddress(mappedWan);
    Expect(false, "WAN renewal refuses an IPv4-mapped address");
}
catch (ArgumentException)
{
    Expect(true, "WAN renewal refuses an IPv4-mapped address");
}
var mappedDestination = new Nat66(lan, wan, clock.Now);
Expect(mappedDestination.Translate(Udp(clientA, mappedWan, 40001, 443, []), 10, 10, true).Action == NatAction.None &&
       mappedDestination.FlowCount == 0,
    "an IPv4-mapped destination is not forwarded through NAT66");

var renewal = new Nat66(lan, wan, clock.Now);
var beforeRenewal = Udp(clientA, remote, 42000, 443, []);
renewal.Translate(beforeRenewal, 10, 10, true);
var renewalPort = BinaryPrimitives.ReadUInt16BigEndian(beforeRenewal.AsSpan(40, 2));
renewal.SetWanAddress(wanLater);
var afterRenewal = Udp(clientA, remote, 42000, 443, []);
Expect(renewal.Translate(afterRenewal, 10, 10, true).Action == NatAction.Snat &&
       ReadIp(afterRenewal, 8).Equals(wanLater) &&
       BinaryPrimitives.ReadUInt16BigEndian(afterRenewal.AsSpan(40, 2)) == renewalPort,
    "a WAN GUA change moves the source without reallocating endpoint-independent mappings");
Expect(renewal.Translate(Udp(remote, wan, 443, renewalPort, []), 10, 10, false).Action == NatAction.None,
    "the old WAN address is no longer treated as this table's return address");

var renewalFragments = new Nat66(lan, wan, clock.Now);
var renewalDatagram = Udp(clientA, remote, 42001, 443, Enumerable.Range(0, 16).Select(value => (byte)value).ToArray());
var renewalFirst = FragmentV6(clientA, remote, 17, 0x10203041, 0, true, renewalDatagram[40..48]);
var renewalLater = FragmentV6(clientA, remote, 17, 0x10203041, 8, false, renewalDatagram[48..]);
Expect(renewalFragments.Translate(renewalFirst, 10, 10, true).Action == NatAction.Snat,
    "the outbound fragment that seeds the renewal test creates its flow");
var renewalMappedId = FragmentId(renewalFirst);
var renewalMappedPort = BinaryPrimitives.ReadUInt16BigEndian(renewalFirst.AsSpan(48, 2));
var renewalReturn = Udp(remote, wan, 443, renewalMappedPort, Enumerable.Range(0, 16).Select(value => (byte)(value + 32)).ToArray());
var renewalReturnFirst = FragmentV6(remote, wan, 17, 0x10203042, 0, true, renewalReturn[40..48]);
var renewalReturnLater = FragmentV6(remote, wanLater, 17, 0x10203042, 8, false, renewalReturn[48..]);
var renewalReturnCopy = FragmentV6(remote, wanLater, 17, 0x10203042, 8, false, renewalReturn[48..]);
Expect(renewalFragments.Translate(renewalReturnFirst, 10, 10, false).Action == NatAction.Dnat,
    "the return fragment that seeds the renewal test maps back through the flow");
renewalFragments.SetWanAddress(wanLater);
Expect(renewalFragments.Translate(renewalLater, 10, 10, true).Action == NatAction.Snat &&
       ReadIp(renewalLater, 8).Equals(wanLater) && FragmentId(renewalLater) == renewalMappedId,
    "WAN renewal migrates an outbound fragment record to the new source without changing its mapped Identification");
Expect(renewalFragments.Translate(renewalReturnLater, 10, 10, false).Action == NatAction.Dnat &&
       ReadIp(renewalReturnLater, 24).Equals(clientA) && renewalFragments.OwnsDatagram(renewalReturnCopy),
    "WAN renewal also migrates the inbound fragment key so later return fragments still reach the client");

// The renewal rewrites the fragment records, so it has to wait for a translation that is already part-way
// through them. The clock is reached a second time from the fragment-record write, where the flow table's own
// lock is no longer held, so parking there leaves only the lifecycle lock between the two operations.
var translationRelease = new ManualResetEventSlim(false);
var translationInside = new ManualResetEventSlim(false);
var clockReads = 0;
var guarded = new Nat66(lan, wan, now: () =>
{
    if (Interlocked.Increment(ref clockReads) == 2)
    {
        translationInside.Set();
        translationRelease.Wait();
    }
    return clock.Now();
});
var guardedDatagram = Udp(clientA, remote, 42101, 443, new byte[16]);
var guardedPacket = FragmentV6(clientA, remote, 17, 0x10203099, 0, true, guardedDatagram[40..48]);
var translating = Task.Run(() => guarded.Translate(guardedPacket, 10, 10, true));
Expect(translationInside.Wait(TimeSpan.FromSeconds(5)),
    "an in-flight outbound fragment translation reaches its clock holding only the lifecycle lock");
var renewing = Task.Run(() => guarded.SetWanAddress(wanLater));
Expect(!renewing.Wait(TimeSpan.FromMilliseconds(200)),
    "WAN renewal waits for an in-flight translation instead of migrating records underneath it");
translationRelease.Set();
Expect(translating.Wait(TimeSpan.FromSeconds(5)) && renewing.Wait(TimeSpan.FromSeconds(5)) &&
       guarded.WanAddress.Equals(wanLater),
    "both the translation and the renewal complete once the reader leaves, with the new WAN address installed");

var passthrough = new Nat66(lan, wan, clock.Now);
Expect(passthrough.Translate(Udp(clientA, remote, 43000, 443, []), 20, 10, true).Action == NatAction.None,
    "a ULA packet routed back onto the LAN is not rewritten");
Expect(passthrough.Translate(Udp(remote, remote2, 43000, 443, []), 10, 10, true).Action == NatAction.None,
    "a non-ULA source is not rewritten");
Expect(passthrough.Translate(Udp(clientA, lan.Address, 53, 53, []), 10, 10, true).Action == NatAction.None,
    "traffic to the router's own ULA stays local");
Expect(passthrough.Translate(Udp(lan.Address, remote, 53, 443, []), 10, 10, true).Action == NatAction.None,
    "the router's own ULA source is never masqueraded");
Expect(passthrough.Translate(Udp(clientA, IPAddress.Parse("ff02::1"), 54, 54, []), 10, 10, true).Action == NatAction.None,
    "multicast is not a NAT66 forwarding destination");
Expect(passthrough.Translate(V6(clientA, remote, 59, []), 10, 10, true).Action == NatAction.None && passthrough.FlowCount == 0,
    "an unsupported final Next Header creates no mapping");
var wrongDirectionOutbound = Udp(clientA, remote, 43001, 443, []);
var wrongDirectionOutboundBefore = (byte[])wrongDirectionOutbound.Clone();
Expect(passthrough.Translate(wrongDirectionOutbound, 10, 10, false).Action == NatAction.None &&
       wrongDirectionOutbound.AsSpan().SequenceEqual(wrongDirectionOutboundBefore),
    "an outbound-flagged client packet cannot take the inbound reply branch");
var wrongDirectionInbound = Udp(remote, wan, 443, 49997, []);
var wrongDirectionInboundBefore = (byte[])wrongDirectionInbound.Clone();
Expect(passthrough.Translate(wrongDirectionInbound, 10, 10, true).Action == NatAction.None &&
       wrongDirectionInbound.AsSpan().SequenceEqual(wrongDirectionInboundBefore),
    "an inbound-flagged WAN packet cannot take the outbound masquerade branch");
var pref64Destination = IPAddress.Parse("64:ff9b::7f00:1");
var overlap = new Nat66(lan, wan, clock.Now, otherRealm: address => address.Equals(Key(pref64Destination)));
Expect(overlap.Translate(Udp(clientA, pref64Destination, 44000, 443, []), 10, 10, true).Action == NatAction.None &&
       overlap.FlowCount == 0,
    "a destination owned by NAT64 never creates a second NAT66 mapping on the same exit");

var extensionPayload = Options(17, Udp(clientA, remote, 45000, 443, [1, 2, 3, 4, 5, 6])[40..]);
var extension = V6(clientA, remote, 60, extensionPayload);
var extensionOutcome = passthrough.Translate(extension, 10, 10, true);
Expect(extensionOutcome.Action == NatAction.Snat,
    "a Destination Options chain is walked and its transport checksum is recomputed");
Expect(ValidChecksum(extension), "the extension-chain transport checksum covers the whole IPv6 payload");
var optionFragmentPayload = Udp(clientA, remote, 45002, 443, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16])[40..];
var optionFragment = V6(clientA, remote, 60,
    Options(44, FragmentHeader(17, 0x55667788, 0, true, optionFragmentPayload[..8])));
var optionFragmentOutcome = passthrough.Translate(optionFragment, 10, 10, true);
Expect(optionFragmentOutcome.Action == NatAction.Snat && FragmentId(optionFragment) != 0x55667788 &&
       BinaryPrimitives.ReadUInt16BigEndian(optionFragment.AsSpan(56, 2)) != 45002 &&
       BinaryPrimitives.ReadUInt16BigEndian(optionFragment.AsSpan(58, 2)) == 443,
    "Identification is rewritten at the Fragment Header's actual offset after Destination Options");
var routing = V6(clientA, remote, 43, Routing(17, Udp(clientA, remote, 45001, 443, []), segmentsLeft: 1));
Expect(passthrough.Translate(routing, 10, 10, true).Action == NatAction.None,
    "a Routing header with segments left is not rewritten into different semantics");

var fragments = new Nat66(lan, wan, clock.Now);
var whole = Udp(clientA, remote, 46000, 443, Enumerable.Range(0, 40).Select(value => (byte)value).ToArray());
FixChecksum(whole);
var wholeBody = whole[40..];
var first = FragmentV6(clientA, remote, 17, 0x10203040, 0, true, wholeBody[..16]);
var later = FragmentV6(clientA, remote, 17, 0x10203040, 16, false, wholeBody[16..]);
Expect(fragments.Translate(later, 10, 10, true).Action == NatAction.Discard && fragments.Fragments == 1 &&
       ReadIp(later, 8).Equals(clientA),
    "an out-of-order outbound non-first fragment is discarded rather than leaking its ULA source");
Expect(fragments.Translate(first, 10, 10, true).Action == NatAction.Snat && fragments.FragmentCount == 1,
    "the first fragment creates the mapping and records its address rewrite");
var fragmentMapped = BinaryPrimitives.ReadUInt16BigEndian(first.AsSpan(48, 2));
var fragmentMappedId = FragmentId(first);
Expect(fragmentMappedId != 0x10203040 && FragmentId(later) == 0x10203040,
    "the first outbound fragment receives a distinct Identification while later input keeps the original value");
Expect(ReadIp(first, 8).Equals(wan) && ReadIp(later, 8).Equals(clientA),
    "only the first fragment is rewritten before its record exists");
Expect(fragments.Translate(later, 10, 10, true).Action == NatAction.Snat && ReadIp(later, 8).Equals(wan) &&
       FragmentId(later) == fragmentMappedId,
    "the later fragment replays the recorded source rewrite and mapped Identification");
var reassembled = new byte[whole.Length];
whole.AsSpan(0, 40).CopyTo(reassembled);
first.AsSpan(8, 32).CopyTo(reassembled.AsSpan(8));
Array.Copy(first[48..], 0, reassembled, 40, 16);
Array.Copy(later[48..], 0, reassembled, 56, later.Length - 48);
var expectedFragmentWhole = Udp(wan, remote, fragmentMapped, 443, Enumerable.Range(0, 40).Select(value => (byte)value).ToArray());
Expect(reassembled.AsSpan().SequenceEqual(expectedFragmentWhole),
    "the rewritten fragments reassemble into the independently built translated datagram");
Expect(ValidChecksum(reassembled), "the first fragment's incremental update validates over the reassembled datagram");
var returnWhole = Udp(remote, wan, 443, fragmentMapped, Enumerable.Range(0, 40).Select(value => (byte)value).ToArray());
var returnBody = returnWhole[40..];
var returnFirst = FragmentV6(remote, wan, 17, 0x11223344, 0, true, returnBody[..16]);
var returnLater = FragmentV6(remote, wan, 17, 0x11223344, 16, false, returnBody[16..]);
fragments.Translate(returnFirst, 10, 10, false);
var returnedFirstPort = BinaryPrimitives.ReadUInt16BigEndian(returnFirst.AsSpan(50, 2));
Expect(returnedFirstPort == 46000 && ReadIp(returnFirst, 24).Equals(clientA) &&
       FragmentId(returnFirst) == 0x11223344,
    "a first return fragment is mapped back to the client tuple without colliding with another translated source");
Expect(fragments.Translate(returnLater, 10, 10, false).Action == NatAction.Dnat && ReadIp(returnLater, 24).Equals(clientA) &&
       FragmentId(returnLater) == 0x11223344,
    "a later return fragment replays the destination rewrite and preserves its Identification");
var zeroIdFirst = FragmentV6(remote, wan, 17, 0, 0, true, returnBody[..16]);
Expect(fragments.Translate(zeroIdFirst, 10, 10, false).Action == NatAction.Dnat &&
       ReadIp(zeroIdFirst, 24).Equals(clientA) && FragmentId(zeroIdFirst) == 0,
    "an inbound Fragment Identification of zero is valid and is not mistaken for a full record table");
clock.Advance(TimeSpan.FromSeconds(61));
fragments.Sweep();
Expect(fragments.FragmentCount == 0, "fragment rewrite records expire after their bounded reassembly window");

var errors = new Nat66(lan, wan, clock.Now);
var errorRequest = Udp(clientA, remote, 47000, 443, [1, 2, 3]);
errors.Translate(errorRequest, 10, 10, true);
var errorMapped = BinaryPrimitives.ReadUInt16BigEndian(errorRequest.AsSpan(40, 2));
var quoted = (byte[])errorRequest.Clone();
var tooBig = Error(remote, wan, 2, 0, 1280, quoted);
Expect(errors.Translate(tooBig, 10, 10, false).Action == NatAction.IcmpError && ReadIp(tooBig, 24).Equals(clientA),
    "Packet Too Big restores the outer destination to the quoted flow's client");
Expect(ReadIp(tooBig, 56).Equals(clientA) && BinaryPrimitives.ReadUInt16BigEndian(tooBig.AsSpan(88, 2)) == 47000,
    "the quoted source address and port are restored as well");
Expect(ValidChecksum(tooBig) && ValidChecksum(tooBig.AsSpan(48).ToArray()),
    "both the outer ICMPv6 error and the quoted UDP packet carry valid checksums");
var orphanError = Error(remote, wan, 1, 4, 0, Udp(remote, wan, 443, 49999, []));
Expect(errors.Translate(orphanError, 10, 10, false).Action == NatAction.Discard && errors.IcmpErrorsDropped == 1,
    "an error quoting no owned external tuple is discarded rather than delivered to a random local port");

var clientReply = Udp(remote, clientA, 443, 47000, []);
var clientError = Error(clientA, remote, 1, 4, 0, clientReply);
Expect(errors.Translate(clientError, 10, 10, true).Action == NatAction.IcmpError && ReadIp(clientError, 8).Equals(wan),
    "a client-raised error is sent with the host's WAN source");
Expect(ReadIp(clientError, 72).Equals(wan) && BinaryPrimitives.ReadUInt16BigEndian(clientError.AsSpan(90, 2)) == errorMapped,
    "its quoted destination is restored to the mapped form");
Expect(ValidChecksum(clientError) && ValidChecksum(clientError.AsSpan(48).ToArray()),
    "the outbound error and its quoted packet both validate");
var unrelatedError = Error(clientA, remote, 2, 0, 1280, Udp(remote2, remote, 443, 49998, []));
var unrelatedBefore = (byte[])unrelatedError.Clone();
Expect(errors.Translate(unrelatedError, 10, 10, true).Action == NatAction.None &&
       unrelatedError.AsSpan().SequenceEqual(unrelatedBefore),
    "an outbound error quoting no NAT66 flow is passed through unchanged");

var fragmentErrors = new Nat66(lan, wan, clock.Now);
var fragWhole = Udp(clientA, remote, 48000, 443, Enumerable.Range(0, 32).Select(value => (byte)value).ToArray());
FixChecksum(fragWhole);
var errorFirst = FragmentV6(clientA, remote, 17, 0x55667788, 0, true, fragWhole[40..56]);
fragmentErrors.Translate(errorFirst, 10, 10, true);
var errorLater = FragmentV6(clientA, remote, 17, 0x55667788, 16, false, fragWhole[56..]);
fragmentErrors.Translate(errorLater, 10, 10, true);
var quotedLater = (byte[])errorLater.Clone();
var fragmentError = Error(remote, wan, 2, 0, 1280, quotedLater);
Expect(fragmentErrors.Translate(fragmentError, 10, 10, false).Action == NatAction.IcmpError &&
       ReadIp(fragmentError, 24).Equals(clientA) && ReadIp(fragmentError, 56).Equals(clientA),
    "an ICMPv6 error quoting a non-first fragment uses the datagram's fragment record, not invented ports");
Expect(ValidChecksum(fragmentError), "the fragment-quoting ICMPv6 error itself validates");

var partialErrorTable = new Nat66(lan, wan, clock.Now);
var partialRequest = Udp(clientA, remote, 47500, 443, [1, 2, 3, 4]);
partialErrorTable.Translate(partialRequest, 10, 10, true);
var partialWhole = Error(remote, wan, 2, 0, 1280, partialRequest);
var partialFirst = FragmentV6(remote, wan, 58, 0x13579bdf, 0, true, partialWhole[40..96]);
var partialLater = FragmentV6(remote, wan, 58, 0x13579bdf, 56, false, partialWhole[96..]);
Expect(partialErrorTable.Translate(partialFirst, 10, 10, false).Action == NatAction.IcmpError &&
       ReadIp(partialFirst, 24).Equals(clientA),
    "a first ICMPv6-error fragment translates its outer and quoted addressing");
Expect(partialErrorTable.FragmentCount == 1,
    "a first ICMPv6-error fragment records its outer rewrite");
var partialLaterOutcome = partialErrorTable.Translate(partialLater, 10, 10, false);
Expect(partialLaterOutcome.Action == NatAction.IcmpError,
    "a later ICMPv6-error fragment takes the recorded rewrite action");
Expect(ReadIp(partialLater, 24).Equals(clientA) && FragmentId(partialLater) == 0x13579bdf,
    "a later ICMPv6-error fragment replays the outer destination rewrite and preserves its Identification");
var restoredQuote = (byte[])partialRequest.Clone();
clientA.GetAddressBytes().CopyTo(restoredQuote, 8);
BinaryPrimitives.WriteUInt16BigEndian(restoredQuote.AsSpan(40, 2), 47500);
FixChecksum(restoredQuote);
var expectedPartial = Error(remote, clientA, 2, 0, 1280, restoredQuote);
var reassembledPartial = new byte[expectedPartial.Length];
expectedPartial.AsSpan(0, 40).CopyTo(reassembledPartial);
partialFirst.AsSpan(48, 56).CopyTo(reassembledPartial.AsSpan(40));
partialLater.AsSpan(48).CopyTo(reassembledPartial.AsSpan(96));
Expect(reassembledPartial.AsSpan().SequenceEqual(expectedPartial) && ValidChecksum(reassembledPartial),
    "the incrementally folded ICMPv6-error fragments reassemble with a valid checksum");
Expect(BinaryPrimitives.ReadUInt16BigEndian(reassembledPartial.AsSpan(88, 2)) == 47500,
    "the reassembled error quote keeps the client's original port");

var outboundPartialTable = new Nat66(lan, wan, clock.Now);
var outboundPartialRequest = Udp(clientA, remote, 47600, 443, [5, 6]);
outboundPartialTable.Translate(outboundPartialRequest, 10, 10, true);
var outboundPartialMapped = BinaryPrimitives.ReadUInt16BigEndian(outboundPartialRequest.AsSpan(40, 2));
var outboundPartialQuote = Udp(remote, clientA, 443, 47600, []);
var outboundPartialWhole = Error(clientA, remote, 1, 4, 0, outboundPartialQuote);
var outboundPartialFirst = FragmentV6(clientA, remote, 58, 0x02468ace, 0, true, outboundPartialWhole[40..96]);
var outboundPartialLater = FragmentV6(clientA, remote, 58, 0x02468ace, 56, false, outboundPartialWhole[96..]);
Expect(outboundPartialTable.Translate(outboundPartialFirst, 10, 10, true).Action == NatAction.IcmpError &&
       ReadIp(outboundPartialFirst, 8).Equals(wan),
    "a first outbound ICMPv6-error fragment translates its outer source");
var outboundErrorMappedId = FragmentId(outboundPartialFirst);
Expect(outboundErrorMappedId != 0x02468ace,
    "an outbound ICMPv6-error fragment also receives a collision-free Identification");
Expect(outboundPartialTable.Translate(outboundPartialLater, 10, 10, true).Action == NatAction.IcmpError &&
       ReadIp(outboundPartialLater, 8).Equals(wan) && FragmentId(outboundPartialLater) == outboundErrorMappedId,
    "later outbound ICMPv6-error fragments replay the outer source rewrite and mapped Identification");
var outboundRestoredQuote = (byte[])outboundPartialQuote.Clone();
wan.GetAddressBytes().CopyTo(outboundRestoredQuote, 24);
BinaryPrimitives.WriteUInt16BigEndian(outboundRestoredQuote.AsSpan(42, 2), outboundPartialMapped);
FixChecksum(outboundRestoredQuote);
var expectedOutboundPartial = Error(wan, remote, 1, 4, 0, outboundRestoredQuote);
var reassembledOutboundPartial = new byte[expectedOutboundPartial.Length];
expectedOutboundPartial.AsSpan(0, 40).CopyTo(reassembledOutboundPartial);
outboundPartialFirst.AsSpan(48, 56).CopyTo(reassembledOutboundPartial.AsSpan(40));
outboundPartialLater.AsSpan(48).CopyTo(reassembledOutboundPartial.AsSpan(96));
Expect(reassembledOutboundPartial.AsSpan().SequenceEqual(expectedOutboundPartial) &&
       ValidChecksum(reassembledOutboundPartial),
    "outbound ICMPv6-error fragments reassemble with valid outer and quoted checksums");
outboundPartialTable.SetWanAddress(wanLater);
var renewedErrorLater = FragmentV6(clientA, remote, 58, 0x02468ace, 56, false, outboundPartialWhole[96..]);
Expect(outboundPartialTable.Translate(renewedErrorLater, 10, 10, true).Action == NatAction.IcmpError &&
       ReadIp(renewedErrorLater, 8).Equals(wanLater) && FragmentId(renewedErrorLater) == outboundErrorMappedId,
    "WAN renewal migrates an outbound ICMPv6-error fragment's source and retains its mapped Identification");

var timers = new Nat66(lan, wan, clock.Now, udpIdle: TimeSpan.FromSeconds(300));
var timed = Udp(clientA, remote, 49000, 443, []);
timers.Translate(timed, 10, 10, true);
var timedPort = BinaryPrimitives.ReadUInt16BigEndian(timed.AsSpan(40, 2));
clock.Advance(TimeSpan.FromSeconds(299));
timers.Sweep();
Expect(timers.IsMappedPort(17, timedPort), "UDP state survives until its configured idle deadline");
clock.Advance(TimeSpan.FromSeconds(1));
timers.Sweep();
Expect(!timers.IsMappedPort(17, timedPort) && timers.FlowCount == 0,
    "the sweep removes both directions of an expired UDP mapping");
var inboundTimer = new Nat66(lan, wan, clock.Now, udpIdle: TimeSpan.FromSeconds(300));
var inboundFirst = Udp(clientA, remote, 49001, 443, []);
inboundTimer.Translate(inboundFirst, 10, 10, true);
var inboundPort = BinaryPrimitives.ReadUInt16BigEndian(inboundFirst.AsSpan(40, 2));
clock.Advance(TimeSpan.FromSeconds(250));
Expect(inboundTimer.Translate(Udp(remote, wan, 443, inboundPort, []), 10, 10, false).Action == NatAction.Dnat,
    "an inbound UDP reply still translates through the existing mapping");
clock.Advance(TimeSpan.FromSeconds(50));
inboundTimer.Sweep();
Expect(!inboundTimer.IsMappedPort(17, inboundPort),
    "inbound TCP/UDP traffic does not refresh the outbound mapping timer (RFC 7857 §7)");
var outboundTimer = new Nat66(lan, wan, clock.Now, udpIdle: TimeSpan.FromSeconds(300));
var outboundFirst = Udp(clientA, remote, 49002, 443, []);
outboundTimer.Translate(outboundFirst, 10, 10, true);
var outboundPort = BinaryPrimitives.ReadUInt16BigEndian(outboundFirst.AsSpan(40, 2));
clock.Advance(TimeSpan.FromSeconds(250));
outboundTimer.Translate(Udp(clientA, remote, 49002, 443, []), 10, 10, true);
clock.Advance(TimeSpan.FromSeconds(50));
outboundTimer.Sweep();
Expect(outboundTimer.IsMappedPort(17, outboundPort),
    "outbound TCP/UDP traffic still refreshes the mapping timer");
Expect(passthrough.Translate(new byte[39], 10, 10, true).Action == NatAction.None &&
       passthrough.Translate(V6(clientA, remote, 17, []), 10, 10, true).Action == NatAction.None,
    "truncated headers are declined without throwing or allocating state");
var ceiling = new Nat66(lan, wan, clock.Now);
var ceilingBody = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
var ceilingWhole = Udp(clientA, remote, 50000, 443, ceilingBody);
FixChecksum(ceilingWhole);
ushort ceilingMappedPort = 0;
for (var id = 0; id < Nat66.FragmentCeiling; id++)
{
    var ceilingFirst = FragmentV6(clientA, remote, 17, (uint)id, 0, true, ceilingWhole[40..48]);
    ceiling.Translate(ceilingFirst, 10, 10, true);
    if (id == 0) ceilingMappedPort = BinaryPrimitives.ReadUInt16BigEndian(ceilingFirst.AsSpan(48, 2));
}
Expect(ceiling.FragmentCount == Nat66.FragmentCeiling,
    "fragment records stop at their configured ceiling rather than growing without bound");
var overCeiling = FragmentV6(clientA, remote, 17, uint.MaxValue, 0, true, ceilingWhole[40..48]);
var overCeilingBefore = (byte[])overCeiling.Clone();
Expect(ceiling.Translate(overCeiling, 10, 10, true).Action == NatAction.Discard &&
       overCeiling.AsSpan().SequenceEqual(overCeilingBefore) && ceiling.FragmentCount == Nat66.FragmentCeiling,
    "a first fragment beyond the ceiling is refused unchanged instead of being half-translated");
var overCeilingLater = FragmentV6(clientA, remote, 17, uint.MaxValue, 8, false, ceilingWhole[48..]);
var overCeilingLaterBefore = (byte[])overCeilingLater.Clone();
Expect(ceiling.Translate(overCeilingLater, 10, 10, true).Action == NatAction.Discard &&
       overCeilingLater.AsSpan().SequenceEqual(overCeilingLaterBefore),
    "a later fragment of a refused outbound datagram is discarded unchanged rather than leaking its ULA source");
var ceilingReturnWhole = Udp(remote, wan, 443, ceilingMappedPort, ceilingBody);
FixChecksum(ceilingReturnWhole);
var overCeilingReturn = FragmentV6(remote, wan, 17, uint.MaxValue - 1, 0, true, ceilingReturnWhole[40..48]);
var overCeilingReturnBefore = (byte[])overCeilingReturn.Clone();
Expect(ceiling.Translate(overCeilingReturn, 10, 10, false).Action == NatAction.Discard &&
       overCeilingReturn.AsSpan().SequenceEqual(overCeilingReturnBefore),
    "a first inbound fragment beyond the ceiling is refused unchanged instead of being half-translated");
Expect(ceiling.OwnsDatagram(overCeilingReturn),
    "the refused inbound first fragment still belongs to a mapped datagram so the reply leg discards it");

var collision = new Nat66(lan, wan, clock.Now);
var collisionWhole = Udp(clientA, remote, 50001, 443, Enumerable.Range(0, 24).Select(value => (byte)value).ToArray());
FixChecksum(collisionWhole);
var collisionOther = Udp(clientB, remote, 50002, 443, Enumerable.Range(0, 24).Select(value => (byte)value).ToArray());
FixChecksum(collisionOther);
var collisionFirstA = FragmentV6(clientA, remote, 17, 0x778899aa, 0, true, collisionWhole[40..48]);
var collisionFirstB = FragmentV6(clientB, remote, 17, 0x778899aa, 0, true, collisionOther[40..48]);
Expect(collision.Translate(collisionFirstA, 10, 10, true).Action == NatAction.Snat &&
       collision.Translate(collisionFirstB, 10, 10, true).Action == NatAction.Snat,
    "both colliding input fragment streams create their mappings before their Identification is compared");
var collisionLaterA = FragmentV6(clientA, remote, 17, 0x778899aa, 8, false, collisionWhole[48..]);
var collisionLaterB = FragmentV6(clientB, remote, 17, 0x778899aa, 8, false, collisionOther[48..]);
var collisionIdA = FragmentId(collisionFirstA);
var collisionIdB = FragmentId(collisionFirstB);
Expect(collisionIdA != collisionIdB && collisionIdA != 0x778899aa && collisionIdB != 0x778899aa,
    "N:1 source merging gives the two outbound fragment streams distinct Identifications (RFC 8200 §4.5)");
Expect(collision.Translate(collisionLaterA, 10, 10, true).Action == NatAction.Snat &&
       collision.Translate(collisionLaterB, 10, 10, true).Action == NatAction.Snat &&
       FragmentId(collisionLaterA) == collisionIdA && FragmentId(collisionLaterB) == collisionIdB,
    "each later fragment keeps its own stream's mapped Identification");
var collisionQuoteA = (byte[])collisionLaterA.Clone();
var collisionQuoteB = (byte[])collisionLaterB.Clone();
var mappedErrorA = Error(remote, wan, 2, 0, 1280, collisionQuoteA);
var mappedErrorB = Error(remote, wan, 2, 0, 1280, collisionQuoteB);
Expect(collision.Translate(mappedErrorA, 10, 10, false).Action == NatAction.IcmpError &&
       ReadIp(mappedErrorA, 56).Equals(clientA),
    "an error quoting one translated fragment selects that stream by its mapped Identification");
Expect(collision.Translate(mappedErrorB, 10, 10, false).Action == NatAction.IcmpError &&
       ReadIp(mappedErrorB, 56).Equals(clientB),
    "the other colliding input stream remains independently selectable after translation");

var crossDirection = new Nat66(lan, wan, clock.Now);
var crossOutWhole = Udp(clientA, remote, 50500, 443, Enumerable.Range(0, 16).Select(value => (byte)value).ToArray());
FixChecksum(crossOutWhole);
var crossOutFirst = FragmentV6(clientA, remote, 17, 0x2468ace0, 0, true, crossOutWhole[40..48]);
var crossOutLater = FragmentV6(clientA, remote, 17, 0x2468ace0, 8, false, crossOutWhole[48..]);
crossDirection.Translate(crossOutFirst, 10, 10, true);
crossDirection.Translate(crossOutLater, 10, 10, true);
var crossBQuery = Udp(clientB, remote, 50501, 443, []);
crossDirection.Translate(crossBQuery, 10, 10, true);
var crossBPort = BinaryPrimitives.ReadUInt16BigEndian(crossBQuery.AsSpan(40, 2));
var crossInWhole = Udp(remote, wan, 443, crossBPort, Enumerable.Range(0, 16).Select(value => (byte)value).ToArray());
var crossInFirst = FragmentV6(remote, wan, 17, 0x2468ace0, 0, true, crossInWhole[40..48]);
crossDirection.Translate(crossInFirst, 10, 10, false);
var crossError = Error(remote, wan, 2, 0, 1280, crossOutLater);
Expect(crossDirection.Translate(crossError, 10, 10, false).Action == NatAction.IcmpError &&
       ReadIp(crossError, 56).Equals(clientA) && ValidChecksum(crossError),
    "opposite-direction fragment records sharing identification do not steal an outbound error quote");

var icmpTimer = new Nat66(lan, wan, clock.Now);
var timedEcho = Icmp(clientA, remote, 128, 0x3456, 1);
icmpTimer.Translate(timedEcho, 10, 10, true);
var timedEchoMapped = BinaryPrimitives.ReadUInt16BigEndian(timedEcho.AsSpan(44, 2));
clock.Advance(TimeSpan.FromSeconds(50));
var echoError = Error(remote, wan, 2, 0, 1280, timedEcho);
Expect(icmpTimer.Translate(echoError, 10, 10, false).Action == NatAction.IcmpError,
    "an error quoting an Echo Request is translated through its Identifier mapping");
clock.Advance(TimeSpan.FromSeconds(10));
icmpTimer.Sweep();
Expect(!icmpTimer.IsMappedPort(58, timedEchoMapped),
    "an ICMPv6 error does not refresh the query's sixty-second lifetime");

// RFC 5508 REQ-2's sixty seconds is a quiet-period timer, so a client that keeps asking keeps the mapping
// its next answer will be returned to. Ping is the whole reason this leg matters: a mapping dropped between
// two requests would send the second answer to a reverse key that no longer exists.
var echoTimer = new Nat66(lan, wan, clock.Now);
var firstPing = Icmp(clientA, remote, 128, 0x5678, 1);
echoTimer.Translate(firstPing, 10, 10, true);
var pingMapped = BinaryPrimitives.ReadUInt16BigEndian(firstPing.AsSpan(44, 2));
clock.Advance(TimeSpan.FromSeconds(50));
var secondPing = Icmp(clientA, remote, 128, 0x5678, 2);
Expect(echoTimer.Translate(secondPing, 10, 10, true).Action == NatAction.Snat &&
       BinaryPrimitives.ReadUInt16BigEndian(secondPing.AsSpan(44, 2)) == pingMapped,
    "a second Echo Request with the same Identifier is mapped to the port the first one got");
clock.Advance(TimeSpan.FromSeconds(50));
echoTimer.Sweep();
Expect(echoTimer.IsMappedPort(58, pingMapped),
    "the request that came fifty seconds after the first restarts the query's sixty-second lifetime");
clock.Advance(TimeSpan.FromSeconds(9));
echoTimer.Sweep();
Expect(echoTimer.IsMappedPort(58, pingMapped),
    "the mapping is still there to receive an answer fifty-nine seconds after the last request");
clock.Advance(TimeSpan.FromSeconds(1));
echoTimer.Sweep();
Expect(!echoTimer.IsMappedPort(58, pingMapped),
    "a full minute without a request hands the Identifier back");

var tcpTimer = new Nat66(lan, wan, clock.Now);
var syn = Tcp(clientA, remote, 51000, 443, 0x02);
tcpTimer.Translate(syn, 10, 10, true);
var synMapped = BinaryPrimitives.ReadUInt16BigEndian(syn.AsSpan(40, 2));
clock.Advance(TimeSpan.FromMinutes(4));
tcpTimer.Sweep();
Expect(tcpTimer.IsMappedPort(6, synMapped),
    "an established TCP mapping does not use the four-minute closing timer");
clock.Advance(TimeSpan.FromMinutes(120));
tcpTimer.Sweep();
Expect(!tcpTimer.IsMappedPort(6, synMapped), "an established TCP mapping expires at its 124-minute boundary");
var finTimer = new Nat66(lan, wan, clock.Now);
var closing = Tcp(clientA, remote, 51001, 443, 0x01);
finTimer.Translate(closing, 10, 10, true);
var closingMapped = BinaryPrimitives.ReadUInt16BigEndian(closing.AsSpan(40, 2));
clock.Advance(TimeSpan.FromMinutes(4) - TimeSpan.FromMilliseconds(1));
finTimer.Sweep();
Expect(finTimer.IsMappedPort(6, closingMapped), "FIN or RST state survives until the four-minute deadline");
clock.Advance(TimeSpan.FromMilliseconds(1));
finTimer.Sweep();
Expect(!finTimer.IsMappedPort(6, closingMapped), "FIN or RST state expires at the four-minute deadline");
var reuseTimer = new Nat66(lan, wan, clock.Now);
var reuseFin = Tcp(clientA, remote, 51002, 443, 0x11);
reuseTimer.Translate(reuseFin, 10, 10, true);
var reuseMapped = BinaryPrimitives.ReadUInt16BigEndian(reuseFin.AsSpan(40, 2));
clock.Advance(TimeSpan.FromMinutes(1));
var reusedSyn = Tcp(clientA, remote, 51002, 443, 0x02);
Expect(reuseTimer.Translate(reusedSyn, 10, 10, true).Action == NatAction.Snat &&
       BinaryPrimitives.ReadUInt16BigEndian(reusedSyn.AsSpan(40, 2)) == reuseMapped,
    "a fresh SYN reuses a closing tuple's endpoint-independent mapping");
clock.Advance(TimeSpan.FromMinutes(5));
reuseTimer.Sweep();
Expect(reuseTimer.IsMappedPort(6, reuseMapped),
    "a fresh SYN clears the previous connection's four-minute closing timer");

var ownership = new Nat66(lan, wan, clock.Now, otherRealm: address => address.Equals(Key(pref64Destination)));
var owned = Udp(clientA, remote, 52000, 443, []);
ownership.Translate(owned, 10, 10, true);
var ownedPort = BinaryPrimitives.ReadUInt16BigEndian(owned.AsSpan(40, 2));
Expect(!ownership.OwnsDatagram(owned) &&
       ownership.OwnsDatagram(Udp(remote, wan, 443, ownedPort, [])),
    "OwnsDatagram recognizes only the inbound external form of a mapped flow");
Expect(!ownership.OwnsDatagram(Udp(remote, wan, 443, 51999, [])),
    "OwnsDatagram rejects an unmapped destination port addressed to the WAN GUA");
Expect(!ownership.OwnsDatagram(Udp(remote, remote2, 443, ownedPort, [])),
    "OwnsDatagram rejects a mapped port when the packet is not addressed to this table's WAN GUA");
Expect(!ownership.OwnsDatagram(V6(remote, wan, 59, [])),
    "OwnsDatagram rejects unsupported protocols even when their destination is the WAN GUA");
var ownedFirst = FragmentV6(clientA, remote, 17, 0x1234abcd, 0, true, [1, 2, 3, 4, 5, 6, 7, 8]);
ownership.Translate(ownedFirst, 10, 10, true);
var ownedReturnWhole = Udp(remote, wan, 443, ownedPort, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
var ownedReturnFirst = FragmentV6(remote, wan, 17, 0x1234abcd, 0, true, ownedReturnWhole[40..48]);
var ownsReturnFirst = (byte[])ownedReturnFirst.Clone();
ownership.Translate(ownedReturnFirst, 10, 10, false);
Expect(!ownership.OwnsDatagram(ownedFirst) && ownership.OwnsDatagram(ownsReturnFirst) &&
       ownership.OwnsDatagram(FragmentV6(remote, wan, 17, 0x1234abcd, 8, false, [9, 10, 11, 12, 13, 14, 15, 16])),
    "OwnsDatagram recognizes both recorded first and later translated fragments");

for (var length = 0; length < 8; length++)
{
    var malformed = V6(remote, wan, 58, Enumerable.Repeat((byte)1, length).ToArray());
    Expect(ownership.Translate(malformed, 10, 10, false).Action == NatAction.None,
        $"a {length}-octet ICMPv6 error is discarded without reading past its payload");
}
Expect(ownership.Translate(Error(remote, wan, 2, 0, 1280, []), 10, 10, false).Action == NatAction.Discard,
    "an ICMPv6 error with no quoted IPv6 header is discarded");
Expect(ownership.Translate(Error(remote, wan, 2, 0, 1280, Udp(remote, wan, 443, ownedPort, [])[..47]), 10, 10, false)
       .Action == NatAction.Discard,
    "an error with only a partial quoted transport header is discarded");
Expect(ownership.Translate(Error(remote, wan, 2, 0, 1280, V6(remote, wan, 59, [])), 10, 10, false).Action == NatAction.Discard,
    "an error quoting an unsupported transport protocol is discarded");

var zeroChecksum = Udp(clientA, remote, 53000, 443, [1, 2, 3]);
BinaryPrimitives.WriteUInt16BigEndian(zeroChecksum.AsSpan(46, 2), 0);
Expect(passthrough.Translate(zeroChecksum, 10, 10, true).Action == NatAction.None &&
       BinaryPrimitives.ReadUInt16BigEndian(zeroChecksum.AsSpan(46, 2)) == 0,
    "a zero-checksum UDP datagram is refused without being made valid by NAT66");

Expect(original.AsSpan().SequenceEqual(Udp(clientA, remote, 40000, 443, [1, 2, 3, 4])),
    "the independent fixture builder remains deterministic");

var returnCollision = new Nat66(lan, wan, clock.Now);
var returnQueryA = Udp(clientA, remote, 54000, 443, []);
var returnQueryB = Udp(clientB, remote, 54001, 443, []);
returnCollision.Translate(returnQueryA, 10, 10, true);
returnCollision.Translate(returnQueryB, 10, 10, true);
var returnPortA = BinaryPrimitives.ReadUInt16BigEndian(returnQueryA.AsSpan(40, 2));
var returnPortB = BinaryPrimitives.ReadUInt16BigEndian(returnQueryB.AsSpan(40, 2));
var collisionBody = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
var returnWholeA = Udp(remote, wan, 443, returnPortA, collisionBody);
var returnWholeB = Udp(remote, wan, 443, returnPortB, collisionBody);
var returnCollisionFirstA = FragmentV6(remote, wan, 17, 0x99aabbcc, 0, true, returnWholeA[40..48]);
var returnCollisionFirstB = FragmentV6(remote, wan, 17, 0x99aabbcc, 0, true, returnWholeB[40..48]);
returnCollision.Translate(returnCollisionFirstA, 10, 10, false);
returnCollision.Translate(returnCollisionFirstB, 10, 10, false);
var returnCollisionLaterA = FragmentV6(remote, wan, 17, 0x99aabbcc, 8, false, returnWholeA[48..]);
var returnCollisionLaterB = FragmentV6(remote, wan, 17, 0x99aabbcc, 8, false, returnWholeB[48..]);
Expect(returnCollision.Translate(returnCollisionLaterA, 10, 10, false).Action == NatAction.None &&
       ReadIp(returnCollisionLaterA, 24).Equals(wan),
    "an inbound fragment Identification shared by two clients is left unchanged instead of redirected");
Expect(returnCollision.Translate(returnCollisionLaterB, 10, 10, false).Action == NatAction.None &&
       ReadIp(returnCollisionLaterB, 24).Equals(wan),
    "neither side of an ambiguous inbound fragment stream is assigned to the other client");

Expect(!ownership.OwnsDatagram(orphanError),
    "OwnsDatagram rejects an ICMPv6 error that quotes no mapped flow");
var forwardFilter = Nat66.ForwardFilter;
Expect(forwardFilter == "ipv6",
    "the NAT66 forward filter admits every IPv6 packet so extension headers cannot hide fragments");
Expect(CompilesFilter(forwardFilter, TlsMitm.WinDivertPInvoke.Layer.Forward, out var forwardFilterError),
    $"WinDivert compiles the NAT66 fragment-aware Forward filter: {forwardFilterError}");
var replyFilter = Nat66.ReplyFilter(wan);
Expect(replyFilter.Contains("ipv6.NextHdr == 44") && replyFilter.Contains("not impostor"),
    "the NAT66 reply filter admits fragment headers and excludes reinjected packets");
Expect(CompilesFilter(replyFilter, TlsMitm.WinDivertPInvoke.Layer.Network, out var filterError),
    $"WinDivert compiles the NAT66 fragment-aware Network filter: {filterError}");

using var readerEntered = new ManualResetEventSlim(false);
using var releaseReader = new ManualResetEventSlim(false);
var concurrent = new Nat66(lan, wan, clock.Now, localPorts: _ =>
{
    readerEntered.Set();
    releaseReader.Wait();
    return Array.Empty<ushort>();
});
var inFlight = Udp(clientA, remote, 55000, 443, []);
var translation = Task.Run(() => concurrent.Translate(inFlight, 10, 10, true));
Expect(readerEntered.Wait(TimeSpan.FromSeconds(2)), "a translation reaches host-held-port discovery");
var renewalTask = Task.Run(() => concurrent.SetWanAddress(wanLater));
Expect(!renewalTask.Wait(TimeSpan.FromMilliseconds(100)),
    "a WAN address change waits for an in-flight translation instead of splitting its source and checksum");
releaseReader.Set();
Expect(translation.Wait(TimeSpan.FromSeconds(2)) && renewalTask.Wait(TimeSpan.FromSeconds(2)),
    "translation and renewal both finish once the port-table read is released");
Expect(ReadIp(inFlight, 8).Equals(wan) && concurrent.WanAddress.Equals(wanLater) && ValidChecksum(inFlight),
    "the in-flight packet keeps one coherent source address and the next translation sees the renewed one");

foreach (var failure in failures) Console.WriteLine($"[nat66check]   {failure}");
Console.WriteLine(failures.Count == 0
    ? $"[nat66check] PASS - {checks} NAT66 assertions"
    : $"[nat66check] FAIL ({failures.Count})");
return failures.Count == 0 ? 0 : 1;

static bool CompilesFilter(string filter, TlsMitm.WinDivertPInvoke.Layer layer, out string? error)
{
    unsafe
    {
        var compiled = stackalloc byte[4096];
        var ok = TlsMitm.WinDivertPInvoke.WinDivertHelperCompileFilter(
            filter, layer, compiled, 4096, out var at, out _);
        error = ok ? null : System.Runtime.InteropServices.Marshal.PtrToStringAnsi(at);
        return ok;
    }
}

static UInt128 Key(IPAddress address) => BinaryPrimitives.ReadUInt128BigEndian(address.GetAddressBytes());
static IPAddress ReadIp(ReadOnlySpan<byte> packet, int offset) => new(packet.Slice(offset, 16).ToArray());
static byte[] V6(IPAddress source, IPAddress destination, byte next, byte[] payload)
{
    var packet = new byte[40 + payload.Length];
    packet[0] = 0x60;
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
    packet[6] = next;
    packet[7] = 64;
    source.GetAddressBytes().CopyTo(packet, 8);
    destination.GetAddressBytes().CopyTo(packet, 24);
    payload.CopyTo(packet, 40);
    return packet;
}
static uint FragmentId(ReadOnlySpan<byte> packet)
{
    var next = packet[6];
    var offset = 40;
    while (next != 44)
    {
        var following = packet[offset];
        offset += (packet[offset + 1] + 1) * 8;
        next = following;
    }
    return BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
}
static byte[] Udp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte[] data)
{
    var payload = new byte[8 + data.Length];
    BinaryPrimitives.WriteUInt16BigEndian(payload, sourcePort);
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(2, 2), destinationPort);
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(4, 2), (ushort)payload.Length);
    data.CopyTo(payload, 8);
    var packet = V6(source, destination, 17, payload);
    FixChecksum(packet);
    return packet;
}
static byte[] Tcp(IPAddress source, IPAddress destination, ushort sourcePort, ushort destinationPort, byte flags)
{
    var payload = new byte[20];
    BinaryPrimitives.WriteUInt16BigEndian(payload, sourcePort);
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(2, 2), destinationPort);
    payload[12] = 0x50;
    payload[13] = flags;
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(16, 2), 4096);
    var packet = V6(source, destination, 6, payload);
    FixChecksum(packet);
    return packet;
}
static byte[] Icmp(IPAddress source, IPAddress destination, byte type, ushort id, ushort sequence)
{
    var payload = new byte[8];
    payload[0] = type;
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(4, 2), id);
    BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(6, 2), sequence);
    var packet = V6(source, destination, 58, payload);
    FixChecksum(packet);
    return packet;
}
static byte[] Error(IPAddress source, IPAddress destination, byte type, byte code, uint word, byte[] quote)
{
    var payload = new byte[8 + quote.Length];
    payload[0] = type;
    payload[1] = code;
    BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4, 4), word);
    quote.CopyTo(payload, 8);
    var packet = V6(source, destination, 58, payload);
    FixChecksum(packet);
    return packet;
}
static byte[] Options(byte following, byte[] payload) => Extension(following, payload);
static byte[] Routing(byte following, byte[] payload, byte segmentsLeft)
{
    var extension = Extension(following, payload);
    extension[3] = segmentsLeft;
    return extension;
}
static byte[] Extension(byte following, byte[] payload)
{
    var extension = new byte[8 + payload.Length];
    extension[0] = following;
    payload.CopyTo(extension, 8);
    return extension;
}
static byte[] FragmentV6(IPAddress source, IPAddress destination, byte following, uint id, int offset,
    bool more, byte[] payload) => V6(source, destination, 44, FragmentHeader(following, id, offset, more, payload));
static byte[] FragmentHeader(byte following, uint id, int offset, bool more, byte[] payload)
{
    var fragment = new byte[8 + payload.Length];
    fragment[0] = following;
    BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(2, 2), (ushort)((offset / 8) << 3 | (more ? 1 : 0)));
    BinaryPrimitives.WriteUInt32BigEndian(fragment.AsSpan(4, 4), id);
    payload.CopyTo(fragment, 8);
    return fragment;
}
static int TransportOffset(ReadOnlySpan<byte> packet)
{
    var next = packet[6];
    var offset = 40;
    while (next is 0 or 43 or 44 or 60)
    {
        var following = packet[offset];
        offset += next == 44 ? 8 : (packet[offset + 1] + 1) * 8;
        next = following;
    }
    return offset;
}
static void FixChecksum(Span<byte> packet)
{
    var transport = TransportOffset(packet);
    var protocol = ProtocolAt(packet, transport);
    var field = protocol switch { 6 => transport + 16, 17 => transport + 6, 58 => transport + 2, _ => -1 };
    if (field < 0) return;
    BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(field, 2), 0);
    BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(field, 2), Checksum(packet, transport));
}
static ushort Checksum(ReadOnlySpan<byte> packet, int transport)
{
    uint sum = 0;
    for (var i = 0; i < 16; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(8 + i, 2));
    for (var i = 0; i < 16; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(24 + i, 2));
    var length = packet.Length - transport;
    sum += (ushort)length;
    sum += ProtocolAt(packet, transport);
    for (var i = transport; i < packet.Length; i += 2)
        sum += i + 1 < packet.Length ? BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2)) : (ushort)(packet[i] << 8);
    while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
    return (ushort)~sum;
}
static byte ProtocolAt(ReadOnlySpan<byte> packet, int transport)
{
    var next = packet[6];
    var offset = 40;
    while (offset < transport)
    {
        var following = packet[offset];
        offset += next == 44 ? 8 : (packet[offset + 1] + 1) * 8;
        next = following;
    }
    return next;
}
static bool ValidChecksum(ReadOnlySpan<byte> packet)
{
    if (packet.Length < 48) return false;
    var transport = TransportOffset(packet);
    if (transport + 8 > packet.Length) return false;
    return SumWords(packet, transport) == 0xFFFF;
}
static ushort SumWords(ReadOnlySpan<byte> packet, int transport)
{
    uint sum = 0;
    for (var i = 0; i < 16; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(8 + i, 2));
    for (var i = 0; i < 16; i += 2) sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(24 + i, 2));
    var length = packet.Length - transport;
    sum += (ushort)length;
    sum += ProtocolAt(packet, transport);
    for (var i = transport; i < packet.Length; i += 2)
        sum += i + 1 < packet.Length ? BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2)) : (ushort)(packet[i] << 8);
    while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
    return (ushort)sum;
}
sealed class FakeClock
{
    private DateTime _now;
    public FakeClock(DateTime now) => _now = now;
    public DateTime Now() => _now;
    public void Advance(TimeSpan amount) => _now += amount;
}
