using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Router;

// Stateful N:1 IPv6 masquerade for a fixed ULA LAN, distinct from RFC 6296's stateless 1:1 prefix translation.
// Mapping and parity follow RFC 4787, timers its RFC 7857 updates, IPv6 headers RFC 8200 as updated by RFC 9673,
// and transport/error checksums RFC 4443 and RFC 1624. Addresses and identifiers are rewritten on each leg.
public sealed class Nat66
{
    private const byte TcpProto = 6;
    private const byte UdpProto = 17;
    private const byte Icmpv6Proto = 58;
    private const byte FragmentProto = 44;
    private const byte EchoRequest = 128;
    private const byte EchoReply = 129;
    private const byte ErrorFirst = 1;
    private const byte ErrorLast = 4;
    private const int IcmpHeaderOctets = 8;

    // RFC 5382 REQ-5's 124-minute established minimum and 4-minute transitory idle minimum, as updated by
    // RFC 7857 §5; RFC 5508 REQ-2's 60-second ICMP query minimum.
    private static readonly TimeSpan TcpEstablishedIdle = TimeSpan.FromMinutes(124);
    private static readonly TimeSpan TcpTransitoryIdle = TimeSpan.FromMinutes(4);
    private static readonly TimeSpan IcmpIdle = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan FragmentWindow = TimeSpan.FromSeconds(60);
    public const int FragmentCeiling = 4096;
    public const ushort PortFirst = NatTable.PortFirst;
    private const ushort PortLast = 65535;
    private const int PortSlots = (PortLast - PortFirst + 1) / 2;
    private static readonly UInt128 LanMask = UInt128.MaxValue << 64;

    private volatile IPAddress _wanAddress;
    private readonly UInt128 _lanPrefix;
    private readonly UInt128 _routerAddress;
    private readonly Func<DateTime> _now;
    private readonly TimeSpan _udpIdle;
    private readonly Func<byte, ICollection<ushort>>? _localPorts;
    private readonly Func<UInt128, bool>? _otherRealm;
    private readonly ConcurrentDictionary<MapKey, Flow> _flows = new();
    private readonly ConcurrentDictionary<RevKey, MapKey> _rev = new();
    private readonly ConcurrentDictionary<FragKey, FragVal> _frag = new();
    private readonly object _gate = new();
    private readonly ReaderWriterLockSlim _lifecycle = new();
    private int _cursor;
    private uint _nextFragmentId;

    public long Snats;
    public long Dnats;
    public long LocalDest;
    public long WrongIf;
    public long Fragments;
    public long FragmentRewrites;
    public long UnmappedProtocol;
    public long IcmpErrors;
    public long IcmpErrorsDropped;
    public long PortHeld;
    public long Exhausted;
    public long OtherRealm;

    public Nat66(Ula64 lanPrefix, IPAddress wanAddress, Func<DateTime>? now = null,
        TimeSpan? udpIdle = null, Func<byte, ICollection<ushort>>? localPorts = null,
        Func<UInt128, bool>? otherRealm = null)
    {
        if (wanAddress.AddressFamily != AddressFamily.InterNetworkV6 || !IsGlobal(wanAddress))
            throw new ArgumentException("NAT66 needs a global unicast WAN address", nameof(wanAddress));
        _lanPrefix = Key(lanPrefix.Prefix);
        _routerAddress = Key(lanPrefix.Address);
        _wanAddress = wanAddress;
        _now = now ?? (() => DateTime.UtcNow);
        var requested = udpIdle ?? TimeSpan.FromSeconds(NatTable.UdpTimeoutDefaultSeconds);
        if (requested < NatTable.UdpTimeoutFloor)
            throw new ArgumentOutOfRangeException(nameof(udpIdle),
                $"the UDP mapping timer has a floor of {NatTable.UdpTimeoutFloor.TotalSeconds:0} seconds");
        _udpIdle = requested;
        _localPorts = localPorts;
        _otherRealm = otherRealm;
    }

    public int FlowCount => _flows.Count;
    public int FragmentCount => _frag.Count;
    public IPAddress WanAddress => _wanAddress;

    public void SetWanAddress(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6 || !IsGlobal(address))
            throw new ArgumentException("NAT66 needs a global unicast WAN address", nameof(address));
        _lifecycle.EnterWriteLock();
        try
        {
            var previous = Key(_wanAddress);
            lock (_gate)
            {
                foreach (var (key, value) in _frag.ToArray())
                {
                    var updated = value;
                    var moved = key;
                    if (value.NewAddress == previous) updated = updated with { NewAddress = Key(address) };
                    if (value.Offset == 24 && key.Dst == previous) moved = moved with { Dst = Key(address) };
                    if (moved == key && updated == value) continue;
                    _frag.TryRemove(key, out _);
                    if (!_frag.TryAdd(moved, updated))
                        _frag[moved] = updated with { Ambiguous = true };
                }
            }
            _wanAddress = address;
        }
        finally
        {
            _lifecycle.ExitWriteLock();
        }
    }

    public bool IsMappedPort(byte proto, ushort port) => _rev.ContainsKey(new RevKey(proto, port));

    internal static string ForwardFilter => "ipv6";

    internal static string ReplyFilter(IPAddress address) =>
        $"inbound and ipv6 and ipv6.DstAddr == {address} and " +
        $"(ipv6.NextHdr == {FragmentProto} or icmpv6 or tcp.DstPort >= {PortFirst} or udp.DstPort >= {PortFirst}) and not impostor";

    public ICollection<ushort> MappedPorts(byte proto)
    {
        var ports = new List<ushort>();
        foreach (var key in _rev.Keys)
            if (key.Proto == proto) ports.Add(key.NatPort);
        return ports;
    }

    public bool OwnsDatagram(ReadOnlySpan<byte> packet)
    {
        _lifecycle.EnterReadLock();
        try
        {
            if (!Siit.TryReadV6(packet, false, out var head, out _) || !ReadAddress(packet, 24).Equals(Key(_wanAddress)))
                return false;
            if (head.FragmentOffset != 0)
                return _frag.TryGetValue(new FragKey(head.Protocol, ReadAddress(packet, 8), Key(_wanAddress), head.Identification), out var fragment) &&
                       !fragment.Ambiguous;
            if (head.Protocol is not (TcpProto or UdpProto or Icmpv6Proto)) return false;
            if (IsError(head.Protocol, packet, head.Transport)) return FindQuotedFlow(packet, head) is not null;
            if (!IsQuery(head.Protocol, packet, head.Transport, reply: true)) return false;
            return TryReadPort(packet, head.Transport, head.Protocol, destination: true, out var port) &&
                   IsMappedPort(head.Protocol, port);
        }
        finally
        {
            _lifecycle.ExitReadLock();
        }
    }

    public NatOutcome Translate(Span<byte> packet, int egressIfIdx, int wanIfIdx, bool outbound)
    {
        _lifecycle.EnterReadLock();
        try
        {
            if (!Siit.TryReadV6(packet, false, out var head, out _)) return new NatOutcome(NatAction.None);
            var source = ReadAddress(packet, 8);
            var destination = ReadAddress(packet, 24);
            if (!outbound)
                return egressIfIdx == wanIfIdx && destination.Equals(Key(_wanAddress))
                    ? Reply(packet, head, source)
                    : new NatOutcome(NatAction.None);
            if (egressIfIdx != wanIfIdx)
            {
                if (IsLan(source) && !IsLan(destination)) Interlocked.Increment(ref WrongIf);
                return new NatOutcome(NatAction.None);
            }
            if (!IsLan(source) || source.Equals(_routerAddress) || IsLan(destination) ||
                destination.Equals(Key(_wanAddress)) || !IsForwardable(destination))
                return new NatOutcome(NatAction.None);
            if (_otherRealm?.Invoke(destination) == true)
            {
                Interlocked.Increment(ref OtherRealm);
                return new NatOutcome(NatAction.None);
            }
            return Forward(packet, head, source, destination);
        }
        finally
        {
            _lifecycle.ExitReadLock();
        }
    }

    private NatOutcome Reply(Span<byte> packet, Siit.V6Header head, UInt128 source)
    {
        if (head.FragmentOffset != 0) return ReplayFragment(packet, head, source, Key(_wanAddress), outbound: false);
        if (head.Protocol is not (TcpProto or UdpProto or Icmpv6Proto))
        {
            Interlocked.Increment(ref UnmappedProtocol);
            return new NatOutcome(NatAction.None);
        }
        if (IsError(head.Protocol, packet, head.Transport)) return TranslateError(packet, head);
        if (!TryReadPort(packet, head.Transport, head.Protocol, destination: true, out var port) ||
            !IsQuery(head.Protocol, packet, head.Transport, reply: true))
            return new NatOutcome(NatAction.None);
        if (!_rev.TryGetValue(new RevKey(head.Protocol, port), out var mapKey) ||
            !_flows.TryGetValue(mapKey, out var flow))
        {
            Interlocked.Increment(ref LocalDest);
            return new NatOutcome(NatAction.None);
        }
        if (!HasChecksumField(packet, head)) return new NatOutcome(NatAction.None);

        var partial = IsPartial(head);
        if (partial)
        {
            var id = RecordFragment(head.Protocol, source, Key(_wanAddress), head.Identification,
                new FragVal(NatAction.Dnat, 24, flow.Key.ClientIp, flow.Key, _now()));
            if (id is null)
            {
                Interlocked.Increment(ref Fragments);
                return new NatOutcome(NatAction.Discard, "NAT66 fragment record ceiling reached; inbound first fragment refused");
            }
            WriteIdentification(packet, head, id.Value);
        }
        WriteAddress(packet, 24, flow.Key.ClientIp);
        WritePort(packet, head.Transport, head.Protocol, flow.Key.ClientPort, destination: true);
        UpdateChecksum(packet, head, Key(_wanAddress), flow.Key.ClientIp, port, flow.Key.ClientPort);
        Touch(flow, head.Protocol, packet, head.Transport, source, refresh: false);
        Interlocked.Increment(ref Dnats);
        return new NatOutcome(NatAction.Dnat);
    }

    private NatOutcome Forward(Span<byte> packet, Siit.V6Header head, UInt128 source, UInt128 destination)
    {
        if (head.FragmentOffset != 0) return ReplayFragment(packet, head, source, destination, outbound: true);
        if (head.Protocol is not (TcpProto or UdpProto or Icmpv6Proto))
        {
            Interlocked.Increment(ref UnmappedProtocol);
            return new NatOutcome(NatAction.None);
        }
        if (IsError(head.Protocol, packet, head.Transport)) return TranslateError(packet, head);
        if (!TryReadPort(packet, head.Transport, head.Protocol, destination: false, out var port) ||
            !IsQuery(head.Protocol, packet, head.Transport, reply: false) || !HasChecksumField(packet, head))
            return new NatOutcome(NatAction.None);

        var key = new MapKey(head.Protocol, source, port);
        if (!_flows.TryGetValue(key, out var flow))
        {
            var created = Create(key, destination, out var refusal);
            if (created is null) return new NatOutcome(NatAction.Discard, refusal);
            flow = created;
        }

        var partial = IsPartial(head);
        if (partial)
        {
            var id = RecordFragment(head.Protocol, source, destination, head.Identification,
                new FragVal(NatAction.Snat, 8, Key(_wanAddress), key, _now()));
            if (id is null)
            {
                Interlocked.Increment(ref Fragments);
                return new NatOutcome(NatAction.Discard, "NAT66 fragment record ceiling reached; outbound first fragment refused");
            }
            WriteIdentification(packet, head, id.Value);
        }
        WriteAddress(packet, 8, Key(_wanAddress));
        WritePort(packet, head.Transport, head.Protocol, flow.NatPort, destination: false);
        UpdateChecksum(packet, head, source, Key(_wanAddress), port, flow.NatPort);
        Touch(flow, head.Protocol, packet, head.Transport, destination, refresh: true);
        Interlocked.Increment(ref Snats);
        return new NatOutcome(NatAction.Snat);
    }

    private Flow? Create(MapKey key, UInt128 remote, out string why)
    {
        lock (_gate)
        {
            if (_flows.TryGetValue(key, out var raced))
            {
                why = "";
                return raced;
            }
            var port = AllocatePortLocked(key.Proto, key.ClientPort, out why);
            if (port == 0) return null;
            var flow = new Flow(key, port, remote, _now());
            _flows[key] = flow;
            _rev[new RevKey(key.Proto, port)] = key;
            return flow;
        }
    }

    private ushort AllocatePortLocked(byte proto, ushort internalPort, out string why)
    {
        var parity = internalPort & 1;
        HashSet<ushort>? localHeld;
        try
        {
            localHeld = _localPorts is { } held ? new HashSet<ushort>(held(proto)) : null;
        }
        catch (InvalidOperationException)
        {
            // Naming the pool would send a reader looking for a full range while the table that gates
            // it is the part that is missing.
            Interlocked.Increment(ref Exhausted);
            why = "NAT66 allocation refused: this host's port table is unavailable";
            return 0;
        }
        for (var step = 0; step < PortSlots; step++)
        {
            var slot = (_cursor + step) % PortSlots;
            var candidate = (ushort)(PortFirst + slot * 2 + parity);
            if (_rev.ContainsKey(new RevKey(proto, candidate))) continue;
            if (localHeld is { } set && set.Contains(candidate))
            {
                Interlocked.Increment(ref PortHeld);
                continue;
            }
            _cursor = slot;
            why = "";
            return candidate;
        }
        Interlocked.Increment(ref Exhausted);
        why = "NAT66 port pool exhausted";
        return 0;
    }

    private NatOutcome TranslateError(Span<byte> packet, Siit.V6Header head)
    {
        var quote = FindQuotedFlow(packet, head);
        if (quote is null)
            return IsLan(ReadAddress(packet, 8)) ? new NatOutcome(NatAction.None) : DropError("the quoted packet names no NAT66 flow");
        var inner = quote.Offset;
        var quotedHead = quote.Head;
        var outerOutgoing = IsLan(ReadAddress(packet, 8));
        var outerOffset = outerOutgoing ? 8 : 24;
        var outerOld = ReadAddress(packet, outerOffset);
        var outerNew = outerOutgoing ? Key(_wanAddress) : quote.Flow.Key.ClientIp;
        if (IsPartial(head))
        {
            var id = RecordFragment(head.Protocol, ReadAddress(packet, 8), ReadAddress(packet, 24), head.Identification,
                new FragVal(NatAction.IcmpError, outerOffset, outerNew, quote.Flow.Key, _now()));
            if (id is null) return DropError("NAT66 fragment record ceiling reached; ICMPv6 error refused");
            WriteIdentification(packet, head, id.Value);
        }
        if (quote.Outgoing)
        {
            WriteAddress(packet, inner + 8, quote.Flow.Key.ClientIp);
            WriteAddress(packet, 24, quote.Flow.Key.ClientIp);
        }
        else
        {
            WriteAddress(packet, inner + 24, Key(_wanAddress));
            WriteAddress(packet, 8, Key(_wanAddress));
        }
        if (!quotedHead.Fragmented || quotedHead.FragmentOffset == 0)
            WritePort(packet, inner + quotedHead.Transport, quotedHead.Protocol, quote.NewPort,
                destination: !quote.Outgoing);
        if ((!quotedHead.Fragmented || quotedHead.FragmentOffset == 0) && HasChecksumField(packet.Slice(inner), quotedHead))
            FoldChecksum(packet, inner + quotedHead.Transport, quotedHead.Protocol,
                quote.OldAddress, quote.NewAddress, quote.OldPort, quote.NewPort);
        UpdateChecksum(packet, head, outerOld, outerNew, 0, 0);
        if (quotedHead.Protocol != Icmpv6Proto)
            Touch(quote.Flow, quotedHead.Protocol, ReadOnlySpan<byte>.Empty, 0,
                quote.Outgoing ? ReadAddress(packet, inner + 24) : ReadAddress(packet, inner + 8),
                refresh: !quote.Outgoing);
        Interlocked.Increment(ref IcmpErrors);
        return new NatOutcome(NatAction.IcmpError);
    }

    private QuoteFlow? FindQuotedFlow(ReadOnlySpan<byte> packet, Siit.V6Header head)
    {
        if (head.DatagramEnd < head.Transport + IcmpHeaderOctets) return null;
        var inner = head.Transport + IcmpHeaderOctets;
        var quoted = packet.Slice(inner);
        if (!Siit.TryReadV6(quoted, true, out var quotedHead, out _) ||
            quotedHead.Protocol is not (TcpProto or UdpProto or Icmpv6Proto))
            return null;
        var source = ReadAddress(quoted, 8);
        var destination = ReadAddress(quoted, 24);
        Flow? flow;
        ushort oldPort = 0, newPort = 0;
        var outgoing = false;
        if (quotedHead.FragmentOffset != 0)
        {
            if (!TryFindFragment(quotedHead, source, destination, out var recorded) ||
                !_flows.TryGetValue(recorded.FlowKey, out flow))
                return null;
            outgoing = recorded.Action == NatAction.Snat;
        }
        else if (source.Equals(Key(_wanAddress)))
        {
            if (!TryReadPort(quoted, quotedHead.Transport, quotedHead.Protocol, destination: false, out oldPort) ||
                !_rev.TryGetValue(new RevKey(quotedHead.Protocol, oldPort), out var mapKey) ||
                !_flows.TryGetValue(mapKey, out flow))
                return null;
            outgoing = true;
            newPort = flow.Key.ClientPort;
        }
        else if (IsLan(destination) && !IsLan(source))
        {
            if (!TryReadPort(quoted, quotedHead.Transport, quotedHead.Protocol, destination: true, out oldPort) ||
                !_flows.TryGetValue(new MapKey(quotedHead.Protocol, destination, oldPort), out flow))
                return null;
            newPort = flow.NatPort;
        }
        else
        {
            return null;
        }

        if (outgoing)
            return new QuoteFlow(flow, true, inner, quotedHead, Key(_wanAddress), flow.Key.ClientIp, oldPort, newPort);
        return new QuoteFlow(flow, false, inner, quotedHead, flow.Key.ClientIp, Key(_wanAddress), oldPort, newPort);
    }

    private bool TryFindFragment(Siit.V6Header head, UInt128 source, UInt128 destination, out FragVal recorded)
    {
        // The quote names the datagram as it left this host, not as the client sent it, so a record answers to
        // either identity - and only one flow may answer to the tuple it is given, or the choice is a guess.
        FragVal? match = null;
        foreach (var (key, value) in _frag)
        {
            if (value.Ambiguous || value.Action is not (NatAction.Snat or NatAction.Dnat) ||
                !FragmentMatches(key, value, head.Protocol, source, destination, head.Identification)) continue;
            if (match is { } other && other.FlowKey != value.FlowKey)
            {
                recorded = default!;
                return false;
            }
            match = value;
        }
        if (match is null)
        {
            recorded = default!;
            return false;
        }
        recorded = match;
        return true;
    }

    private static bool FragmentMatches(FragKey key, FragVal value, byte proto, UInt128 source,
        UInt128 destination, uint id)
    {
        if (key.Proto != proto) return false;
        if (key.Id == id && key.Src == source && key.Dst == destination) return true;
        return value.NewIdentification == id && value.Action switch
        {
            NatAction.Snat => value.NewAddress == source && key.Dst == destination,
            _ => value.NewAddress == destination && key.Src == source
        };
    }

    private NatOutcome DropError(string reason)
    {
        Interlocked.Increment(ref IcmpErrorsDropped);
        return new NatOutcome(NatAction.Discard, reason);
    }

    private NatOutcome ReplayFragment(Span<byte> packet, Siit.V6Header head, UInt128 source, UInt128 destination,
        bool outbound)
    {
        if (!_frag.TryGetValue(new FragKey(head.Protocol, source, destination, head.Identification), out var recorded) ||
            recorded.Ambiguous)
        {
            Interlocked.Increment(ref Fragments);
            return outbound
                ? new NatOutcome(NatAction.Discard, "an outbound NAT66 fragment has no recorded rewrite")
                : new NatOutcome(NatAction.None);
        }
        WriteAddress(packet, recorded.Offset, recorded.NewAddress);
        WriteIdentification(packet, head, recorded.NewIdentification);
        Interlocked.Increment(ref FragmentRewrites);
        return new NatOutcome(recorded.Action);
    }

    private uint? RecordFragment(byte proto, UInt128 source, UInt128 destination, uint id, FragVal value)
    {
        var key = new FragKey(proto, source, destination, id);
        lock (_gate)
        {
            if (_frag.TryGetValue(key, out var existing))
            {
                _frag[key] = existing.FlowKey == value.FlowKey
                    ? value with { Expires = _now(), Ambiguous = existing.Ambiguous, NewIdentification = existing.NewIdentification }
                    : existing with { Ambiguous = true, Expires = _now() };
                return _frag[key].NewIdentification;
            }
            if (_frag.Count >= FragmentCeiling) return null;
            value = value with
            {
                NewIdentification = value.Action == NatAction.Snat || value is { Action: NatAction.IcmpError, Offset: 8 }
                    ? NextFragmentIdLocked(proto, value.NewAddress, destination)
                    : id
            };
            _frag[key] = value;
            return value.NewIdentification;
        }
    }

    private uint NextFragmentIdLocked(byte proto, UInt128 source, UInt128 destination)
    {
        while (true)
        {
            _nextFragmentId = unchecked(_nextFragmentId + 1);
            if (_nextFragmentId == 0) continue;
            var collision = false;
            foreach (var (key, value) in _frag)
            {
                if (key.Proto != proto || key.Dst != destination || value.NewIdentification != _nextFragmentId) continue;
                if (value.Offset == 8 && value.NewAddress == source)
                {
                    collision = true;
                    break;
                }
            }
            if (!collision) return _nextFragmentId;
        }
    }

    private static void WriteIdentification(Span<byte> packet, Siit.V6Header head, uint id) =>
        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(head.FragmentHeader + 4, 4), id);

    private void Touch(Flow flow, byte proto, ReadOnlySpan<byte> packet, int transport, UInt128 remote, bool refresh)
    {
        lock (_gate)
        {
            if (refresh) flow.LastSeen = _now();
            flow.LastRemote = remote;
            flow.Packets++;
            if (proto == TcpProto && packet.Length >= transport + 14)
            {
                var flags = packet[transport + 13];
                if ((flags & 0x05) != 0) flow.Closing = true;
                else if (refresh && (flags & 0x12) == 0x02) flow.Closing = false;
            }
        }
    }

    private void UpdateChecksum(Span<byte> packet, Siit.V6Header head, UInt128 oldAddress, UInt128 newAddress,
        ushort oldPort, ushort newPort)
    {
        if (IsPartial(head))
            FoldChecksum(packet, head.Transport, head.Protocol, oldAddress, newAddress, oldPort, newPort);
        else
            RecomputeChecksum(packet, head);
    }

    private void RecomputeChecksum(Span<byte> packet, Siit.V6Header head)
    {
        var field = ChecksumOffset(head.Transport, head.Protocol);
        if (field < 0 || head.DatagramEnd < field + 2) return;
        if (head.Protocol == UdpProto && BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(field, 2)) == 0) return;
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(field, 2), 0);
        var value = Checksum(packet, head.Transport, head.DatagramEnd, head.Protocol);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(field, 2), head.Protocol == UdpProto && value == 0 ? (ushort)0xFFFF : value);
    }

    private void FoldChecksum(Span<byte> packet, int transport, byte proto, UInt128 oldAddress, UInt128 newAddress,
        ushort oldPort = 0, ushort newPort = 0)
    {
        var field = ChecksumOffset(transport, proto);
        if (field < 0 || packet.Length < field + 2 || (proto == UdpProto && BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(field, 2)) == 0))
            return;
        var checksum = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(field, 2));
        for (var word = 0; word < 8; word++)
            checksum = FoldWord(checksum, (ushort)(oldAddress >> (word * 16)), (ushort)(newAddress >> (word * 16)));
        checksum = FoldWord(checksum, oldPort, newPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(field, 2), proto == UdpProto && checksum == 0 ? (ushort)0xFFFF : checksum);
    }

    private static ushort FoldWord(ushort checksum, ushort oldWord, ushort newWord)
    {
        uint sum = (uint)(~checksum & 0xFFFF) + (uint)(~oldWord & 0xFFFF) + newWord;
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)(~sum & 0xFFFF);
    }

    private static ushort Checksum(ReadOnlySpan<byte> packet, int transport, int end, byte protocol)
    {
        uint sum = 0;
        for (var i = 0; i < 16; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(8 + i, 2));
            sum += BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(24 + i, 2));
        }
        var length = (uint)(end - transport);
        sum += (ushort)(length >> 16);
        sum += (ushort)length;
        sum += protocol;
        for (var i = transport; i < end; i += 2)
            sum += i + 1 < end ? BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(i, 2)) : (ushort)(packet[i] << 8);
        while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
        return (ushort)~sum;
    }

    private static int ChecksumOffset(int transport, byte proto) => proto switch
    {
        TcpProto => transport + 16,
        UdpProto => transport + 6,
        Icmpv6Proto => transport + 2,
        _ => -1,
    };

    private static bool HasChecksumField(ReadOnlySpan<byte> packet, Siit.V6Header head)
    {
        var field = ChecksumOffset(head.Transport, head.Protocol);
        return field >= 0 && packet.Length >= field + 2 && head.DatagramEnd >= field + 2 &&
               (head.Protocol != UdpProto || BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(field, 2)) != 0);
    }

    private static bool IsPartial(Siit.V6Header head) => head.Fragmented && (head.FragmentOffset != 0 || head.MoreFragments);

    private static bool IsError(byte proto, ReadOnlySpan<byte> packet, int transport) =>
        proto == Icmpv6Proto && packet.Length > transport && packet[transport] is >= ErrorFirst and <= ErrorLast;

    private static bool IsQuery(byte proto, ReadOnlySpan<byte> packet, int transport, bool reply)
    {
        if (proto != Icmpv6Proto) return true;
        return packet.Length > transport && (reply ? packet[transport] == EchoReply : packet[transport] == EchoRequest);
    }

    private static bool TryReadPort(ReadOnlySpan<byte> packet, int transport, byte proto, bool destination, out ushort port)
    {
        port = 0;
        var offset = proto == Icmpv6Proto ? transport + 4 : transport + (destination ? 2 : 0);
        var needed = proto == Icmpv6Proto ? 8 : 4;
        if (transport < 0 || packet.Length < transport + needed) return false;
        port = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        return true;
    }

    private static void WritePort(Span<byte> packet, int transport, byte proto, ushort port, bool destination)
    {
        var offset = proto == Icmpv6Proto ? transport + 4 : transport + (destination ? 2 : 0);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(offset, 2), port);
    }

    private static UInt128 ReadAddress(ReadOnlySpan<byte> packet, int offset) => BinaryPrimitives.ReadUInt128BigEndian(packet.Slice(offset, 16));
    private static void WriteAddress(Span<byte> packet, int offset, UInt128 address) => BinaryPrimitives.WriteUInt128BigEndian(packet.Slice(offset, 16), address);
    private static UInt128 Key(IPAddress address) => BinaryPrimitives.ReadUInt128BigEndian(address.GetAddressBytes());

    private bool IsLan(UInt128 address) => (address & LanMask) == _lanPrefix;

    private static bool IsGlobal(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6 || address.ScopeId != 0 ||
            address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.IPv6Loopback) ||
            address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6Teredo ||
            address.IsIPv4MappedToIPv6)
            return false;
        var bytes = address.GetAddressBytes();
        return (bytes[0] & 0xFE) != 0xFC;
    }

    private static bool IsForwardable(UInt128 address)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(bytes, address);
        return address != 0 && (address >> 120) != 1 && (bytes[0] & 0xFE) != 0xFC && bytes[0] != 0xFF &&
               (bytes[0] != 0xFE || (bytes[1] & 0xC0) != 0x80) &&
               !bytes.AsSpan(0, 10).SequenceEqual(new byte[10]);
    }

    public void Sweep()
    {
        _lifecycle.EnterWriteLock();
        try
        {
            var now = _now();
            var expired = new List<(MapKey Key, ushort Port, TimeSpan Idle)>();
            foreach (var (key, flow) in _flows)
            {
                lock (_gate)
                {
                    var idle = TimeoutFor(key.Proto, flow.Closing);
                    if (now - flow.LastSeen < idle || !_flows.TryRemove(key, out _)) continue;
                    _rev.TryRemove(new RevKey(key.Proto, flow.NatPort), out _);
                    expired.Add((key, flow.NatPort, idle));
                }
            }
            foreach (var (key, port, idle) in expired) Expired?.Invoke(key, port, idle);
            foreach (var (key, _) in _frag)
            {
                lock (_gate)
                {
                    if (!_frag.TryGetValue(key, out var live) || now - live.Expires < FragmentWindow) continue;
                    _frag.TryRemove(key, out _);
                }
            }
        }
        finally
        {
            _lifecycle.ExitWriteLock();
        }
    }

    private TimeSpan TimeoutFor(byte proto, bool closing) => proto switch
    {
        TcpProto => closing ? TcpTransitoryIdle : TcpEstablishedIdle,
        UdpProto => _udpIdle,
        _ => IcmpIdle,
    };

    public event Action<MapKey, ushort, TimeSpan>? Expired;

    public readonly record struct MapKey(byte Proto, UInt128 ClientIp, ushort ClientPort);
    public readonly record struct RevKey(byte Proto, ushort NatPort);
    public readonly record struct FragKey(byte Proto, UInt128 Src, UInt128 Dst, uint Id);

    private sealed record FragVal(NatAction Action, int Offset, UInt128 NewAddress, MapKey FlowKey, DateTime Expires)
    {
        public uint NewIdentification { get; init; }
        public bool Ambiguous { get; init; }
    }
    private sealed record QuoteFlow(Flow Flow, bool Outgoing, int Offset, Siit.V6Header Head,
        UInt128 OldAddress, UInt128 NewAddress, ushort OldPort, ushort NewPort);

    public sealed class Flow
    {
        public MapKey Key { get; }
        public ushort NatPort { get; }
        public DateTime LastSeen;
        public UInt128 LastRemote;
        public long Packets;
        public bool Closing;

        public Flow(MapKey key, ushort natPort, UInt128 remote, DateTime now)
        {
            Key = key;
            NatPort = natPort;
            LastRemote = remote;
            LastSeen = now;
        }
    }
}
