Invoke-Case M1-lan-source 'if (!IsLan(source) || source.Equals(_routerAddress) || IsLan(destination) ||' 'if (source.Equals(_routerAddress) || IsLan(destination) ||' 'non-ULA source is not rewritten'
Invoke-Case M2-port-parity 'var parity = internalPort & 1;' 'var parity = (ushort)0;' 'odd source port keeps odd parity'
Invoke-Case M3-udp-floor 'if (requested < NatTable.UdpTimeoutFloor)' 'if (requested < TimeSpan.FromSeconds(1))' 'UDP lifetime below two minutes is refused'
Invoke-Case M4-reverse-protocol 'new RevKey(head.Protocol, port)' 'new RevKey(UdpProto, port)' 'TCP and ICMPv6 replies take DNAT'
Invoke-Case M5-return-port 'WritePort(packet, head.Transport, head.Protocol, flow.Key.ClientPort, destination: true);' 'WritePort(packet, head.Transport, head.Protocol, flow.Key.ClientPort, destination: false);' 'DNAT restores the client destination port'
Invoke-Case M6-zero-udp '               (head.Protocol != UdpProto || BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(field, 2)) != 0);' '               true;' 'zero-checksum UDP is refused'
Invoke-Case M7-tcp-timer 'TcpProto => closing ? TcpTransitoryIdle : TcpEstablishedIdle' 'TcpProto => TcpTransitoryIdle' 'established TCP expires at 124 minutes'
Invoke-Case M8-nat64-first 'if (_otherRealm?.Invoke(destination) == true)' 'if (false)' 'NAT64 destination creates no NAT66 mapping'
Invoke-Case M9-return-fragment 'return ReplayFragment(packet, head, source, Key(_wanAddress), outbound: false);' 'return ReplayFragment(packet, head, source, source, outbound: false);' 'later return fragment replays its address rewrite'
Invoke-Case M10-fragment-ambiguous '            recorded.Ambiguous)' '            false)' 'ambiguous inbound fragments are not redirected'
Invoke-Case M12-renewal-lock '        _lifecycle.EnterWriteLock();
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
    }' '        var previous = Key(_wanAddress);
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
            _wanAddress = address;
        }
    }' 'WAN renewal waits for an in-flight translation'
Invoke-Case M13-outbound-error 'return IsLan(ReadAddress(packet, 8)) ? new NatOutcome(NatAction.None) : DropError("the quoted packet names no NAT66 flow");' 'return DropError("the quoted packet names no NAT66 flow");' 'unmatched outbound ICMPv6 error is passed through'
Invoke-Case M14-error-fragment-record '            var id = RecordFragment(head.Protocol, ReadAddress(packet, 8), ReadAddress(packet, 24), head.Identification,
                new FragVal(NatAction.IcmpError, outerOffset, outerNew, quote.Flow.Key, _now()));' '            uint? id = head.Identification;' 'later ICMPv6-error fragment replays its rewrite'
Invoke-Case M15-error-fragment-checksum 'UpdateChecksum(packet, head, outerOld, outerNew, 0, 0);' 'RecomputeChecksum(packet, head);' 'fragmented ICMPv6 error checksum validates after reassembly'
Invoke-Case M16-syn-clears-closing 'else if (refresh && (flags & 0x12) == 0x02) flow.Closing = false;' 'else if (refresh && (flags & 0x12) == 0x02) flow.Closing = true;' 'fresh SYN clears the closing timer'
Invoke-Case M17-error-outer-direction 'var outerOffset = outerOutgoing ? 8 : 24;' 'var outerOffset = outerOutgoing ? 8 : 8;' 'inbound error fragment rewrites its destination'
Invoke-Case M18-outbound-error-direction 'var outerOffset = outerOutgoing ? 8 : 24;' 'var outerOffset = outerOutgoing ? 24 : 24;' 'outbound error fragment rewrites its source'
Invoke-Case M19-mapped-wan '            address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6Teredo ||
            address.IsIPv4MappedToIPv6)' '            address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6Teredo)' 'IPv4-mapped WAN addresses are refused'
Invoke-Case M20-inbound-refresh 'Touch(flow, head.Protocol, packet, head.Transport, source, refresh: false);' 'Touch(flow, head.Protocol, packet, head.Transport, source, refresh: true);' 'inbound traffic does not refresh TCP/UDP mappings'
Invoke-Case M21-outbound-refresh '            if (refresh) flow.LastSeen = _now();' '            if (false) flow.LastSeen = _now();' 'outbound traffic still refreshes mappings'
Invoke-Case M22-identification-replay 'WriteIdentification(packet, head, recorded.NewIdentification);' 'WriteIdentification(packet, head, head.Identification);' 'the later fragment replays the recorded source rewrite and mapped Identification'
Invoke-Case M23-generated-identification '                NewIdentification = value.Action == NatAction.Snat || value is { Action: NatAction.IcmpError, Offset: 8 }
                    ? NextFragmentIdLocked(proto, value.NewAddress, destination)
                    : id' '                NewIdentification = id' 'N:1 source merging gives the two outbound fragment streams distinct Identifications (RFC 8200 §4.5)'
Invoke-Case M24-unknown-outbound-fragment '                ? new NatOutcome(NatAction.Discard, "an outbound NAT66 fragment has no recorded rewrite")' '                ? new NatOutcome(NatAction.None)' 'an out-of-order outbound non-first fragment is discarded rather than leaking its ULA source'
Invoke-Case M25-direction-boundary '            if (!outbound)' '            if (false)' 'an inbound UDP reply still translates through the existing mapping'
Invoke-Case M26-inbound-key-migration '                    if (value.Offset == 24 && key.Dst == previous) moved = moved with { Dst = Key(address) };' '                    if (false) moved = moved with { Dst = Key(address) };' 'WAN renewal also migrates the inbound fragment key so later return fragments still reach the client'
Invoke-Case M27-outbound-address-migration '                    if (value.NewAddress == previous) updated = updated with { NewAddress = Key(address) };' '                    if (false) updated = updated with { NewAddress = Key(address) };' 'WAN renewal migrates an outbound fragment record to the new source without changing its mapped Identification'
Invoke-Case M28-quoted-tuple-id '        return value.NewIdentification == id && value.Action switch' '        return true && value.Action switch' 'an error quoting one translated fragment selects that stream by its mapped Identification'
Invoke-Case M29-fragment-header-offset 'BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(head.FragmentHeader + 4, 4), id);' 'BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(44, 4), id);' 'Identification is rewritten at the Fragment Header''s actual offset after Destination Options'
Invoke-Case M30-icmp-query-refresh 'if (refresh) flow.LastSeen = _now();' 'if (refresh && proto != Icmpv6Proto) flow.LastSeen = _now();' 'the mapping is still there to receive an answer fifty-nine seconds after the last request'
Invoke-Case M31-forward-fragments 'internal static string ForwardFilter => "ipv6";' 'internal static string ForwardFilter => "ipv6 and (tcp or udp or icmpv6)";' 'the NAT66 forward filter admits every IPv6 packet so extension headers cannot hide fragments'
Invoke-Case M32-fragment-capacity 'if (_frag.Count >= FragmentCeiling) return null;' 'if (false) return null;' 'a first fragment beyond the ceiling is refused unchanged instead of being half-translated'
Invoke-Case M33-outbound-fragment-refusal 'return new NatOutcome(NatAction.Discard, "NAT66 fragment record ceiling reached; outbound first fragment refused");' 'return new NatOutcome(NatAction.Snat, "fragment ceiling ignored");' 'a first fragment beyond the ceiling is refused unchanged instead of being half-translated'
Invoke-Case M34-inbound-fragment-refusal 'return new NatOutcome(NatAction.Discard, "NAT66 fragment record ceiling reached; inbound first fragment refused");' 'return new NatOutcome(NatAction.Dnat, "fragment ceiling ignored");' 'a first inbound fragment beyond the ceiling is refused unchanged instead of being half-translated'
