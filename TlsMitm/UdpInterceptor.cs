namespace TlsMitm;

/// <summary>
/// The current QUIC verdict: drop the datagram so the client falls back to TCP. This class is the
/// replaceable default, not a rule buried in the parser. A future IETF QUIC MITM policy implements
/// IQuicPolicy, filters on visit.Family/Version, stores its connection in visit.Flow.HandlerState and
/// returns ModifyAndTake (see the research document §5.6).
/// </summary>
internal sealed class BlockQuicPolicy : IQuicPolicy
{
    public static readonly BlockQuicPolicy Instance = new();

    public UdpDecision Decide(in UdpQuicVisit visit) => UdpDecision.Drop;
}

/// <summary>
/// The protocol-agnostic policy chain for the UDP plane: parse, classify, age the flow, optionally
/// capture the pre-policy packet, then ask the protocol policy. It is deliberately not wired into
/// Program in Phase 1a; the backend arrives in Phase 1b and only then is the default flipped.
/// </summary>
internal sealed class UdpInterceptor : IUdpPacketInterceptor, IDisposable
{
    private readonly UdpFlowTable _flows;
    private readonly UdpPcapWriter? _pcap;
    private readonly IQuicPolicy _quicPolicy;
    private long _accepted;
    private long _dropped;
    private long _classifications;
    private long _quicSeen;
    private long _fragments;
    private long _malformed;
    private long _notUdp;
    private long _pcapErrors;
    private long _pcapWritten;
    private volatile bool _pcapDisabled;
    private int _disposed;

    public UdpInterceptor(UdpFlowTable? flows = null, UdpPcapWriter? pcap = null,
        IQuicPolicy? quicPolicy = null)
    {
        _flows = flows ?? new UdpFlowTable();
        _pcap = pcap;
        _quicPolicy = quicPolicy ?? BlockQuicPolicy.Instance;
    }

    public UdpFlowTable Flows => _flows;
    public IQuicPolicy QuicPolicy => _quicPolicy;
    public long Accepted => Interlocked.Read(ref _accepted);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Classifications => Interlocked.Read(ref _classifications);
    public long QuicSeen => Interlocked.Read(ref _quicSeen);
    public long Fragments => Interlocked.Read(ref _fragments);
    public long Malformed => Interlocked.Read(ref _malformed);
    public long NotUdp => Interlocked.Read(ref _notUdp);
    public long PcapErrors => Interlocked.Read(ref _pcapErrors);
    public long PcapWritten => Interlocked.Read(ref _pcapWritten);

    public UdpDecision Intercept(in UdpInterceptPacket captured)
    {
        if (Volatile.Read(ref _disposed) != 0) return UdpDecision.Accept;

        var packet = captured.Packet;
        var status = UdpPacketParser.Parse(packet, out var parsed);
        switch (status)
        {
            case UdpParseStatus.Fragment:
                Interlocked.Increment(ref _fragments);
                Interlocked.Increment(ref _accepted);
                return UdpDecision.Accept;
            case UdpParseStatus.NotUdp:
                Interlocked.Increment(ref _notUdp);
                Interlocked.Increment(ref _accepted);
                return UdpDecision.Accept;
            case UdpParseStatus.Malformed:
                Interlocked.Increment(ref _malformed);
                Interlocked.Increment(ref _accepted);
                return UdpDecision.Accept;
        }

        var payload = packet.Slice(parsed.PayloadOffset, parsed.PayloadLength);
        var classification = UdpProtocolClassifier.Classify(payload);
        var key = UdpFlowKey.Create(parsed, captured.InterfaceIndex, captured.Inbound, captured.LanSide);
        var flow = _flows.Track(key, classification, packet.Length);

        var fromFlow = false;
        if (classification.Protocol != UdpProtocol.Quic
            && (flow.Protocols & UdpProtocol.Quic) != 0)
        {
            // A QUIC 1-RTT short header has no version field. Once the long-header Initial of this flow
            // was recognised, later short-header datagrams belong to the same flow until it ages out.
            // Some short-header first bytes fall into RFC 7983's TURN ChannelData range, so an ordinary
            // classifier guess must not override the remembered long-header identity.
            classification = new UdpClassification
            {
                Protocol = UdpProtocol.Quic,
                QuicFamily = flow.QuicFamily,
                QuicVersion = flow.QuicVersion,
                QuicLongHeader = flow.QuicLongHeader
            };
            fromFlow = true;
        }

        if (classification.Protocol != UdpProtocol.Unknown)
        {
            Interlocked.Increment(ref _classifications);
            if (classification.IsQuic) Interlocked.Increment(ref _quicSeen);
            Capture(packet);
        }

        UdpDecision decision;
        if (classification.IsQuic)
        {
            var visit = new UdpQuicVisit(packet, in parsed, flow, in classification, fromFlow, in captured);
            decision = _quicPolicy.Decide(in visit);
        }
        else
        {
            decision = UdpDecision.Accept;
        }

        flow.LastVerdict = decision.Verdict;
        if (decision.Verdict == UdpVerdict.Drop) Interlocked.Increment(ref _dropped);
        else Interlocked.Increment(ref _accepted);
        return decision;
    }

    private void Capture(ReadOnlySpan<byte> packet)
    {
        if (_pcap == null || _pcapDisabled) return;
        try
        {
            _pcap.WritePacket(packet);
            Interlocked.Increment(ref _pcapWritten);
        }
        catch (Exception ex)
        {
            // Capture is diagnostic. A full disk or a closed writer must not stop the data path.
            _pcapDisabled = true;
            Interlocked.Increment(ref _pcapErrors);
            Console.WriteLine($"[UdpInterceptor] pcap disabled after write failure: {ex.Message}");
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _pcap?.Dispose();
    }
}
