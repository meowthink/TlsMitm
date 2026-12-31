namespace TlsMitm;

/// <summary>
/// The four outcomes the backend must implement. Impostor is not implied by "modified": it is
/// implied by "taken" (the policy owns forwarding/NAT now). This is the seam a future QUIC MITM uses to
/// take an IETF flow without returning its packets to Router.
/// </summary>
internal enum UdpVerdict
{
    Accept,
    ModifyAndPass,
    ModifyAndTake,
    Drop
}

/// <summary>A captured datagram plus only the address fields a policy should depend on.</summary>
internal readonly ref struct UdpInterceptPacket
{
    public UdpInterceptPacket(ReadOnlySpan<byte> packet, int interfaceIndex, bool inbound = false, bool lanSide = false)
    {
        Packet = packet;
        InterfaceIndex = interfaceIndex;
        Inbound = inbound;
        LanSide = lanSide;
    }

    public ReadOnlySpan<byte> Packet { get; }
    public int InterfaceIndex { get; }
    public bool Inbound { get; }
    public bool LanSide { get; }
}

/// <summary>
/// What the backend should do with the datagram. Replacement is the complete IP packet, not a payload
/// fragment; it is set only for the two Modify verdicts. Phase 1a only produces Accept and Drop.
/// </summary>
internal readonly struct UdpDecision
{
    public UdpVerdict Verdict { get; init; }
    public ReadOnlyMemory<byte>? Replacement { get; init; }

    public static UdpDecision Accept => new() { Verdict = UdpVerdict.Accept };
    public static UdpDecision Drop => new() { Verdict = UdpVerdict.Drop };

    public static UdpDecision ModifyAndPass(ReadOnlyMemory<byte> replacement) =>
        new() { Verdict = UdpVerdict.ModifyAndPass, Replacement = replacement };

    public static UdpDecision ModifyAndTake(ReadOnlyMemory<byte> replacement) =>
        new() { Verdict = UdpVerdict.ModifyAndTake, Replacement = replacement };
}

/// <summary>The policy seam a backend calls after Recv and before any send/check-sum/impostor choice.</summary>
internal interface IUdpPacketInterceptor
{
    UdpDecision Intercept(in UdpInterceptPacket packet);
}

/// <summary>
/// The per-QUIC-datagram decision seam. The default (BlockQuicPolicy) preserves today's forced fallback.
/// A future IETF-only MITM implements this interface, filters by Family/Version, uses Flow.HandlerState
/// for its connection state, and returns ModifyAndTake; parser and backend need not change.
/// </summary>
internal interface IQuicPolicy
{
    UdpDecision Decide(in UdpQuicVisit visit);
}

internal readonly ref struct UdpQuicVisit
{
    public UdpQuicVisit(ReadOnlySpan<byte> packet, in UdpPacket parsed, UdpFlowState flow,
        in UdpClassification classification, bool fromFlow, in UdpInterceptPacket captured)
    {
        Packet = packet;
        Parsed = parsed;
        Flow = flow;
        Classification = classification;
        FromFlow = fromFlow;
        InterfaceIndex = captured.InterfaceIndex;
        Inbound = captured.Inbound;
        LanSide = captured.LanSide;
    }

    public ReadOnlySpan<byte> Packet { get; }
    public UdpPacket Parsed { get; }
    public UdpFlowState Flow { get; }
    public UdpClassification Classification { get; }
    public bool FromFlow { get; }
    public int InterfaceIndex { get; }
    public bool Inbound { get; }
    public bool LanSide { get; }
    public QuicVersionFamily Family => Classification.QuicFamily;
    public uint Version => Classification.QuicVersion;
    public bool LongHeader => Classification.QuicLongHeader;
}
