namespace TlsMitm;

internal enum UdpBackendSend
{
    Drop,
    Original,
    Replacement
}

/// <summary>
/// What the backend should put on the wire for one intercepted datagram. Length is the value the
/// backend must pass to WinDivertSendEx: Accept carries the original Recv length, never a length a
/// policy may have put beside the packet; a replacement carries its own complete-IP length.
/// </summary>
internal readonly record struct UdpBackendPlan
{
    public UdpBackendSend Send { get; init; }
    public int Length { get; init; }
    public bool Impostor { get; init; }
    public bool UpgradedLocalPass { get; init; }
    public string? RejectReason { get; init; }

    public bool WillSend => Send != UdpBackendSend.Drop;
}

/// <summary>
/// The pure half of the Phase 1b backend: turns a four-state UdpDecision into exactly one send action.
/// It owns the tuple check for ModifyAndPass, the local-leg upgrade to Take, and the Impostor TTL
/// compensation. WinDivert, checksums and native buffers live in WinDivertUdpInterceptor.
/// </summary>
internal static class UdpBackendRules
{
    // Same single-datagram bound as WinDivertPInvoke.MTU_MAX (40 + 0xFFFF).
    public const int MaxPacketLength = 40 + 0xFFFF;

    public static UdpBackendPlan Plan(ReadOnlySpan<byte> original, int receivedLength, in UdpDecision decision,
        bool local)
    {
        switch (decision.Verdict)
        {
            case UdpVerdict.Accept:
                // The backend has one send length, and for Accept it is the one Recv returned. In
                // particular do not derive this from decision.Replacement, which a policy must not set
                // for Accept and which is not the only thing a handler could have touched.
                return new UdpBackendPlan { Send = UdpBackendSend.Original, Length = receivedLength };
            case UdpVerdict.Drop:
                return new UdpBackendPlan { Send = UdpBackendSend.Drop };
            case UdpVerdict.ModifyAndPass:
            case UdpVerdict.ModifyAndTake:
                break;
            default:
                return Reject("unknown UDP verdict");
        }

        if (decision.Replacement is not { } replacement)
            return Reject("Modify verdict without a replacement");
        var changed = replacement.Span;
        if (changed.Length == 0 || changed.Length > MaxPacketLength)
            return Reject("replacement length is outside the IP datagram bound");
        if (UdpPacketParser.Parse(changed, out var after) != UdpParseStatus.Ok)
            return Reject("replacement is not a complete UDP/IP datagram");

        var isPass = decision.Verdict == UdpVerdict.ModifyAndPass;
        var localPassUpgraded = isPass && local;
        if (isPass && !local)
        {
            if (UdpPacketParser.Parse(original, out var before) != UdpParseStatus.Ok
                || before.Source != after.Source || before.Destination != after.Destination
                || before.SourcePort != after.SourcePort || before.DestinationPort != after.DestinationPort)
                return Reject("ModifyAndPass changed the UDP five-tuple");
        }

        // ModifyAndPass is for a forwarded packet that Router will still NAT. A local Network-layer
        // packet has no Router below it, so a modified local packet is taken (Impostor) to avoid a
        // re-capture loop and to keep the policy's verdict truthful about ownership.
        return new UdpBackendPlan
        {
            Send = UdpBackendSend.Replacement,
            Length = changed.Length,
            Impostor = decision.Verdict == UdpVerdict.ModifyAndTake || localPassUpgraded,
            UpgradedLocalPass = localPassUpgraded
        };
    }

    /// <summary>
    /// WinDivert decrements the TTL / HopLimit of an Impostor packet by one when injecting it. The
    /// caller adds that hop back before Send so the wire value is the incoming packet's value; after
    /// WinDivert's decrement the result is unchanged. A 255 cannot be raised further and is left at 255.
    /// </summary>
    public static void CompensateImpostorTtl(Span<byte> packet)
    {
        if (packet.Length < 20) return;
        switch (packet[0] >> 4)
        {
            case 4:
                if (packet[8] < 255) packet[8]++;
                break;
            case 6:
                if (packet.Length >= 40 && packet[7] < 255) packet[7]++;
                break;
        }
    }

    private static UdpBackendPlan Reject(string reason) =>
        new() { Send = UdpBackendSend.Drop, RejectReason = reason };
}
