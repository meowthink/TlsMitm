using TlsMitm;
using static TlsMitm.WinDivertPInvoke;

namespace Router;

internal enum RouterUdpAction
{
    Pass,
    PassModified,
    Drop,
    SendTaken
}

/// <summary>
/// Applies the UDP verdict inside Router's own Forward receive loop. A separate WinDivert handle cannot
/// hand an accepted packet back to Router, so the policy and NAT share one capture and one send decision.
/// </summary>
internal sealed class RouterUdpPolicy : IDisposable
{
    private readonly UdpInterceptor _policy = new();
    private long _received;
    private long _dropped;
    private long _accepted;
    private long _modified;
    private int _dropLogged;
    private int _modifyLogged;

    public long Received => Interlocked.Read(ref _received);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Accepted => Interlocked.Read(ref _accepted);
    public long Modified => Interlocked.Read(ref _modified);

    public unsafe RouterUdpAction Apply(Span<byte> packet, int length, int ifIdx, Address* address,
        out int outputLength)
    {
        outputLength = length;
        if (UdpPacketParser.Parse(packet[..length], out var parsed) != UdpParseStatus.Ok)
            return RouterUdpAction.Pass;

        Interlocked.Increment(ref _received);
        var captured = new UdpInterceptPacket(packet[..length], ifIdx, inbound: false, lanSide: true);
        var decision = _policy.Intercept(in captured);
        var plan = UdpBackendRules.Plan(packet[..length], length, in decision, local: false);

        if (plan.RejectReason is { } reason)
        {
            Interlocked.Increment(ref _dropped);
            if (Interlocked.Increment(ref _dropLogged) <= 5)
                Console.WriteLine($"[Router] UDP verdict rejected: {reason}");
            return RouterUdpAction.Drop;
        }

        if (!plan.WillSend)
        {
            Interlocked.Increment(ref _dropped);
            if (Interlocked.Increment(ref _dropLogged) <= 5)
                Console.WriteLine($"[Router] UDP drop {parsed.Source}:{parsed.SourcePort} -> " +
                                  $"{parsed.Destination}:{parsed.DestinationPort} ({parsed.PayloadLength} bytes)");
            return RouterUdpAction.Drop;
        }

        if (plan.Send == UdpBackendSend.Replacement)
        {
            decision.Replacement!.Value.Span.CopyTo(packet);
            outputLength = plan.Length;
            if (plan.Impostor)
            {
                UdpBackendRules.CompensateImpostorTtl(packet[..outputLength]);
                address->Flags |= AddressFlag.Impostor;
            }
            else
            {
                address->Flags &= ~AddressFlag.Impostor;
            }

            Interlocked.Increment(ref _modified);
            if (Interlocked.Increment(ref _modifyLogged) <= 5)
                Console.WriteLine($"[Router] UDP modify {parsed.Source}:{parsed.SourcePort} -> " +
                                  $"{parsed.Destination}:{parsed.DestinationPort} ({parsed.PayloadLength} bytes)");
            return plan.Impostor ? RouterUdpAction.SendTaken : RouterUdpAction.PassModified;
        }

        Interlocked.Increment(ref _accepted);
        return RouterUdpAction.Pass;
    }

    public void Dispose() => _policy.Dispose();
}
