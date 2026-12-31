using System.Runtime.InteropServices;
using static TlsMitm.WinDivertPInvoke;

namespace TlsMitm;

/// <summary>
/// Phase 1b UDP plane: one capture handle for the host's outbound UDP and one Forward handle for
/// the LAN client traffic, both at priority -50 so Router keeps its -100 leg. The QUIC verdict is the
/// UdpInterceptor's BlockQuicPolicy, not a second QuicBlocker handle: each datagram is diverted once,
/// classified (QUIC first), then sent back only after the four-state verdict has been applied.
/// Phase 1b deliberately does not wire this into Program; Phase 1c flips that default.
/// </summary>
internal sealed class WinDivertUdpInterceptor : IDisposable
{
    public const short DefaultPriority = -50;
    private static readonly TimeSpan StopWait = TimeSpan.FromSeconds(3);

    private readonly UdpInterceptor _policy;
    private readonly Leg _local;
    private readonly Leg? _forwarded;
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource<Exception> _failure =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _localTask;
    private Task? _forwardedTask;
    private int _started;
    private int _disposed;
    private int _faulted;
    private Exception? _failureReason;
    private long _received;
    private long _accepted;
    private long _dropped;
    private long _replaced;
    private long _invalidVerdicts;
    private long _sendFailures;
    private long _checksumFailures;
    private long _upgradedLocalPass;
    private long _forwardedReceived;
    private long _forwardedAccepted;
    private long _forwardedDropped;
    private long _forwardedReplaced;
    private int _dropLogged;
    private int _invalidLogged;
    private int _sendFailureLogged;
    private int _forwardedAcceptLogged;

    public WinDivertUdpInterceptor(UdpInterceptor policy, LanSide? lan = null, short priority = DefaultPriority,
        string? forwardedFilter = null, short? forwardedPriority = null)
    {
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _local = new Leg("local", "(udp or fragment) and outbound and not impostor", Layer.Network, priority, false);
        try
        {
            if (lan != null)
                _forwarded = new Leg("forwarded", forwardedFilter ?? lan.UdpOrFragmentFilter, Layer.Forward,
                    forwardedPriority ?? priority, true);
        }
        catch
        {
            _local.Dispose();
            _cts.Dispose();
            throw;
        }

        Console.WriteLine($"[UdpBackend] Filter: (udp or fragment) and outbound and not impostor (Network, priority {priority})");
        if (_forwarded != null)
            Console.WriteLine($"[UdpBackend] LAN filter: {_forwarded.Handle.Filter} (Forward, priority {forwardedPriority ?? priority})");
        Console.WriteLine("[UdpBackend] QUIC blocking is the UdpInterceptor's first policy; no separate QuicBlocker handle");
    }

    public UdpInterceptor Policy => _policy;

    /// <summary>Completes with the first capture-leg failure. Normal Dispose does not complete it.</summary>
    public Task<Exception> Failure => _failure.Task;
    public Exception? FailureReason => Volatile.Read(ref _failureReason);
    public long Received => Interlocked.Read(ref _received);
    public long Accepted => Interlocked.Read(ref _accepted);
    public long Dropped => Interlocked.Read(ref _dropped);
    public long Replaced => Interlocked.Read(ref _replaced);
    public long InvalidVerdicts => Interlocked.Read(ref _invalidVerdicts);
    public long SendFailures => Interlocked.Read(ref _sendFailures);
    public long ChecksumFailures => Interlocked.Read(ref _checksumFailures);
    public long UpgradedLocalPass => Interlocked.Read(ref _upgradedLocalPass);
    public long ForwardedReceived => Interlocked.Read(ref _forwardedReceived);
    public long ForwardedAccepted => Interlocked.Read(ref _forwardedAccepted);
    public long ForwardedDropped => Interlocked.Read(ref _forwardedDropped);
    public long ForwardedReplaced => Interlocked.Read(ref _forwardedReplaced);

    /// <summary>
    /// Opens nothing here: both WinDivert handles were opened and validated by the constructor, so a
    /// failure there throws before Program can print Ready. This only starts the two receive loops.
    /// </summary>
    public Task StartAsync()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) return Task.CompletedTask;
        _localTask = Task.Run(() => RunLeg(_local));
        if (_forwarded != null) _forwardedTask = Task.Run(() => RunLeg(_forwarded));
        Console.WriteLine("[UdpBackend] Started");
        return Task.CompletedTask;
    }

    private void RunLeg(Leg leg)
    {
        var recvFailures = 0;
        while (!_cts.IsCancellationRequested)
        {
            bool received;
            try
            {
                received = RunOnce(leg);
            }
            catch (Exception ex)
            {
                if (_cts.IsCancellationRequested) break;
                Fail(leg, "capture loop threw", ex);
                break;
            }

            if (received)
            {
                recvFailures = 0;
                continue;
            }
            if (_cts.IsCancellationRequested) break;
            if (++recvFailures < RecvFailureLimit) continue;

            var error = Marshal.GetLastWin32Error();
            Fail(leg, $"Recv failed {recvFailures} times in a row with Win32 error {error}",
                new IOException($"WinDivertRecv on the {leg.Name} leg keeps failing (Win32 {error})"));
            break;
        }
    }

    private void Fail(Leg leg, string what, Exception error)
    {
        if (Interlocked.Exchange(ref _faulted, 1) != 0) return;
        Volatile.Write(ref _failureReason, error);
        Console.WriteLine($"[UdpBackend] FATAL {leg.Name} leg: {what}: {error}");
        _failure.TrySetResult(error);
        _cts.Cancel();
    }

    private unsafe bool RunOnce(Leg leg)
    {
        if (_cts.IsCancellationRequested) return false;

        var address = (Address*)leg.AddressBuffer;
        int recvLen;
        if (!leg.Handle.Recv((void*)leg.Packet, MTU_MAX, &recvLen, address))
            return false;

        Interlocked.Increment(ref _received);
        if (leg.Forwarded) Interlocked.Increment(ref _forwardedReceived);
        var packet = new ReadOnlySpan<byte>((void*)leg.Packet, recvLen);
        var captured = new UdpInterceptPacket(packet, address->IfIdx, inbound: false, lanSide: leg.Forwarded);
        var decision = _policy.Intercept(in captured);
        var plan = UdpBackendRules.Plan(packet, recvLen, in decision, local: !leg.Forwarded);

        if (plan.RejectReason is { } reason)
        {
            Interlocked.Increment(ref _invalidVerdicts);
            if (Interlocked.Increment(ref _invalidLogged) <= 5)
                Console.WriteLine($"[UdpBackend] rejected verdict on {leg.Name} leg: {reason}");
            return true;
        }

        if (!plan.WillSend)
        {
            Interlocked.Increment(ref _dropped);
            if (leg.Forwarded) Interlocked.Increment(ref _forwardedDropped);
            if (Interlocked.Increment(ref _dropLogged) <= 5)
            {
                UdpPacketParser.Parse(packet, out var parsed);
                Console.WriteLine($"[UdpBackend] dropped QUIC-like {leg.Name} packet to port {parsed.DestinationPort} " +
                                  $"(dropped: {Interlocked.Read(ref _dropped)})");
            }
            return true;
        }

        if (plan.Send == UdpBackendSend.Original)
        {
            // The Accept path sends the original recvLen. Never derive it from a handler-provided
            // replacement, and do not recalculate checksums: the captured bytes go back untouched.
            Interlocked.Increment(ref _accepted);
            address->Flags &= ~AddressFlag.Impostor;
            if (leg.Forwarded)
            {
                Interlocked.Increment(ref _forwardedAccepted);
                if (Interlocked.Increment(ref _forwardedAcceptLogged) <= 5)
                {
                    UdpPacketParser.Parse(packet, out var parsed);
                    Console.WriteLine($"[UdpBackend] accepted forwarded UDP {parsed.Source}:{parsed.SourcePort} -> " +
                                      $"{parsed.Destination}:{parsed.DestinationPort} ({parsed.PayloadLength} bytes)");
                }
            }
            SendOrCount(leg, (void*)leg.Packet, plan.Length, address);
            return true;
        }

        Interlocked.Increment(ref _replaced);
        if (leg.Forwarded) Interlocked.Increment(ref _forwardedReplaced);
        if (plan.UpgradedLocalPass) Interlocked.Increment(ref _upgradedLocalPass);
        var changed = decision.Replacement!.Value.Span;
        var scratch = new Span<byte>((void*)leg.Scratch, plan.Length);
        changed.CopyTo(scratch);
        if (plan.Impostor) UdpBackendRules.CompensateImpostorTtl(scratch);

        if (plan.Impostor) address->Flags |= AddressFlag.Impostor;
        else address->Flags &= ~AddressFlag.Impostor;

        if (!WinDivertPInvoke.WinDivertHelperCalcChecksums((void*)leg.Scratch, plan.Length, address, ChecksumsFlag.All))
            Interlocked.Increment(ref _checksumFailures);
        SendOrCount(leg, (void*)leg.Scratch, plan.Length, address);
        return true;
    }

    private unsafe void SendOrCount(Leg leg, void* packet, int length, Address* address)
    {
        if (leg.Handle.Send(packet, length, null, address)) return;
        var count = Interlocked.Increment(ref _sendFailures);
        if (Interlocked.Increment(ref _sendFailureLogged) <= 5)
            Console.WriteLine($"[UdpBackend] WinDivertSend failed on {leg.Name} leg (Win32 {Marshal.GetLastWin32Error()}, total {count})");
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        _local.Handle.Shutdown();
        _forwarded?.Handle.Shutdown();

        var localStopped = WaitStopped(_localTask);
        var forwardedStopped = WaitStopped(_forwardedTask);
        if (localStopped) _local.Dispose();
        else LogLeak("local");
        if (_forwarded != null)
        {
            if (forwardedStopped) _forwarded.Dispose();
            else LogLeak("forwarded");
        }

        if (localStopped && forwardedStopped) _cts.Dispose();
        Console.WriteLine($"[UdpBackend] Stopped (received {Received}, accepted {Accepted}, dropped {Dropped}, " +
                          $"replaced {Replaced}, invalid {InvalidVerdicts}, send failures {SendFailures}; " +
                          $"forwarded received {ForwardedReceived}, accepted {ForwardedAccepted}, " +
                          $"dropped {ForwardedDropped}, replaced {ForwardedReplaced})");
    }

    private bool WaitStopped(Task? task)
    {
        if (task == null) return true;
        try
        {
            if (task.Wait(StopWait)) return true;
        }
        catch (AggregateException ex)
        {
            // Observe the task's exception here as well as its TCS so it cannot go unobserved.
            Console.WriteLine($"[UdpBackend] capture task faulted during shutdown: {ex.GetBaseException()}");
            return task.IsCompleted;
        }
        return false;
    }

    private void LogLeak(string name)
    {
        // A Receive that is still inside WinDivertRecv may be reading these buffers. Freeing them after a
        // timed-out Wait would be a use-after-free, so leave the leg allocated and say so instead.
        Console.WriteLine($"[UdpBackend] {name} leg did not stop within {StopWait.TotalSeconds:0.#}s; " +
                          "leaving its native buffers and handle allocated to avoid use-after-free");
    }

    // One capture leg and the buffers WinDivertRecv / WinDivertSend touch. A replacement needs a
    // separate destination so the pre-policy packet and its tuple comparison remain readable.
    private sealed class Leg : IDisposable
    {
        public readonly string Name;
        public readonly bool Forwarded;
        public readonly WinDivertHandle Handle;
        public readonly IntPtr Packet;
        public readonly IntPtr Scratch;
        public readonly IntPtr AddressBuffer;

        public unsafe Leg(string name, string filter, Layer layer, short priority, bool forwarded)
        {
            Name = name;
            Forwarded = forwarded;
            Handle = new WinDivertHandle(filter, layer, priority);
            var packet = IntPtr.Zero;
            var scratch = IntPtr.Zero;
            var address = IntPtr.Zero;
            try
            {
                packet = Marshal.AllocHGlobal(MTU_MAX);
                scratch = Marshal.AllocHGlobal(MTU_MAX);
                address = Marshal.AllocHGlobal(ADDR_SIZE);
            }
            catch
            {
                if (packet != IntPtr.Zero) Marshal.FreeHGlobal(packet);
                if (scratch != IntPtr.Zero) Marshal.FreeHGlobal(scratch);
                if (address != IntPtr.Zero) Marshal.FreeHGlobal(address);
                Handle.Dispose();
                throw;
            }
            Packet = packet;
            Scratch = scratch;
            AddressBuffer = address;
            new Span<byte>((void*)Packet, MTU_MAX).Clear();
            new Span<byte>((void*)Scratch, MTU_MAX).Clear();
            new Span<byte>((void*)AddressBuffer, ADDR_SIZE).Clear();
        }

        public void Dispose()
        {
            Handle.Dispose();
            Marshal.FreeHGlobal(Packet);
            Marshal.FreeHGlobal(Scratch);
            Marshal.FreeHGlobal(AddressBuffer);
        }
    }
}
