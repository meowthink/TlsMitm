using System.Diagnostics;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using TlsMitm;
using static TlsMitm.WinDivertPInvoke;

// Live Phase 1b probe for the UDP backend: needs administrator for WinDivert. It starts the
// real WinDivertUdpInterceptor and the real UdpInterceptor, with loopback UDP echo sockets as the
// traffic, so an Accept path, a QUIC Drop, a ModifyAndTake replacement, and the local ModifyAndPass
// upgrade are each a real packet round trip rather than only a pure-function judgement.

if (args.Contains("--help") || args.Contains("-h"))
{
    Console.WriteLine("usage: udpbackendlive");
    Console.WriteLine("  Runs local IPv4/IPv6 UDP echo, default QUIC Drop, ModifyAndTake, ModifyAndPass");
    Console.WriteLine("  (upgraded to Take on the local Network leg), and Dispose checks. Needs administrator.");
    Console.WriteLine("  --lan <ipv4> [--seconds <n>]  watch a real LAN Forward leg without local echo traffic");
    Console.WriteLine("  --lan also accepts --wan <ipv4> to capture after Router SNAT at a lower priority");
    return 0;
}

var failures = new List<string>();
var cases = 0;

void Expect(bool condition, string what)
{
    cases++;
    Console.WriteLine((condition ? "ok   " : "FAIL ") + what);
    if (!condition) failures.Add(what);
}

var isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent())
    .IsInRole(WindowsBuiltInRole.Administrator);
Console.WriteLine($"[udpbackendlive] administrator={isAdmin}");
if (!isAdmin)
{
    Console.WriteLine("[udpbackendlive] needs administrator: WinDivertOpen is denied to a filtered token");
    return 2;
}

var lanArg = Array.IndexOf(args, "--lan") is var at && at >= 0 && at + 1 < args.Length ? args[at + 1] : null;
if (lanArg != null)
{
    var lan = LanSide.Resolve(lanArg);
    if (lan is null) return 2;
    var wanArg = Option(args, "--wan");
    if (wanArg is null || !IPAddress.TryParse(wanArg, out var wan) || wan.AddressFamily != AddressFamily.InterNetwork)
    {
        Console.WriteLine("[udpbackendlive] --lan mode needs --wan <ipv4> for the post-Router source filter");
        return 2;
    }
    var seconds = int.TryParse(Option(args, "--seconds"), out var parsedSeconds) && parsedSeconds > 0
        ? parsedSeconds
        : 60;
    const short forwardedPriority = -200;
    var forwardedFilter = $"(udp or fragment) and ip and not impostor and ip.SrcAddr == {wan}";
    using var lanActive = new WinDivertUdpInterceptor(new UdpInterceptor(), lan,
        forwardedFilter: forwardedFilter, forwardedPriority: forwardedPriority);
    await lanActive.StartAsync();
    Console.WriteLine($"[udpbackendlive] LAN_READY address={lan.Address} ifIdx={lan.IfIdx} seconds={seconds}");
    await Task.Delay(TimeSpan.FromSeconds(seconds));
    Console.WriteLine($"[udpbackendlive] LAN_COUNTS received={lanActive.Received} accepted={lanActive.Accepted} " +
                      $"dropped={lanActive.Dropped} replaced={lanActive.Replaced} invalid={lanActive.InvalidVerdicts} " +
                      $"sendFailures={lanActive.SendFailures} forwardedReceived={lanActive.ForwardedReceived} " +
                      $"forwardedAccepted={lanActive.ForwardedAccepted} forwardedDropped={lanActive.ForwardedDropped} " +
                      $"forwardedReplaced={lanActive.ForwardedReplaced} failure={lanActive.FailureReason?.GetType().Name ?? "none"}");
    return lanActive.FailureReason is null ? 0 : 1;
}

var sampleLan = new LanSide(IPAddress.Parse("192.0.2.24"), IPAddress.Parse("192.0.2.0"),
    IPAddress.Parse("192.0.2.255"), 29);
Expect(CompilesFilter(sampleLan.UdpOrFragmentFilter, Layer.Forward),
    "the LAN udp-or-fragment filter compiles at the Forward layer");

// A complete, valid IETF v1 Initial-like datagram payload. Only the version and long-header shape
// matter to the recogniser; the echo server is the witness that a dropped packet never reached it.
var v1 = new byte[] { 0xC3, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x00, 0x00 };
var draft29 = new byte[] { 0xC3, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0x00, 0x00, 0x00, 0x00 };
var gquicQ042 = new byte[] { 0x0D, 0, 1, 2, 3, 4, 5, 6, 7, 0x51, 0x30, 0x34, 0x32, 0, 0, 0, 0 };

using var stop = new CancellationTokenSource();
using var v4Server = NewEchoSocket(AddressFamily.InterNetwork);
using var v6Server = NewEchoSocket(AddressFamily.InterNetworkV6);
var v4Port = ((IPEndPoint)v4Server.LocalEndPoint!).Port;
var v6Port = ((IPEndPoint)v6Server.LocalEndPoint!).Port;
var v4Loop = EchoLoopAsync(v4Server, stop.Token);
var v6Loop = EchoLoopAsync(v6Server, stop.Token);
WinDivertUdpInterceptor? active = null;

try
{
    // ---- default backend: Accept, Drop, and the merged QUIC-before-UDP order ------------------------
    active = new WinDivertUdpInterceptor(new UdpInterceptor());
    await active.StartAsync();

    var plain4 = Encoding.ASCII.GetBytes("udpbackendlive-plain-ipv4");
    using (var client = Connect(AddressFamily.InterNetwork, v4Port))
    {
        var reply = Exchange(client, plain4, 1500);
        Expect(reply != null && reply.AsSpan().SequenceEqual(plain4),
            "plain IPv4 loopback UDP echo passes Accept unchanged");
    }

    var plain6 = Encoding.ASCII.GetBytes("udpbackendlive-plain-ipv6");
    using (var client = Connect(AddressFamily.InterNetworkV6, v6Port))
    {
        var reply = Exchange(client, plain6, 1500);
        Expect(reply != null && reply.AsSpan().SequenceEqual(plain6),
            "plain IPv6 loopback UDP echo passes Accept unchanged");
    }

    foreach (var (name, payload) in new[] { ("IETF v1", v1), ("draft-29", draft29), ("GQUIC Q042", gquicQ042) })
    {
        using (var client = Connect(AddressFamily.InterNetwork, v4Port))
            Expect(Exchange(client, payload, 500) is null, $"default BlockQuicPolicy drops {name} before the echo server");

        using var confirmClient = Connect(AddressFamily.InterNetwork, v4Port);
        var confirm = Encoding.ASCII.GetBytes($"still-alive-after-{name}");
        var confirmReply = Exchange(confirmClient, confirm, 1500);
        Expect(confirmReply != null && confirmReply.AsSpan().SequenceEqual(confirm),
            $"ordinary UDP still echoes after the {name} drop (no capture loop)");
    }

    // ---- two IPv4 fragments of one UDP datagram: both are Fragment and go through untouched ---------
    {
        using var fragmentReceiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        fragmentReceiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var fragmentPayload = Encoding.ASCII.GetBytes("Zfragmented-echo-still-intact!!");
        var sourcePort = (ushort)((IPEndPoint)fragmentReceiver.LocalEndPoint!).Port;
        SendFragmentedUdp(v4Port, sourcePort, fragmentPayload);
        byte[]? reassembled = null;
        fragmentReceiver.ReceiveTimeout = 1500;
        try
        {
            var buf = new byte[256];
            var n = fragmentReceiver.Receive(buf);
            reassembled = buf[..n];
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock) { }
        Expect(reassembled != null && reassembled.AsSpan().SequenceEqual(fragmentPayload),
            "a two-fragment UDP datagram is accepted by both fragments and reassembled by the echo server");
        Expect(active.Policy.Fragments >= 2,
            $"both fragments reached the parser as Fragment (Fragments={active.Policy.Fragments})");
    }

    Expect(active.Policy.Dropped >= 3 && active.Dropped >= 3,
        "the UdpInterceptor and the backend both count the three dropped QUIC datagrams");
    Console.WriteLine($"[udpbackendlive] default counts received={active.Received} accepted={active.Accepted} " +
                      $"dropped={active.Dropped} replaced={active.Replaced} invalid={active.InvalidVerdicts}");

    var disposeClock = Stopwatch.StartNew();
    active.Dispose();
    disposeClock.Stop();
    active = null;
    Expect(disposeClock.Elapsed < TimeSpan.FromSeconds(3), "Dispose returns after cancellation/shutdown without waiting out its timeout");

    using (var afterDispose = Connect(AddressFamily.InterNetwork, v4Port))
    {
        var after = Encoding.ASCII.GetBytes("udpbackendlive-after-dispose");
        var afterReply = Exchange(afterDispose, after, 1500);
        Expect(afterReply != null && afterReply.AsSpan().SequenceEqual(after),
            "loopback UDP still works after the backend handle is gone");
    }

    // ---- ModifyAndTake: a complete replacement packet goes out through the same tensor / checksum path -
    var takePolicy = new RewriteQuicPolicy(UdpVerdict.ModifyAndTake);
    active = new WinDivertUdpInterceptor(new UdpInterceptor(quicPolicy: takePolicy));
    await active.StartAsync();
    {
        var sniff = new WinDivertHandle($"udp and outbound and udp.DstPort == {v4Port}", Layer.Network, -60,
            Flag.Sniff | Flag.RecvOnly);
        var sniffTask = Task.Run(() => SniffOne(sniff));
        using var client = Connect(AddressFamily.InterNetwork, v4Port);
        client.Ttl = 42;
        var reply = Exchange(client, v1, 1500);
        var expected = RewriteQuicPolicy.ReplacedPayload(v1.Length);
        Expect(takePolicy.Calls >= 1 && reply != null && reply.AsSpan().SequenceEqual(expected),
            "ModifyAndTake replacement is checksum-recalculated and reaches the echo server");
        Expect(active.Replaced >= 1 && active.UpgradedLocalPass == 0,
            "ModifyAndTake is counted as a replacement on the local leg (not as an upgrade)");
        byte[]? sniffed = null;
        try { sniffed = await sniffTask.WaitAsync(TimeSpan.FromSeconds(2)); }
        catch (TimeoutException) { }
        finally { sniff.Dispose(); }
        var sniffParsed = default(UdpPacket);
        if (sniffed != null) UdpPacketParser.Parse(sniffed, out sniffParsed);
        Expect(sniffed != null && sniffParsed.Checksum == UdpChecksumState.Valid,
            "the replacement leaving the backend has a valid UDP checksum");
        Expect(sniffed != null, "the lower-priority sniff handle saw the injected replacement below priority -50");
        if (sniffed != null)
            Expect(sniffed[8] == 42,
                $"Impostor TTL compensation leaves the client's TTL 42 on the wire (saw {sniffed[8]})");
    }
    active.Dispose();
    active = null;

    // ---- local ModifyAndPass must become Take: there is no Router below a Network-layer packet --------
    var passPolicy = new RewriteQuicPolicy(UdpVerdict.ModifyAndPass);
    active = new WinDivertUdpInterceptor(new UdpInterceptor(quicPolicy: passPolicy));
    await active.StartAsync();
    {
        using var client = Connect(AddressFamily.InterNetwork, v4Port);
        var reply = Exchange(client, v1, 1500);
        var expected = RewriteQuicPolicy.ReplacedPayload(v1.Length);
        Expect(passPolicy.Calls >= 1 && reply != null && reply.AsSpan().SequenceEqual(expected),
            "a local ModifyAndPass is upgraded to Take and its replacement round-trips");
        Expect(active.UpgradedLocalPass >= 1, "the local ModifyAndPass upgrade is counted");
    }
    active.Dispose();
    active = null;

    // ---- the same two handles can be opened again after disposal --------------------------------------
    active = new WinDivertUdpInterceptor(new UdpInterceptor());
    await active.StartAsync();
    using (var client = Connect(AddressFamily.InterNetwork, v4Port))
    {
        var reply = Exchange(client, plain4, 1500);
        Expect(reply != null && reply.AsSpan().SequenceEqual(plain4),
            "a new backend opens after the previous one was disposed");
    }
    active.Dispose();
    active = null;
}
catch (Exception ex)
{
    Console.WriteLine($"[udpbackendlive] fatal: {ex}");
    failures.Add("exception: " + ex.GetType().Name);
}
finally
{
    active?.Dispose();
    stop.Cancel();
    v4Server.Dispose();
    v6Server.Dispose();
    try { await Task.WhenAll(v4Loop, v6Loop).WaitAsync(TimeSpan.FromSeconds(2)); }
    catch (Exception) { }
}

if (failures.Count > 0)
{
    Console.WriteLine($"\nudpbackendlive FAIL ({failures.Count})");
    foreach (var failure in failures) Console.WriteLine("  " + failure);
    return 1;
}
Console.WriteLine($"\nudpbackendlive PASS - {cases} cases");
return 0;

static string? Option(string[] args, string name)
{
    var at = Array.IndexOf(args, name);
    return at >= 0 && at + 1 < args.Length ? args[at + 1] : null;
}

static Socket NewEchoSocket(AddressFamily family)
{
    var server = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
    server.Bind(new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback, 0));
    return server;
}

static Socket Connect(AddressFamily family, int port)
{
    var client = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
    client.Connect(new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback, port));
    return client;
}

static byte[]? Exchange(Socket client, byte[] payload, int timeoutMs)
{
    client.Send(payload);
    client.ReceiveTimeout = timeoutMs;
    var buffer = new byte[65536];
    try
    {
        var length = client.Receive(buffer);
        return buffer[..length];
    }
    catch (SocketException ex) when (ex.SocketErrorCode is SocketError.TimedOut or SocketError.WouldBlock)
    {
        return null;
    }
}

static unsafe byte[]? SniffOne(WinDivertHandle handle)
{
    var packet = Marshal.AllocHGlobal(MTU_MAX);
    var address = Marshal.AllocHGlobal(ADDR_SIZE);
    try
    {
        int length;
        if (!handle.Recv((void*)packet, MTU_MAX, &length, (Address*)address)) return null;
        var copy = new byte[length];
        Marshal.Copy(packet, copy, 0, length);
        return copy;
    }
    finally
    {
        Marshal.FreeHGlobal(packet);
        Marshal.FreeHGlobal(address);
    }
}

static unsafe bool CompilesFilter(string filter, Layer layer)
{
    var obj = stackalloc byte[4096];
    return WinDivertPInvoke.WinDivertHelperCompileFilter(filter, layer, obj, 4096, out _, out _);
}

static void SendFragmentedUdp(int destinationPort, ushort sourcePort, byte[] payload)
{
    var udp = new byte[8 + payload.Length];
    BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
    BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), (ushort)destinationPort);
    BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
    // A zero UDP checksum is legal for IPv4 (RFC 768) and avoids computing a pseudo-header sum here.
    payload.CopyTo(udp, 8);

    const int firstDataLength = 24; // a multiple of eight: the UDP header plus the first payload bytes
    var first = Fragment(udp.AsSpan(0, firstDataLength), 0x4242, 0x2000);
    var second = Fragment(udp.AsSpan(firstDataLength), 0x4242, (ushort)(firstDataLength / 8));
    using var raw = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Udp);
    raw.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
    var destination = new IPEndPoint(IPAddress.Loopback, 0);
    raw.SendTo(first, destination);
    raw.SendTo(second, destination);
}

static byte[] Fragment(ReadOnlySpan<byte> data, ushort id, ushort flagsAndOffset)
{
    var packet = new byte[20 + data.Length];
    packet[0] = 0x45;
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), id);
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), flagsAndOffset);
    packet[8] = 64;
    packet[9] = 17;
    BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12, 4), 0x7F000001);
    BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16, 4), 0x7F000001);
    data.CopyTo(packet.AsSpan(20));
    uint sum = 0;
    for (var i = 0; i < 20; i += 2) sum += (uint)((packet[i] << 8) | packet[i + 1]);
    while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
    BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), (ushort)~sum);
    return packet;
}

static async Task EchoLoopAsync(Socket server, CancellationToken ct)
{
    var buffer = new byte[65536];
    EndPoint any = server.AddressFamily == AddressFamily.InterNetwork
        ? new IPEndPoint(IPAddress.Any, 0)
        : new IPEndPoint(IPAddress.IPv6Any, 0);
    try
    {
        while (!ct.IsCancellationRequested)
        {
            var received = await server.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, ct).ConfigureAwait(false);
            await server.SendToAsync(buffer.AsMemory(0, received.ReceivedBytes), SocketFlags.None,
                received.RemoteEndPoint, ct).ConfigureAwait(false);
        }
    }
    catch (OperationCanceledException) { }
    catch (ObjectDisposedException) { }
    catch (SocketException) when (ct.IsCancellationRequested) { }
}

internal sealed class RewriteQuicPolicy : IQuicPolicy
{
    private readonly UdpVerdict _verdict;

    public RewriteQuicPolicy(UdpVerdict verdict) => _verdict = verdict;
    public int Calls { get; private set; }

    public UdpDecision Decide(in UdpQuicVisit visit)
    {
        Calls++;
        var replacement = visit.Packet.ToArray();
        var changed = ReplacedPayload(visit.Parsed.PayloadLength);
        changed.CopyTo(replacement.AsSpan(visit.Parsed.PayloadOffset, visit.Parsed.PayloadLength));
        return _verdict == UdpVerdict.ModifyAndPass
            ? UdpDecision.ModifyAndPass(replacement)
            : UdpDecision.ModifyAndTake(replacement);
    }

    public static byte[] ReplacedPayload(int length)
    {
        var payload = new byte[length];
        for (var i = 0; i < payload.Length; i++) payload[i] = (byte)('0' + i % 10);
        return payload;
    }
}
