using System.Net;
using System.Net.Sockets;

namespace Router;

// The IPv6 side: a DHCPv6 client asking the WAN for a prefix, and the Router Advertisements that give the
// LAN an address. A fixed ULA is advertised independently of the delegation; without one, the first /64
// of the delegation is advertised as before. One thread owns both because the resolver option is shared
// state and an address must be withdrawn before it is removed.
public sealed class V6Router
{
    internal enum PdPrefixAction { Install, Withdraw, Keep }

    // A fixed ULA belongs to startup and shutdown; a delegation may replenish fallback DNS but cannot
    // install or withdraw the LAN prefix, reset its advertisement schedule, or move its resolver listener.
    internal static PdPrefixAction PrefixAction(Ula64? fixedLan, PdStep step) =>
        fixedLan is not null ? PdPrefixAction.Keep
        : step is PdWithdrawn ? PdPrefixAction.Withdraw
        : PdPrefixAction.Install;

    private static readonly IPAddress AllRelayAgents = IPAddress.Parse(Dhcp6.AllRelayAgentsAndServers);
    private static readonly IPAddress AllNodes = IPAddress.Parse("ff02::1");
    private static readonly IPAddress AllRouters = IPAddress.Parse("ff02::2");

    // RFC 4861 §6.2.1's default MaxRtrAdvInterval, used for both the interval draw and the lifetimes that
    // are quoted as a multiple of it.
    private static readonly TimeSpan RaInterval = TimeSpan.FromSeconds(600);

    // RFC 4861 §6.2.1 requires AdvDefaultLifetime to be zero or a value between MaxRtrAdvInterval and
    // 9000; three intervals is its default. RFC 8106 §5.1 asks for a resolver lifetime of at least three
    // intervals, so that a missed advertisement does not take the resolver away with it.
    private static readonly uint RouterLifetime = (uint)(3 * RaInterval.TotalSeconds);
    private static readonly uint DnsLifetime = (uint)(3 * RaInterval.TotalSeconds);

    // RFC 8781 §4.1: "By default, the value of the Scaled Lifetime field SHOULD be set to the lesser of
    // 3 x MaxRtrAdvInterval [RFC4861] divided by 8, or 8191." That is 225 in the field, and this side is
    // counted in seconds because §4.1 makes the receiver multiply by 8, so the figure here is 1800 s - far
    // inside the 65528 s the 13-bit field caps at. It is the same three intervals that §6.2.1 and RFC 8106
    // §5.1 set the two lifetimes above to, which is what §4.1's "does not expire before the default
    // router" requirement asks for.
    private static readonly uint Pref64Lifetime = (uint)(3 * RaInterval.TotalSeconds);

    // How long to wait for a freshly added address to leave Duplicate Address Detection before putting the
    // DNS listeners on it. RFC 4862 §5.1's defaults are DupAddrDetectTransmits (1) times RetransTimer
    // (1000 msec) plus a random delay of up to 1000 msec, so this covers the default and still returns
    // promptly when an address is refused for some other reason.
    private static readonly TimeSpan UsableAddressWait = TimeSpan.FromSeconds(4);

    // RFC 9915 §12: the IAID "MUST be consistent across restarts of the DHCP client", and "if the client
    // uses only one IAID, it can use a well-known value". This client has exactly one IA_PD on this
    // interface, so a constant is the value that stays stable.
    private const uint Iaid = 0x524F5636;

    private readonly string _lanName;
    private readonly int _lanIfIdx;
    private readonly IPAddress _lanLinkLocal;
    private readonly byte[] _lanMac;
    private readonly uint _mtu;
    private readonly UdpClient? _dhcp;
    private readonly Socket _icmp;
    private readonly PdClient? _pd;
    private readonly Ula64? _ula;

    private RaSchedule? _ra;
    // The solicitations waiting for their answer. One slot used to be enough for the single host a home
    // LAN usually has, but two hosts that solicit inside the same 50 ms tick each had their answer
    // scheduled - and the second overwrite left the first waiting for the next periodic advertisement.
    // RFC 4861 §6.2.6 allows one answer per solicitation; the queue is what keeps them distinct, and a
    // multicast answer is collapsed into the pending one rather than enqueued again because a single
    // advertisement answers every solicitor. The bound is the overflow answer to a host that spams
    // solicitations: dropped here, retried by its own §6.2.6 retransmission.
    private readonly Queue<(DateTime At, IPAddress? To)> _answers = new();
    private const int MaxPendingAnswers = 64;
    private Dhcp6Prefix? _installed;
    private IPAddress? _installedAddress;
    private IPAddress? _ulaAddress;
    private bool _ownsInstalledAddress;
    private bool _ownsUlaAddress;
    private DateTime _preferredUntil;
    private DateTime _validUntil;
    private IReadOnlyList<byte[]> _dns = Array.Empty<byte[]>();
    // Whether the resolver is actually listening on the address below, which is what decides whether the
    // advertisement may name it.
    private bool _resolverListening;

    // Set once this run has a resolver of its own. The advertisement then names this host's own LAN
    // address as the recursive resolver rather than the delegation's, which is what puts every answer a
    // LAN client gets through the resolver that takes the ECH configuration out of it.
    public bool AnswersDnsItself { get; set; }

    // Set when this run's resolver synthesizes AAAA records. The advertisement then carries RFC 8781's
    // PREF64 option, which is the other half of the pairing RFC 6147 §5.2 asks for - "The same algorithm
    // to create an IPv6 address from an IPv4 address MUST be used by both a DNS64 ... and by an IPv6/IPv4
    // translator" - because a host that synthesizes for itself has to be given the prefix the answers it
    // is already receiving were built with.
    public Pref64Config? Pref64 { get; set; }

    // Raised on this thread with the address installed on the LAN interface, and with null when it is
    // taken back. A socket bound to an address no interface holds fails, so the resolver's IPv6 listener
    // is opened from here instead of at startup beside the IPv4 one. The handler reports whether its UDP
    // listener bound: naming an address nothing listens on is the failure this choice exists to avoid.
    public event Func<IPAddress?, bool>? ResolverAddressChanged;

    private V6Router(string lanName, int lanIfIdx, IPAddress lanLinkLocal, byte[] lanMac,
        uint mtu, UdpClient? dhcp, Socket icmp, PdClient? pd, Ula64? ula)
    {
        _lanName = lanName;
        _lanIfIdx = lanIfIdx;
        _lanLinkLocal = lanLinkLocal;
        _lanMac = lanMac;
        _mtu = mtu;
        _dhcp = dhcp;
        _icmp = icmp;
        _pd = pd;
        _ula = ula;
    }

    public static V6Router? Open(InterfaceInfo wan, InterfaceInfo lan, Ula64? ula)
    {
        if (Host.LinkLocal(lan.IfIdx) is not { } lanFound)
        {
            Console.WriteLine($"[Router] IPv6 off: {lan.Name} has no link-local address, which is the source a");
            Console.WriteLine("[Router]   Router Advertisement must carry (RFC 4861 §4.2).");
            return null;
        }
        var lanLink = WithScope(lanFound.Address, lan.IfIdx);
        Console.WriteLine($"[Router] IPv6 LAN link-local on {lan.Name}: {lanLink} ({lanFound.State})");
        // A Deprecated link-local still sends, and the RA names it as the source, so the checksum matches;
        // the state is reported because it usually means the interface has not finished coming up.
        if (!lanFound.State.Equals("Preferred", StringComparison.OrdinalIgnoreCase))
            Console.WriteLine($"[Router]   it is {lanFound.State}, not Preferred: an advertisement names it anyway");
        var lanMac = Host.MacAddress(lan.Name);
        if (lanMac is null)
        {
            Console.WriteLine($"[Router] IPv6 off: {lan.Name} reports no hardware address for the Source Link-Layer option.");
            return null;
        }

        var mtu = Host.QueryMtu(wan.IfIdx) ?? 0;
        Socket? icmp;
        try
        {
            icmp = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, ProtocolType.IcmpV6);
            icmp.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastLoopback, false);
            icmp.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IpTimeToLive, (int)Ra6.HopLimit);
            icmp.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, (int)Ra6.HopLimit);
            icmp.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, lan.IfIdx);
            icmp.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership,
                new IPv6MulticastOption(AllRouters, lan.IfIdx));
            icmp.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            Console.WriteLine($"[Router] IPv6 off: {ex.GetType().Name}: {ex.Message}");
            return null;
        }

        UdpClient? dhcp = null;
        PdClient? pd = null;
        if (Host.LinkLocal(wan.IfIdx) is { } wanFound)
        {
            var wanLink = WithScope(wanFound.Address, wan.IfIdx);
            Console.WriteLine($"[Router] IPv6 WAN link-local on {wan.Name}: {wanLink} ({wanFound.State})");
            if (Host.MacAddress(wan.Name) is { } wanMac)
            {
                try
                {
                    dhcp = new UdpClient(AddressFamily.InterNetworkV6);
                    dhcp.Client.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
                    dhcp.Client.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastLoopback, false);
                    dhcp.Client.Bind(new IPEndPoint(wanLink, Dhcp6.ClientPort));
                    dhcp.Client.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership,
                        new IPv6MulticastOption(AllRelayAgents, wan.IfIdx));
                    dhcp.Client.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface,
                        wan.IfIdx);
                    pd = new PdClient(Dhcp6.DuidLl(wanMac), Iaid, 60, Random.Shared.NextDouble);
                    Console.WriteLine($"[Router] DHCPv6 PD from {wanLink} ({wan.Name}) as IAID {Iaid:x8}, " +
                                      (ula is null
                                          ? $"advertising on {lan.Name} when a prefix arrives"
                                          : $"keeping {ula} on {lan.Name} independent of the delegation"));
                }
                catch (Exception ex) when (ex is SocketException or ArgumentException)
                {
                    Console.WriteLine($"[Router] DHCPv6 off: {ex.GetType().Name}: {ex.Message}");
                    if (ex is SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse })
                        Console.WriteLine("[Router]   holders of that port: Get-NetUDPEndpoint -LocalPort 546");
                    dhcp?.Dispose();
                    dhcp = null;
                    pd = null;
                }
            }
            else
                Console.WriteLine($"[Router] DHCPv6 off: {wan.Name} reports no hardware address for a DUID-LL.");
        }
        else
            Console.WriteLine($"[Router] DHCPv6 off: {wan.Name} has no link-local address to ask for a prefix from.");

        if (pd is null && ula is null)
        {
            icmp.Dispose();
            Console.WriteLine("[Router] IPv6 off: neither a fixed ULA nor DHCPv6-PD can provide a LAN prefix.");
            return null;
        }

        // Windows' own advertiser on the LAN is reported rather than turned off: if it is enabled, the host
        // advertises the prefix this program installs too, with its own lifetimes and no resolver option, so
        // a live run's RAs stop being attributable to one sender. Measured 2026-10-31 on this host: disabled.
        var advertiser = Host.QueryRaAdvertiser(lan.IfIdx);
        Console.WriteLine($"[Router] IPv6 on {lan.Name}: Windows' own Router Advertisements are " +
                          $"{advertiser ?? "unreadable"}");

        return new V6Router(lan.Name, lan.IfIdx, lanLink, lanMac, mtu, dhcp, icmp, pd, ula);
    }

    // One thread for the whole run: receive, retransmit, advertise. The 50 ms tick is far below any
    // interval either side keeps, and it keeps shutdown to one loop check.
    public void Run(CancellationToken token)
    {
        var buffer = new byte[1500];
        try
        {
            var now = DateTime.UtcNow;
            _pd?.Start(now);
            if (_ula is { } fixedLan && !InstallFixed(fixedLan, now))
            {
                Console.WriteLine("[Router] fixed ULA installation failed; stopping the IPv6 side rather than running without it.");
                return;
            }
            while (!token.IsCancellationRequested)
            {
                now = DateTime.UtcNow;
                DrainDhcp6(now);
                DrainSolicitations(now, buffer);
                if (_pd is { } pd)
                    foreach (var step in pd.Poll(now)) Apply(step, now);
                Timer(now);
                Thread.Sleep(50);
            }
        }
        catch (Exception ex)
        {
            // Nobody awaits this task, so a fault would end the IPv6 side with no line at all.
            Console.WriteLine($"[Router] IPv6 side failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            Shutdown();
        }
    }

    private void DrainDhcp6(DateTime now)
    {
        if (_dhcp is not { } dhcp || _pd is not { } pd) return;
        int available;
        try
        {
            available = dhcp.Available;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            return;
        }
        while (available > 0)
        {
            IPEndPoint from = new(IPAddress.IPv6Any, 0);
            byte[] datagram;
            try
            {
                datagram = dhcp.Receive(ref from);
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"[Router] DHCPv6 receive failed: {ex.Message}");
                return;
            }
            foreach (var step in pd.Receive(datagram, from.Address, now)) Apply(step, now);
            try
            {
                available = dhcp.Available;
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                return;
            }
        }
    }

    private void DrainSolicitations(DateTime now, byte[] buffer)
    {
        while (true)
        {
            EndPoint from = new IPEndPoint(IPAddress.IPv6Any, 0);
            int length;
            try
            {
                if (_icmp.Available == 0) return;
                length = _icmp.ReceiveFrom(buffer, ref from);
            }
            catch (SocketException ex)
            {
                Console.WriteLine($"[Router] ICMPv6 receive failed: {ex.Message}");
                return;
            }

            var message = buffer.AsSpan(0, length);
            // A raw IPv6 socket is handed the ICMPv6 message with no IPv6 header in front of it, so the
            // first octet is the type. Every ICMPv6 message this host sees arrives here, so everything
            // that is not type 133 leaves without a line.
            if (message.Length == 0 || message[0] != Ra6.Solicitation) continue;
            if (!Ra6.TrySolicitation(message, out var why))
            {
                Console.WriteLine($"[Router] malformed Router Solicitation from {from}: {why}");
                continue;
            }
            if (_ra is null) continue;

            var source = ((IPEndPoint)from).Address;
            var unicast = !source.Equals(IPAddress.IPv6Any) && !source.IsIPv6Multicast;
            var due = _ra.Solicit(now, !unicast);
            if (unicast)
            {
                if (_answers.Count < MaxPendingAnswers)
                    _answers.Enqueue((due, WithScope(source, _lanIfIdx)));
            }
            else if (!_answers.Any(answer => answer.To is null) && _answers.Count < MaxPendingAnswers)
            {
                // The earliest pending multicast answer serves this one too, so it is only enqueued when
                // none is pending; a later multicast RA this close to the last would also break the
                // MIN_DELAY_BETWEEN_RAS bound the schedule holds.
                _answers.Enqueue((due, null));
            }
            Console.WriteLine($"[Router] Router Solicitation from {source}: answering " +
                              $"{(unicast ? "it directly" : "to all nodes")}");
        }
    }

    private void Apply(PdStep step, DateTime now)
    {
        switch (step)
        {
            case PdTransmit transmit:
                if (_dhcp is not { } dhcp) break;
                // RFC 9915 §14: a client's messages go to All_DHCP_Relay_Agents_and_Servers, and the interface
                // they leave by is the socket's own IPV6_MULTICAST_IF rather than anything in the address.
                try
                {
                    dhcp.Send(transmit.Datagram, transmit.Datagram.Length,
                        new IPEndPoint(AllRelayAgents, Dhcp6.ServerPort));
                    Console.WriteLine($"[Router] dhcp6 {transmit.Note} -> {AllRelayAgents}");
                }
                catch (SocketException ex)
                {
                    Console.WriteLine($"[Router] dhcp6 send to {AllRelayAgents} failed: {ex.Message}");
                }
                break;

            case PdDelegated delegated:
                Console.WriteLine($"[Router] dhcp6 {delegated.Note} {delegated.Prefix} " +
                                  $"preferred {delegated.Preferred.TotalHours:0.#}h valid {delegated.Valid.TotalHours:0.#}h " +
                                  $"from {delegated.Server}" +
                                  (delegated.Dns.Count == 0
                                      ? ""
                                      : $", resolver option {string.Join(',', delegated.Dns.Select(Format))}"));
                var delegatedAction = PrefixAction(_ula, delegated);
                if (delegatedAction == PdPrefixAction.Install)
                    Install(delegated, now);
                else if (delegatedAction == PdPrefixAction.Keep && delegated.Dns.Count > 0)
                    _dns = delegated.Dns;
                break;

            case PdWithdrawn withdrawn:
                Console.WriteLine($"[Router] dhcp6 prefix withdrawn: {withdrawn.Why}");
                var withdrawalAction = PrefixAction(_ula, withdrawn);
                if (withdrawalAction == PdPrefixAction.Withdraw)
                    Withdraw(now);
                else if (withdrawalAction == PdPrefixAction.Keep)
                    _dns = Array.Empty<byte[]>();
                break;
        }
    }

    private bool InstallFixed(Ula64 fixedLan, DateTime now)
    {
        var address = fixedLan.Address;
        if (!Host.AddIpv6Address(address, Ula64.Length, _lanIfIdx, out var created))
        {
            Console.WriteLine($"[Router] {fixedLan} is not installed, so it is not advertised.");
            return false;
        }

        var (state, waited) = Host.WaitUsableAddress(address, _lanIfIdx, UsableAddressWait);
        if (waited || !Host.IsUsable(state))
        {
            Console.WriteLine($"[Router] {address} on ifIdx {_lanIfIdx} reads {state ?? "absent"}" +
                              (waited ? " after waiting for Duplicate Address Detection" : "") + ".");
        }
        if (!Host.IsUsable(state))
        {
            Console.WriteLine($"[Router] {fixedLan} is not usable, so it is not advertised.");
            if (created) Host.RemoveIpv6Address(address, _lanIfIdx);
            ResolverAddressChanged?.Invoke(null);
            return false;
        }

        _ulaAddress = address;
        _ownsUlaAddress = created;
        _ra = new RaSchedule(now, Random.Shared.NextDouble, RaInterval);
        _resolverListening = AnswersDnsItself && ResolverAddressChanged?.Invoke(address) == true;
        Console.WriteLine($"[Router] LAN {address}/{Ula64.Length} on {_lanName} (ifIdx {_lanIfIdx}); " +
                          $"advertising fixed {fixedLan} with lifetime {Ula64.LifetimeSeconds}s, " +
                          (_mtu == 0 ? "no MTU option" : $"MTU {_mtu}") + ", " + ResolverText(address));
        return true;
    }

    private void Install(PdDelegated delegated, DateTime now)
    {
        // Checked first, because a prefix this LAN cannot hold must not disturb the one it already advertises:
        // the lifetimes below belong to this Reply, and writing them while the old prefix stays installed
        // would tell the hosts a validity that belongs to a delegation nobody has.
        if (!delegated.Prefix.TryLanSubnet(out var subnet))
        {
            Console.WriteLine($"[Router] {delegated.Prefix} cannot be a LAN subnet, so it is not advertised.");
            return;
        }

        _preferredUntil = now + delegated.Preferred;
        _validUntil = now + delegated.Valid;
        // The option is optional in a Reply, so an answer that names no resolver keeps the one learned
        // earlier rather than taking the LAN's resolver away mid-delegation.
        if (delegated.Dns.Count > 0) _dns = delegated.Dns;

        if (_installed is { } previous && !previous.SameAs(subnet))
        {
            // The hosts have to be told the old prefix is gone before the address that owns it is taken
            // down, and before the new advertisement offers a second one (RFC 4862 §5.5.3(e)). Clearing the
            // record of it matters for the same reason: if the new address cannot be installed, this run must
            // not go on claiming to hold the prefix it just removed.
            WithdrawRouters(now);
            RemoveAddress();
            _installed = null;
            _ra = null;
        }

        if (_installed is null)
        {
            var address = InterfaceAddress(subnet);
            if (!Host.AddIpv6Address(address, subnet.Length, _lanIfIdx, out var created))
            {
                Console.WriteLine("[Router] the delegated prefix is not installed, so it is not advertised either.");
                return;
            }
            _installed = subnet;
            _installedAddress = address;
            _ownsInstalledAddress = created;
            _ra = new RaSchedule(now, Random.Shared.NextDouble, RaInterval);
            // Between the address going on the interface and the listeners being put on it: while Duplicate
            // Address Detection is still running the bind is refused, and the advertisement below would then
            // name the delegation's resolver instead of this one.
            var (state, waited) = Host.WaitUsableAddress(address, _lanIfIdx, UsableAddressWait);
            if (waited || !Host.IsUsable(state))
            {
                Console.WriteLine($"[Router] {address} on ifIdx {_lanIfIdx} reads {state ?? "absent"}" +
                                  (waited ? " after waiting for Duplicate Address Detection" : "") + ".");
            }
            // Before the line below, so what that line says about the resolver is what the listeners did.
            // No handler at all means this run answers no DNS, which is the same answer as a handler whose
            // bind failed.
            _resolverListening = AnswersDnsItself && ResolverAddressChanged?.Invoke(address) == true;
            Console.WriteLine($"[Router] LAN {address}/{subnet.Length} on {_lanName} (ifIdx {_lanIfIdx}); " +
                              $"advertising {subnet} with router lifetime {RouterLifetime}s, " +
                              (_mtu == 0 ? "no MTU option" : $"MTU {_mtu}") + ", " + ResolverText(address));
            return;
        }

        // The same prefix came back with fresh lifetimes. The next advertisement carries them, and a burst
        // now is what a host that has just woken up needs (RFC 4861 §6.2.4).
        _ra?.Announce(now);
    }

    private void Withdraw(DateTime now)
    {
        WithdrawRouters(now);
        RemoveAddress();
        _ra = null;
        _answers.Clear();
        _installed = null;
        _installedAddress = null;
        _dns = Array.Empty<byte[]>();
    }

    private void WithdrawFixed(DateTime now)
    {
        WithdrawRouters(now);
        RemoveAddress();
        _ra = null;
        _answers.Clear();
        _ulaAddress = null;
        _dns = Array.Empty<byte[]>();
    }

    private void WithdrawRouters(DateTime now)
    {
        var prefix = _ulaAddress is not null ? _ula?.PrefixInformation : _installed;
        if (prefix is not { } advertised) return;
        // RFC 4861 §6.2.5 allows up to MAX_FINAL_RTR_ADVERTISEMENTS final advertisements with a router
        // lifetime of zero; the prefix inside them carries both lifetimes at zero (RFC 4862 §5.5.3(e)).
        var message = Ra6.Withdraw(Advertisement(advertised, 0, 0, 0, 0), _lanLinkLocal, AllNodes);
        for (var i = 0; i < RaSchedule.MaxFinalAdvertisements; i++) Send(message, null);
        Console.WriteLine($"[Router] advertised {advertised} with both lifetimes zero");
    }

    private void RemoveAddress()
    {
        var address = _ulaAddress ?? _installedAddress;
        if (address is null) return;
        var owned = _ulaAddress is not null ? _ownsUlaAddress : _ownsInstalledAddress;
        if (owned)
            Host.RemoveIpv6Address(address, _lanIfIdx);
        else
            Console.WriteLine($"[Router] left pre-existing {address} on ifIdx {_lanIfIdx}");
        if (_ulaAddress is not null)
        {
            _ulaAddress = null;
            _ownsUlaAddress = false;
        }
        else
        {
            _installedAddress = null;
            _ownsInstalledAddress = false;
        }
        // The listener bound to it has to go with it: a socket left bound to an address that is no longer
        // installed keeps nothing reachable and reports nothing.
        ResolverAddressChanged?.Invoke(null);
    }

    private void Timer(DateTime now)
    {
        if (_ra is not { } schedule) return;
        // Every due answer goes out in its own turn: a unicast answer is not part of the interface's
        // multicast clock (§6.2.6), and only the multicast one resets it.
        while (_answers.Count > 0 && now >= _answers.Peek().At)
        {
            var (_, to) = _answers.Dequeue();
            var multicast = to is null;
            Advertise(now, to);
            if (multicast) schedule.Sent(now);
        }
        if (schedule.Due(now))
        {
            Advertise(now, null);
            schedule.Sent(now);
        }
    }

    private void Advertise(DateTime now, IPAddress? unicastTo)
    {
        var prefix = _ula?.PrefixInformation ?? _installed;
        if (prefix is not { } advertised) return;
        var valid = _ula is null ? Remaining(_validUntil, now) : Ula64.LifetimeSeconds;
        var preferred = _ula is null ? Remaining(_preferredUntil, now) : Ula64.LifetimeSeconds;
        var advertisement = Advertisement(advertised, valid, preferred, DnsLifetime, RouterLifetime);
        var message = Ra6.Build(advertisement, _lanLinkLocal, unicastTo ?? AllNodes);
        // The line is the only view of an advertisement this program gets before a host answers it, so it
        // names what went where and with which lifetimes. The resolver half is named per advertisement and
        // not only at install, because whether this process listens on the LAN address can change between
        // the two, and which address the RDNSS option carries is the whole question a client's DNS answer
        // turns on.
        Console.WriteLine($"[Router] ra {advertised} preferred {preferred}s valid {valid}s " +
                          $"from {_lanLinkLocal} to {unicastTo ?? AllNodes}, {ResolverOptions(advertisement)}");
        Send(message, unicastTo);
    }

    // What the advertisement's RFC 8106 §5.1 and RFC 8781 §4 options carry, as the client will read them:
    // the addresses in the order they are written and the lifetime they share, or the fact that no option
    // went out at all.
    private static string ResolverOptions(RaAdvertisement advertisement) =>
        (advertisement.RecursiveDns.Count == 0
            ? "no RDNSS option"
            : $"rdnss {string.Join(',', advertisement.RecursiveDns.Select(Format))} " +
              $"lifetime {advertisement.DnsLifetime}s")
        + (advertisement.Pref64 is { } pref64
            ? $", pref64 {pref64.Prefix.Prefix}/{pref64.Prefix.PrefixLength} " +
              $"lifetime {pref64.LifetimeSeconds}s"
            : ", no PREF64 option");

    private RaAdvertisement Advertisement(Dhcp6Prefix prefix, uint valid, uint preferred, uint dnsLifetime,
        uint routerLifetime)
    {
        var resolverAddress = _ulaAddress ?? _installedAddress;
        var recursiveDns = RecursiveDns(_resolverListening ? resolverAddress : null, _dns);
        if (_ula is { } fixedLan)
            return fixedLan.Advertisement(_lanMac, _mtu, recursiveDns, Pref64);
        return new RaAdvertisement
        {
            LinkLayerAddress = _lanMac,
            Prefix = prefix,
            PreferredLifetime = preferred,
            ValidLifetime = valid,
            Mtu = _mtu,
            RouterLifetime = routerLifetime,
            RecursiveDns = recursiveDns,
            DnsLifetime = dnsLifetime,
            Pref64 = Pref64 is { } advertised ? new Pref64Advertisement(advertised, Pref64Lifetime) : null,
        };
    }

    // The address the RDNSS option names (RFC 8106 §5.1). This process' own LAN address is what makes
    // every answer a LAN client gets pass through the resolver that takes the ECH configuration out of
    // it; the delegation's own resolver option is what goes out instead when this run answers nothing - or
    // could not bind the address - because an address with no listener behind it is worse than one this
    // program does not control.
    public static byte[][] RecursiveDns(IPAddress? own, IReadOnlyList<byte[]> delegated) =>
        own is null ? [.. delegated] : [own.GetAddressBytes()];

    private string ResolverText(IPAddress own)
    {
        var asked = _dns.Count == 0 ? "nothing" : string.Join(',', _dns.Select(Format));
        if (_resolverListening)
            return $"resolver {Format(own.GetAddressBytes())} (this process, listening on it; it asks {asked})";
        if (!AnswersDnsItself)
            return _dns.Count == 0
                ? "no resolver (the Reply named none)"
                : $"resolver {asked}";
        var named = _dns.Count == 0 ? "none" : asked;
        return $"resolver {named} (this process could not listen on {Format(own.GetAddressBytes())})";
    }

    private void Send(byte[] message, IPAddress? unicastTo)
    {
        var destination = unicastTo is null ? AllNodes : WithScope(unicastTo, _lanIfIdx);
        try
        {
            _icmp.SendTo(message, new IPEndPoint(destination, 0));
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            Console.WriteLine($"[Router] Router Advertisement to {destination} failed: {ex.Message}");
        }
    }

    private void Shutdown()
    {
        var now = DateTime.UtcNow;
        // RFC 9915 §18.2.7 orders the withdrawal before the Release datagram, and PdClient emits the two
        // steps in that order; Apply handles each where it lands.
        if (_pd is { } pd)
            foreach (var step in pd.Release(now)) Apply(step, now);
        if (_ula is null)
            Withdraw(now);
        else
            WithdrawFixed(now);
        _dhcp?.Dispose();
        _icmp.Dispose();
        Console.WriteLine("[Router] IPv6 side stopped");
    }

    // The lifetime a host is told is what is left of the delegation, counted down as it goes: RFC 4861
    // §6.2.1 allows either a decrementing value or a fixed one, and only the decrementing one keeps the
    // host's own expiry in step with the server's.
    private static uint Remaining(DateTime until, DateTime now)
    {
        var seconds = (until - now).TotalSeconds;
        return seconds <= 0 ? 0 : (uint)Math.Min(uint.MaxValue, seconds);
    }

    // The address this router holds inside the delegated subnet: the network address with the last bit
    // set, i.e. ::1. The prefix length is what installs the on-link route for the whole /64.
    private static IPAddress InterfaceAddress(Dhcp6Prefix subnet)
    {
        var bytes = (byte[])subnet.Address.Clone();
        bytes[15] |= 1;
        return new IPAddress(bytes);
    }

    // A link-local destination is only routable with the interface it belongs to attached, and an address
    // that came off a receive endpoint may carry none.
    private static IPAddress WithScope(IPAddress address, int ifIdx) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv6LinkLocal && address.ScopeId == 0
            ? new IPAddress(address.GetAddressBytes(), ifIdx)
            : address;

    private static string Format(byte[] address) => new IPAddress(address).ToString();
}
