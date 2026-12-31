namespace TlsMitm;

/// <summary>
/// One UDP conversation, canonicalised as client→server. Interface index and capture leg are part of the
/// identity: the same tuple seen on a LAN forward leg is a different traffic path than the host's own
/// outbound leg, and a later backend must not merge the two. The reverse packet is found by building the
/// key with inbound = true, which swaps endpoints.
/// </summary>
internal readonly record struct UdpFlowKey(
    bool V6,
    ulong ClientHi, ulong ClientLo, ushort ClientPort,
    ulong ServerHi, ulong ServerLo, ushort ServerPort,
    int InterfaceIndex, bool LanSide)
{
    public static UdpFlowKey Create(in UdpPacket packet, int interfaceIndex, bool inbound, bool lanSide = false)
    {
        var client = inbound ? packet.Destination : packet.Source;
        var server = inbound ? packet.Source : packet.Destination;
        var clientPort = inbound ? packet.DestinationPort : packet.SourcePort;
        var serverPort = inbound ? packet.SourcePort : packet.DestinationPort;
        return new UdpFlowKey(client.V6, client.Hi, client.Lo, clientPort,
            server.Hi, server.Lo, serverPort, interfaceIndex, lanSide);
    }
}

/// <summary>
/// State kept for one flow. Protocols accumulates rather than replaces because a WebRTC allocation
/// carries STUN, then DTLS, then SRTP on the same five-tuple. QuicFamily is the long-header verdict that
/// lets a later short-header packet be attributed to QUIC; HandlerState is where a future QUIC MITM
/// connection (packet protection keys, packet number spaces, CID map) will live.
/// </summary>
internal sealed class UdpFlowState
{
    public required UdpFlowKey Key { get; init; }
    public required long Generation { get; init; }
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public UdpProtocol Protocols { get; set; }
    public QuicVersionFamily QuicFamily { get; set; }
    public uint QuicVersion { get; set; }
    public bool QuicLongHeader { get; set; }
    public int Packets { get; set; }
    public long Bytes { get; set; }
    public UdpVerdict? LastVerdict { get; set; }

    /// <summary>Reserved for a protocol handler's own state; null in Phase 1a.</summary>
    public object? HandlerState { get; set; }
}

/// <summary>
/// Bounded, bidirectional UDP flow table with an injected clock for offline judgement. It holds no
/// packet buffers; it is the only per-flow object the policy chain allocates.
/// </summary>
internal sealed class UdpFlowTable
{
    public const int DefaultCapacity = 4096;
    public static readonly TimeSpan DefaultIdleTimeout = TimeSpan.FromSeconds(60);

    private readonly Dictionary<UdpFlowKey, UdpFlowState> _flows = new();
    private readonly object _gate = new();
    private readonly Func<DateTime> _clock;
    private readonly int _capacity;
    private readonly TimeSpan _idleTimeout;
    private long _nextGeneration;
    private long _evicted;

    public UdpFlowTable(int capacity = DefaultCapacity, TimeSpan? idleTimeout = null, Func<DateTime>? clock = null)
    {
        if (capacity <= 0) throw new ArgumentOutOfRangeException(nameof(capacity));
        var timeout = idleTimeout ?? DefaultIdleTimeout;
        if (timeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(idleTimeout));
        _capacity = capacity;
        _idleTimeout = timeout;
        _clock = clock ?? (() => DateTime.UtcNow);
    }

    public int Capacity => _capacity;
    public TimeSpan IdleTimeout => _idleTimeout;
    public int Count
    {
        get { lock (_gate) return _flows.Count; }
    }
    public long Evicted => Interlocked.Read(ref _evicted);

    /// <summary>
    /// Finds or creates the state for a five-tuple. An entry idle past the timeout is replaced, not
    /// revived: keeping a QUIC memory from a previous connection on a reused port would wrongly drop a
    /// new non-QUIC flow. When the table is full, expired entries go first and then the least recently
    /// seen live flow.
    /// </summary>
    public UdpFlowState Track(in UdpFlowKey key, in UdpClassification classification, int bytes)
    {
        lock (_gate)
        {
            var now = _clock();
            if (_flows.TryGetValue(key, out var existing))
            {
                if (now - existing.LastSeen < _idleTimeout)
                {
                    existing.LastSeen = now;
                    existing.Packets++;
                    existing.Bytes += bytes;
                    Note(existing, in classification);
                    return existing;
                }
                _flows.Remove(key);
                Interlocked.Increment(ref _evicted);
            }

            RemoveExpiredLocked(now);
            if (_flows.Count >= _capacity) EvictOldestLocked();

            var flow = new UdpFlowState
            {
                Key = key,
                Generation = ++_nextGeneration,
                FirstSeen = now,
                LastSeen = now,
                Packets = 1,
                Bytes = bytes
            };
            Note(flow, in classification);
            _flows.Add(key, flow);
            return flow;
        }
    }

    public List<UdpFlowState> Sweep()
    {
        lock (_gate) return RemoveExpiredLocked(_clock());
    }

    /// <summary>False when the flow is no longer live under the table's clock.</summary>
    public bool IsLive(UdpFlowState state)
    {
        lock (_gate) return _flows.TryGetValue(state.Key, out var live) && ReferenceEquals(live, state)
            && _clock() - state.LastSeen < _idleTimeout;
    }

    private static void Note(UdpFlowState flow, in UdpClassification classification)
    {
        if (classification.Protocol == UdpProtocol.Unknown) return;
        // A QUIC short header can fall in another RFC 7983 range (its 0x40..0x4F first octet is also
        // TURN ChannelData). Once the long-header identity is known, later guesses must not pollute
        // the flow's protocol set with a false Turn/Rtp flag.
        if ((flow.Protocols & UdpProtocol.Quic) != 0 && classification.Protocol != UdpProtocol.Quic) return;
        flow.Protocols |= classification.Protocol;
        if (!classification.IsQuic) return;
        flow.QuicFamily = classification.QuicFamily;
        flow.QuicVersion = classification.QuicVersion;
        flow.QuicLongHeader = classification.QuicLongHeader;
    }

    private List<UdpFlowState> RemoveExpiredLocked(DateTime now)
    {
        List<UdpFlowState>? removed = null;
        foreach (var (key, flow) in _flows)
        {
            if (now - flow.LastSeen < _idleTimeout) continue;
            removed ??= new List<UdpFlowState>();
            removed.Add(flow);
        }
        if (removed == null) return new List<UdpFlowState>();
        foreach (var flow in removed) _flows.Remove(flow.Key);
        Interlocked.Add(ref _evicted, removed.Count);
        return removed;
    }

    private void EvictOldestLocked()
    {
        UdpFlowKey? oldestKey = null;
        DateTime oldestSeen = DateTime.MaxValue;
        foreach (var (key, flow) in _flows)
        {
            if (flow.LastSeen >= oldestSeen) continue;
            oldestSeen = flow.LastSeen;
            oldestKey = key;
        }
        if (oldestKey is { } victim)
        {
            _flows.Remove(victim);
            Interlocked.Increment(ref _evicted);
        }
    }
}
