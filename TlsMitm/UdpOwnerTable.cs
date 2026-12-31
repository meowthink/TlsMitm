using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace TlsMitm;

internal readonly record struct UdpOwnerEntry(UdpAddress Address, uint ScopeId, ushort Port, int Pid);

/// <summary>
/// UDP's PID scope lookup. GetExtendedUdpTable returns local endpoints only (no remote tuple), so a
/// handful of rows can share one port. The resolver treats two different PIDs on the same best-specificity
/// endpoint as ambiguous and returns no owner instead of guessing; it also looks for the AF_INET6 mapped
/// form Windows gives a dual-stack socket, filters a scoped link-local row by the capture interface's
/// scope, and falls back from a specific binding to the wildcard of the same family.
/// </summary>
internal sealed class UdpOwnerTable
{
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(1);
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int UdpTableOwnerPid = 1;
    private const int ErrorInsufficientBuffer = 122;

    private readonly Func<IReadOnlyList<UdpOwnerEntry>> _reader;
    private readonly TimeSpan _ttl;
    private readonly Func<DateTime> _clock;
    private readonly object _gate = new();
    private Snapshot? _snapshot;
    private DateTime _loadedAt = DateTime.MinValue;
    private bool _snapshotTried;
    private string? _lastError;
    private long _readFailures;

    public UdpOwnerTable(Func<IReadOnlyList<UdpOwnerEntry>>? reader = null, TimeSpan? ttl = null,
        Func<DateTime>? clock = null)
    {
        _reader = reader ?? ReadSystem;
        _ttl = ttl ?? DefaultTtl;
        _clock = clock ?? (() => DateTime.UtcNow);
    }

    public string? LastError => Volatile.Read(ref _lastError);
    public long ReadFailures => Interlocked.Read(ref _readFailures);

    /// <summary>
    /// Looks up the owning PID without ever throwing. False covers no row, an ambiguous shared port, a
    /// stale/failed snapshot, or a row whose scope does not match; the caller must fail open on false.
    /// </summary>
    public bool TryLookup(UdpAddress address, uint scopeId, ushort localPort, out int pid)
    {
        pid = 0;
        lock (_gate)
        {
            var now = _clock();
            if (!_snapshotTried || now - _loadedAt >= _ttl)
            {
                try
                {
                    _snapshot = new Snapshot(_reader());
                    _lastError = null;
                }
                catch (Exception ex)
                {
                    _snapshot = null;
                    _lastError = ex.Message;
                    Interlocked.Increment(ref _readFailures);
                }
                _loadedAt = now;
                _snapshotTried = true;
            }
            if (_snapshot == null) return false;
            return _snapshot.TryLookup(address, scopeId, localPort, out pid);
        }
    }

    /// <summary>Drops the cached rows; the next lookup re-reads the OS table.</summary>
    public void Invalidate()
    {
        lock (_gate)
        {
            _snapshot = null;
            _snapshotTried = false;
        }
    }

    private static IReadOnlyList<UdpOwnerEntry> ReadSystem()
    {
        var entries = new List<UdpOwnerEntry>();
        ReadFamily(AfInet, entries);
        ReadFamily(AfInet6, entries);
        return entries;
    }

    private static void ReadFamily(int family, List<UdpOwnerEntry> entries)
    {
        var v6 = family == AfInet6;
        var rowSize = v6 ? 28 : 12;
        var size = 1 << 16;
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            while (true)
            {
                var rc = GetExtendedUdpTable(buffer, ref size, false, family, UdpTableOwnerPid, 0);
                if (rc == ErrorInsufficientBuffer)
                {
                    Marshal.FreeHGlobal(buffer);
                    buffer = Marshal.AllocHGlobal(size);
                    continue;
                }
                if (rc != 0) throw new Win32Exception(rc);
                break;
            }

            var rows = Marshal.ReadInt32(buffer);
            for (var i = 0; i < rows; i++)
            {
                var row = buffer + 4 + i * rowSize;
                UdpAddress address;
                uint scope;
                int portOffset;
                if (v6)
                {
                    address = UdpAddress.FromV6(unchecked((ulong)Marshal.ReadInt64(row)),
                        unchecked((ulong)Marshal.ReadInt64(row + 8)));
                    scope = unchecked((uint)Marshal.ReadInt32(row + 16));
                    portOffset = 20;
                }
                else
                {
                    address = UdpAddress.FromV4(unchecked((uint)Marshal.ReadInt32(row)));
                    scope = 0;
                    portOffset = 4;
                }
                var rawPort = unchecked((uint)Marshal.ReadInt32(row + portOffset));
                var port = BinaryPrimitives.ReverseEndianness(unchecked((ushort)rawPort));
                var pid = Marshal.ReadInt32(row + portOffset + 4);
                entries.Add(new UdpOwnerEntry(address, scope, port, pid));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedUdpTable(IntPtr udpTable, ref int size, bool order,
        int addressFamily, int tableClass, int reserved);

    private sealed class Snapshot
    {
        private readonly Dictionary<(bool V6, ulong Hi, ulong Lo, ushort Port), List<Binding>> _exact = new();
        private readonly Dictionary<(bool V6, ushort Port), List<Binding>> _wildcard = new();

        private readonly record struct Binding(uint ScopeId, int Pid);

        public Snapshot(IReadOnlyList<UdpOwnerEntry> entries)
        {
            foreach (var entry in entries)
            {
                var binding = new Binding(entry.ScopeId, entry.Pid);
                if (entry.Address.IsWildcard)
                {
                    var key = (entry.Address.V6, entry.Port);
                    if (!_wildcard.TryGetValue(key, out var list)) _wildcard[key] = list = new List<Binding>();
                    list.Add(binding);
                }
                else
                {
                    var key = (entry.Address.V6, entry.Address.Hi, entry.Address.Lo, entry.Port);
                    if (!_exact.TryGetValue(key, out var list)) _exact[key] = list = new List<Binding>();
                    list.Add(binding);
                }
            }
        }

        public bool TryLookup(UdpAddress address, uint scopeId, ushort port, out int pid)
        {
            pid = 0;
            if (!address.V6)
            {
                var result = Exact(false, address.Hi, 0, port, scopeId, out pid);
                if (result >= 0) return result > 0;
                var mapped = address.AsV4Mapped();
                result = Exact(true, mapped.Hi, mapped.Lo, port, scopeId, out pid);
                if (result >= 0) return result > 0;
                result = Wildcard(false, port, scopeId, out pid);
                if (result >= 0) return result > 0;
                result = Wildcard(true, port, scopeId, out pid);
                return result > 0;
            }

            var exact = Exact(true, address.Hi, address.Lo, port, scopeId, out pid);
            if (exact >= 0) return exact > 0;
            return Wildcard(true, port, scopeId, out pid) > 0;
        }

        /// <summary>-1 no matching bucket, 0 ambiguous, 1 one PID in <paramref name="pid"/>.</summary>
        private int Exact(bool v6, ulong hi, ulong lo, ushort port, uint scopeId, out int pid)
        {
            pid = 0;
            return _exact.TryGetValue((v6, hi, lo, port), out var bucket)
                ? Resolve(bucket, scopeId, out pid)
                : -1;
        }

        private int Wildcard(bool v6, ushort port, uint scopeId, out int pid)
        {
            pid = 0;
            return _wildcard.TryGetValue((v6, port), out var bucket)
                ? Resolve(bucket, scopeId, out pid)
                : -1;
        }

        /// <summary>
        /// 1 when a bucket yields exactly one PID after scope filtering; 0 when several PIDs share the
        /// same best-specificity endpoint (the caller stops instead of falling back); -1 when no row in
        /// this bucket matches the supplied scope, leaving a wildcard/other-family lookup possible.
        /// </summary>
        private static int Resolve(List<Binding> bucket, uint scopeId, out int pid)
        {
            pid = 0;
            var found = false;
            foreach (var binding in bucket)
            {
                if (binding.ScopeId != 0 && binding.ScopeId != scopeId) continue;
                if (!found)
                {
                    pid = binding.Pid;
                    found = true;
                }
                else if (pid != binding.Pid)
                {
                    pid = 0;
                    return 0;
                }
            }
            return found ? 1 : -1;
        }
    }
}
