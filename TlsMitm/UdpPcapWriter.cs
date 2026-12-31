using System.Buffers.Binary;

namespace TlsMitm;

/// <summary>
/// LINKTYPE_RAW pcap writer for the UDP plane. Unlike the TCP PcapWriter it does not synthesise a
/// handshake: the captured bytes are the exact pre-policy IP packet handed to the policy chain.
/// Every run gets a fresh CreateNew file (and, on rotation, a fresh sibling), writes through the
/// FileStream buffer, and never calls Flush per datagram. Rotating or disposing is serialised with
/// WritePacket, so a record header cannot be split across files.
/// </summary>
internal sealed class UdpPcapWriter : IDisposable
{
    public const uint Magic = 0xa1b2c3d4;
    public const uint SnapLength = 262144;
    public const uint LinkTypeRaw = 101;
    private const int GlobalHeaderLength = 24;
    private const int RecordHeaderLength = 16;

    private readonly object _gate = new();
    private readonly string _directory;
    private readonly string _prefix;
    private readonly long _maxFileBytes;
    private readonly Func<DateTimeOffset> _clock;
    private readonly List<string> _files = new();
    private FileStream? _stream;
    private string? _path;
    private long _bytesInFile;
    private long _recordsInFile;
    private long _records;
    private bool _disposed;

    public UdpPcapWriter(string directory, string prefix = "udp", long maxFileBytes = 64L * 1024 * 1024,
        Func<DateTimeOffset>? clock = null)
    {
        if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("a directory is required", nameof(directory));
        if (string.IsNullOrWhiteSpace(prefix)) throw new ArgumentException("a prefix is required", nameof(prefix));
        if (maxFileBytes < GlobalHeaderLength + RecordHeaderLength)
            throw new ArgumentOutOfRangeException(nameof(maxFileBytes));
        _directory = directory;
        _prefix = prefix;
        _maxFileBytes = maxFileBytes;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        Directory.CreateDirectory(directory);
        OpenSegment();
    }

    public string CurrentPath
    {
        get { lock (_gate) return _path!; }
    }

    public IReadOnlyList<string> Files
    {
        get { lock (_gate) return _files.ToArray(); }
    }

    public long Records
    {
        get { lock (_gate) return _records; }
    }

    public void WritePacket(ReadOnlySpan<byte> packet)
    {
        lock (_gate)
        {
            if (_disposed) throw new ObjectDisposedException(nameof(UdpPcapWriter));
            var captured = (int)Math.Min((uint)packet.Length, SnapLength);
            if (_recordsInFile > 0 && _bytesInFile + RecordHeaderLength + captured > _maxFileBytes)
                RotateLocked();

            var now = _clock();
            var seconds = now.ToUnixTimeSeconds();
            var microseconds = (now.UtcTicks % TimeSpan.TicksPerSecond) / 10;
            Span<byte> header = stackalloc byte[RecordHeaderLength];
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(0, 4), unchecked((uint)seconds));
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(4, 4), (uint)microseconds);
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(8, 4), (uint)captured);
            BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(12, 4), (uint)packet.Length);

            _stream!.Write(header);
            _stream.Write(packet.Slice(0, captured));
            _bytesInFile += RecordHeaderLength + captured;
            _recordsInFile++;
            _records++;
        }
    }

    public void Flush()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _stream!.Flush();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_stream == null) return;
            try { _stream.Flush(); }
            finally
            {
                _stream.Dispose();
                _stream = null;
            }
        }
    }

    private void RotateLocked()
    {
        _stream!.Dispose();
        _stream = null;
        OpenSegment();
    }

    private void OpenSegment()
    {
        var stamp = _clock().UtcDateTime.ToString("yyyyMMdd_HHmmss_fff");
        var baseName = $"{_prefix}_{stamp}_{Environment.ProcessId}";
        for (var index = _files.Count; ; index++)
        {
            var candidate = Path.Combine(_directory,
                index == 0 ? baseName + ".pcap" : $"{baseName}_{index}.pcap");
            try
            {
                _stream = new FileStream(candidate, FileMode.CreateNew, FileAccess.Write, FileShare.Read,
                    bufferSize: 64 * 1024, FileOptions.SequentialScan);
                _path = candidate;
                break;
            }
            catch (IOException) when (File.Exists(candidate))
            {
                // Another run (or a previous rotation with this same millisecond stamp) owns the name.
            }
        }

        WriteGlobalHeader();
        _files.Add(_path!);
        _bytesInFile = GlobalHeaderLength;
        _recordsInFile = 0;
    }

    private void WriteGlobalHeader()
    {
        Span<byte> header = stackalloc byte[GlobalHeaderLength];
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(0, 4), Magic);
        BinaryPrimitives.WriteUInt16LittleEndian(header.Slice(4, 2), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(header.Slice(6, 2), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(8, 4), 0); // thiszone
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(12, 4), 0); // sigfigs
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(16, 4), SnapLength);
        BinaryPrimitives.WriteUInt32LittleEndian(header.Slice(20, 4), LinkTypeRaw);
        _stream!.Write(header);
    }
}
