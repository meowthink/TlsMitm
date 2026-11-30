Invoke-Case U1-fd00-only 'bytes[0] != 0xFD' 'bytes[0] < 0xFC' 'only fd00::/8 is currently assigned for local prefixes (RFC 4193 §3.2)'
Invoke-Case U2-host-bits 'bytes.AsSpan(8, 8).IndexOfAnyExcept((byte)0) >= 0' 'false' 'a prefix whose host bits are set is refused: it names an address, not a prefix'
