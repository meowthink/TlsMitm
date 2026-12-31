namespace TlsMitm;

/// <summary>
/// Which trust material a client is expected to use: the system-installed root store, or the CA
/// bundle shipped with older OpenSSL/Node-style clients.
/// </summary>
public enum ClientTrust
{
    WindowsStore,
    BundledStore
}

/// <summary>TLS stack families that have materially different ClientHello shapes.</summary>
public enum TlsStackFamily
{
    Unknown,
    Chromium,
    OpenSslModern,
    OpenSslLegacy,
    Schannel,
    Other
}

public enum TrustConfidence
{
    None,
    Low,
    Medium,
    High
}

/// <summary>A chain choice plus the evidence that produced it.</summary>
public readonly record struct TrustDecision(
    ClientTrust Trust,
    TlsStackFamily Family,
    TrustConfidence Confidence,
    string Reason)
{
    public override string ToString() =>
        $"{Family}/{Confidence} -> {Trust} ({Reason})";
}
