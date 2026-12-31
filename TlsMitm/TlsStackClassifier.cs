using HelloFingerprint;

namespace TlsMitm;

/// <summary>
/// Classifies the TLS stack from the ClientHello alone. Exact JA3 values are a fast path for measured
/// defaults; structural rules cover other builds of the same families. The owning process is only a
/// fallback when neither path has enough evidence. The family is then mapped to its usual trust
/// source: Chromium uses system-installed roots, while older OpenSSL/Node builds ship a CA bundle.
/// </summary>
public static class TlsStackClassifier
{
    private const string OpenSslModernJa3 = "d67b094811e5145139d7cea5f014309f";
    private const string OpenSsl11DefaultJa3 = "b28696752c8889284d51ae54105ad127";

    public static TrustDecision Classify(
        ClientHello? hello,
        ClientTrust fallback,
        string fallbackReason)
    {
        if (hello is null)
            return new TrustDecision(fallback, TlsStackFamily.Unknown, TrustConfidence.None,
                $"no parseable ClientHello; {fallbackReason}");

        var ja3 = hello.Ja3();
        if (string.Equals(ja3, OpenSslModernJa3, StringComparison.Ordinal))
            return new TrustDecision(ClientTrust.BundledStore, TlsStackFamily.OpenSslModern,
                TrustConfidence.High, $"known modern OpenSSL JA3 {ja3}");

        if (string.Equals(ja3, OpenSsl11DefaultJa3, StringComparison.Ordinal))
            return new TrustDecision(ClientTrust.BundledStore, TlsStackFamily.OpenSslLegacy,
                TrustConfidence.High, $"known OpenSSL 1.1.1-style JA3 {ja3}");

        if (IsChromium(hello, out var chromiumReason))
            return new TrustDecision(ClientTrust.WindowsStore, TlsStackFamily.Chromium,
                TrustConfidence.High, chromiumReason);

        if (IsOpenSslModern(hello, out var modernReason))
            return new TrustDecision(ClientTrust.BundledStore, TlsStackFamily.OpenSslModern,
                TrustConfidence.High, modernReason);

        if (IsOpenSslLegacy(hello, out var openSslReason))
            return new TrustDecision(ClientTrust.BundledStore, TlsStackFamily.OpenSslLegacy,
                TrustConfidence.Medium, openSslReason);

        return new TrustDecision(fallback, TlsStackFamily.Unknown, TrustConfidence.Low,
            $"unmatched JA3 {ja3}; {fallbackReason}");
    }

    private static bool IsChromium(ClientHello hello, out string reason)
    {
        if (!hello.HasGrease)
        {
            reason = "";
            return false;
        }

        var modernCipherSet = !hello.HasLegacyCipher && !hello.HasDsaSha1;
        if (hello.OffersHttp2 && modernCipherSet && hello.Ciphers.Length <= 20)
        {
            reason = "GREASE + h2 + modern compact cipher set";
            return true;
        }

        if (hello.Ech && modernCipherSet && hello.Ciphers.Length <= 20)
        {
            reason = "GREASE + ECH + modern compact cipher set";
            return true;
        }

        reason = "";
        return false;
    }

    private static bool IsOpenSslModern(ClientHello hello, out string reason)
    {
        if (!hello.HasGrease
            && !hello.OffersHttp2
            && hello.OffersHttp1
            && hello.Ciphers.Length >= 40
            && hello.SignatureAlgorithms.Length >= 20)
        {
            reason = "no GREASE + http/1.1 + large OpenSSL cipher/signature sets";
            return true;
        }

        reason = "";
        return false;
    }

    private static bool IsOpenSslLegacy(ClientHello hello, out string reason)
    {
        if (hello.HasGrease || hello.OffersHttp2)
        {
            reason = "";
            return false;
        }

        if (hello.HasLegacyCipher && hello.HasDsaSha1 && hello.Ciphers.Length is >= 18 and <= 30)
        {
            reason = "no GREASE + legacy cipher/signature markers + compact OpenSSL set";
            return true;
        }

        if (hello.Alpn.Count == 0
            && hello.Ciphers.Length >= 20
            && hello.Extensions.Contains(0x002b)
            && hello.Extensions.Contains(0x0033))
        {
            reason = "no GREASE/ALPN + TLS 1.3 key-share shape";
            return true;
        }

        reason = "";
        return false;
    }
}
