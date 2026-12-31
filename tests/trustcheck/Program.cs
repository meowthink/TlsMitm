using HelloFingerprint;
using TlsMitm;
using static HelloFingerprint.HelloBuilder;

var failures = new List<string>();
var cases = 0;

void Expect(bool condition, string what)
{
    cases++;
    Console.WriteLine((condition ? "ok   " : "FAIL ") + what);
    if (!condition) failures.Add(what);
}

ClientHello Parse(byte[] bytes) => ClientHello.Parse(bytes)
    ?? throw new InvalidDataException("the synthetic ClientHello did not parse");

var nodeCiphers = new[]
{
    4866, 4867, 4865, 49199, 49195, 49200, 49196, 158, 49191, 103, 49192, 107, 163, 159,
    52393, 52392, 52394, 49325, 49311, 49245, 49249, 49239, 49235, 162, 49324, 49310, 49244,
    49248, 49238, 49234, 49188, 106, 49187, 64, 49162, 49172, 57, 56, 49161, 49171, 51, 50,
    157, 49309, 49233, 156, 49308, 49232, 61, 60, 53, 47
};
var nodeGroups = new[] { 4588, 29, 23, 30, 24, 25, 256, 257 };
var nodeSignatures = new[]
{
    2309, 2310, 2308, 1027, 1283, 1539, 2055, 2056, 2074, 2075, 2076, 2057, 2058, 2059,
    2052, 2053, 2054, 1025, 1281, 1537, 771, 769, 770, 1026, 1282, 1538
};

var nodeHello = Parse(BuildHello(0x0303, nodeCiphers,
    (65281, Array.Empty<byte>()),
    (0x0000, Sni("example.test")),
    (0x000b, PointFormats([0, 1, 2])),
    (0x000a, Groups(nodeGroups)),
    (0x0023, Array.Empty<byte>()),
    (0x0010, Alpn(["http/1.1"])),
    (0x0016, Array.Empty<byte>()),
    (0x0017, Array.Empty<byte>()),
    (0x000d, SigAlgs(nodeSignatures)),
    (0x002b, SupportedVersions([0x0304])),
    (0x002d, Array.Empty<byte>()),
    (0x0033, Array.Empty<byte>())));

Expect(nodeHello.Ja3() == "d67b094811e5145139d7cea5f014309f",
    "the Node/OpenSSL fixture keeps its measured JA3");
Expect(!nodeHello.HasGrease && nodeHello.OffersHttp1 && !nodeHello.OffersHttp2,
    "the Node/OpenSSL fixture has no GREASE and offers only HTTP/1.1");
var nodeDecision = TlsStackClassifier.Classify(nodeHello, ClientTrust.WindowsStore, "test fallback");
Expect(nodeDecision.Family == TlsStackFamily.OpenSslModern
    && nodeDecision.Trust == ClientTrust.BundledStore
    && nodeDecision.Confidence == TrustConfidence.High,
    "the exact Node/OpenSSL JA3 selects the bundled-store chain");

var nodeVariant = Parse(BuildHello(0x0303, nodeCiphers.Append(0xffff).ToArray(),
    (65281, Array.Empty<byte>()),
    (0x0000, Sni("example.test")),
    (0x000b, PointFormats([0, 1, 2])),
    (0x000a, Groups(nodeGroups)),
    (0x0023, Array.Empty<byte>()),
    (0x0010, Alpn(["http/1.1"])),
    (0x0016, Array.Empty<byte>()),
    (0x0017, Array.Empty<byte>()),
    (0x000d, SigAlgs(nodeSignatures)),
    (0x002b, SupportedVersions([0x0304])),
    (0x002d, Array.Empty<byte>()),
    (0x0033, Array.Empty<byte>())));
var nodeVariantDecision = TlsStackClassifier.Classify(nodeVariant, ClientTrust.WindowsStore, "test fallback");
Expect(nodeVariantDecision.Family == TlsStackFamily.OpenSslModern
    && nodeVariantDecision.Trust == ClientTrust.BundledStore,
    "the structural Node/OpenSSL rule covers an unseen cipher-list variant");

var openSslCiphers = new[]
{
    4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49161, 49187, 49171, 49191,
    49162, 49188, 49172, 49192, 156, 157, 47, 60, 53, 61, 10
};
var openSslGroups = new[] { 29, 23, 24 };
var openSslSignatures = new[] { 1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537, 513 };

var openSslHello = Parse(BuildHello(0x0303, openSslCiphers,
    (65281, Array.Empty<byte>()),
    (0x0000, Sni("example.test")),
    (0x0017, Array.Empty<byte>()),
    (0x0023, Array.Empty<byte>()),
    (0x000d, SigAlgs(openSslSignatures)),
    (0x000b, PointFormats([0])),
    (0x0033, Array.Empty<byte>()),
    (0x002d, Array.Empty<byte>()),
    (0x002b, SupportedVersions([0x7f17])),
    (0x000a, Groups(openSslGroups)),
    (0x0015, Array.Empty<byte>())));

Expect(openSslHello.Ja3() == "b28696752c8889284d51ae54105ad127",
    "the OpenSSL 1.1.1-style fixture keeps its measured JA3");
Expect(openSslHello.HasLegacyCipher && openSslHello.HasDsaSha1 && openSslHello.Alpn.Count == 0,
    "the OpenSSL 1.1.1-style fixture carries its legacy markers");
var openSslDecision = TlsStackClassifier.Classify(openSslHello, ClientTrust.WindowsStore, "test fallback");
Expect(openSslDecision.Family == TlsStackFamily.OpenSslLegacy
    && openSslDecision.Trust == ClientTrust.BundledStore
    && openSslDecision.Confidence == TrustConfidence.High,
    "the exact OpenSSL 1.1.1-style JA3 selects the bundled-store chain");

var openSslVariant = Parse(BuildHello(0x0303, openSslCiphers.Append(0xffff).ToArray(),
    (65281, Array.Empty<byte>()),
    (0x0000, Sni("example.test")),
    (0x0017, Array.Empty<byte>()),
    (0x0023, Array.Empty<byte>()),
    (0x000d, SigAlgs(openSslSignatures)),
    (0x000b, PointFormats([0])),
    (0x0033, Array.Empty<byte>()),
    (0x002d, Array.Empty<byte>()),
    (0x002b, SupportedVersions([0x7f17])),
    (0x000a, Groups(openSslGroups)),
    (0x0015, Array.Empty<byte>())));
var openSslVariantDecision = TlsStackClassifier.Classify(openSslVariant, ClientTrust.WindowsStore, "test fallback");
Expect(openSslVariantDecision.Family == TlsStackFamily.OpenSslLegacy
    && openSslVariantDecision.Trust == ClientTrust.BundledStore
    && openSslVariantDecision.Confidence == TrustConfidence.Medium,
    "the structural OpenSSL rule covers an unseen cipher-list variant");

var chromiumCiphers = new[]
{
    0x1a1a, 4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53
};
var chromiumSignatures = new[] { 1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537 };
var chromiumHello = Parse(BuildHello(0x0303, chromiumCiphers,
    (0x2a2a, Array.Empty<byte>()),
    (0x0000, Sni("example.test")),
    (0x0017, Array.Empty<byte>()),
    (0x002b, SupportedVersions([0x0304])),
    (0x001b, Array.Empty<byte>()),
    (0x000d, SigAlgs(chromiumSignatures)),
    (0xfe0d, Array.Empty<byte>()),
    (0x002d, Array.Empty<byte>()),
    (0x000a, Groups([4588, 29, 23, 24])),
    (0x0005, Array.Empty<byte>()),
    (0x0023, Array.Empty<byte>()),
    (0x000b, PointFormats([0])),
    (0x0012, Array.Empty<byte>()),
    (0x0033, Array.Empty<byte>()),
    (0x0010, Alpn(["h2", "http/1.1"])),
    (0x4469, Array.Empty<byte>()),
    (65281, Array.Empty<byte>())));

Expect(chromiumHello.HasGrease && chromiumHello.OffersHttp2 && chromiumHello.Ech,
    "the Chromium fixture exposes GREASE, h2 and ECH");
var chromiumDecision = TlsStackClassifier.Classify(chromiumHello, ClientTrust.BundledStore, "test fallback");
Expect(chromiumDecision.Family == TlsStackFamily.Chromium
    && chromiumDecision.Trust == ClientTrust.WindowsStore
    && chromiumDecision.Confidence == TrustConfidence.High,
    "the Chromium structural rule overrides a bundled-store process fallback");

var unknownHello = Parse(BuildHello(0x0303, [4865]));
var unknownDecision = TlsStackClassifier.Classify(unknownHello, ClientTrust.WindowsStore, "test fallback");
Expect(unknownDecision.Family == TlsStackFamily.Unknown
    && unknownDecision.Trust == ClientTrust.WindowsStore
    && unknownDecision.Confidence == TrustConfidence.Low,
    "an unknown hello keeps the configured fallback");

var noHelloDecision = TlsStackClassifier.Classify(null, ClientTrust.BundledStore, "test fallback");
Expect(noHelloDecision.Family == TlsStackFamily.Unknown
    && noHelloDecision.Trust == ClientTrust.BundledStore
    && noHelloDecision.Confidence == TrustConfidence.None,
    "a missing hello keeps the fallback without inventing a stack");

if (failures.Count > 0)
{
    Console.WriteLine($"\ntrustcheck FAIL ({failures.Count})");
    return 1;
}

Console.WriteLine($"\ntrustcheck PASS - {cases} cases");
return 0;
