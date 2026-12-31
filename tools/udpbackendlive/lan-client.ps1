param(
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [int]$TimeoutMs = 1500
)

$ErrorActionPreference = 'Stop'

function New-DnsQuery([string]$Name) {
    $query = [byte[]]@(0x4a, 0x4a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
    foreach ($label in $Name.TrimEnd('.').Split('.')) {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($label)
        $query += [byte]$bytes.Length
        $query += $bytes
    }
    $query += [byte]0, 0x00, 0x01, 0x00, 0x01
    return ,$query
}

function Test-UdpDns([string]$Server) {
    $client = New-Object System.Net.Sockets.UdpClient
    try {
        $client.Client.ReceiveTimeout = $TimeoutMs
        $query = New-DnsQuery 'www.msftconnecttest.com'
        $client.Send($query, $query.Length, $Server, 53)
        $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $reply = $client.Receive([ref]$remote)
        return $reply.Length -ge 12 -and $reply[0] -eq 0x4a -and $reply[1] -eq 0x4a
    }
    catch [System.Net.Sockets.SocketException] {
        return $false
    }
    finally {
        $client.Dispose()
    }
}

$dnsBefore = Test-UdpDns $Target
$quic = [byte[]]@(0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0)
$client = New-Object System.Net.Sockets.UdpClient
$quicResponded = $false
try {
    $client.Client.ReceiveTimeout = 300
    $client.Send($quic, $quic.Length, $Target, 443)
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    try { $null = $client.Receive([ref]$remote); $quicResponded = $true }
    catch [System.Net.Sockets.SocketException] { }
}
finally {
    $client.Dispose()
}
$dnsAfter = Test-UdpDns $Target

Write-Output "dnsBefore=$dnsBefore quicResponded=$quicResponded dnsAfter=$dnsAfter"
if ($dnsBefore -and -not $quicResponded -and $dnsAfter) {
    Write-Output 'LAN_CLIENT_PASS'
    exit 0
}
Write-Output 'LAN_CLIENT_FAIL'
exit 1
