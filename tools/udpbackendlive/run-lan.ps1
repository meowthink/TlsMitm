param(
    [Parameter(Mandatory = $true)]
    [string]$Lan,
    [Parameter(Mandatory = $true)]
    [string]$Wan,
    [int]$Seconds = 90
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$logDir = Join-Path $root 'docs\windows-udp\live'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$runLog = Join-Path $logDir 'udp_lan_run_v2.log'
$routerLog = Join-Path $logDir 'udp_lan_router_v2.log'
$routerErr = Join-Path $logDir 'udp_lan_router_v2.err.log'
$localLog = Join-Path $logDir 'udpbackendlive_restore_v2.log'
$localErr = Join-Path $logDir 'udpbackendlive_restore_v2.err.log'

function Write-Run([string]$Text) {
    $line = "{0} {1}" -f [DateTimeOffset]::Now.ToString('o'), $Text
    Add-Content -LiteralPath $runLog -Value $line -Encoding utf8
    Write-Host $line
}

$isAdmin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'run this script from an elevated PowerShell window' }

$lanIdx = (Get-NetIPAddress -IPAddress $Lan -AddressFamily IPv4).InterfaceIndex
$wanIdx = (Get-NetIPAddress -IPAddress $Wan -AddressFamily IPv4).InterfaceIndex
$icsBefore = (Get-Service SharedAccess).Status
$fwdBefore = @{}
foreach ($idx in @($lanIdx, $wanIdx)) {
    foreach ($family in @('IPv4', 'IPv6')) {
        $fwdBefore["$idx-$family"] = (Get-NetIPInterface -InterfaceIndex $idx -AddressFamily $family).Forwarding
    }
}

Set-Content -LiteralPath $runLog -Value "START $([DateTimeOffset]::Now.ToString('o'))" -Encoding utf8
Write-Run "LAN=$Lan idx=$lanIdx WAN=$Wan idx=$wanIdx ICS=$icsBefore"
foreach ($key in $fwdBefore.Keys) { Write-Run "forward $key before=$($fwdBefore[$key])" }

$router = $null
try {
    Write-Run 'running local UDP backend suite'
    $local = Start-Process -FilePath (Join-Path $root 'tools\udpbackendlive\bin\Debug\net10.0\udpbackendlive.exe') `
        -WorkingDirectory (Join-Path $root 'tools\udpbackendlive\bin\Debug\net10.0') `
        -RedirectStandardOutput $localLog -RedirectStandardError $localErr -PassThru -WindowStyle Hidden
    if (-not $local.WaitForExit(120000)) { $local.Kill(); throw 'local UDP backend suite timed out' }
    Write-Run "local UDP backend exit=$($local.ExitCode)"
    if ($local.ExitCode -ne 0) { throw 'local UDP backend suite failed' }

    Write-Run 'starting Router'
    $routerArgs = @('--lan', $Lan, '--wan', $Wan, '--enable-forwarding', '--no-dns', '--no-v6', '--stop-ics', '--stats', '1', '--trace', '200')
    $router = Start-Process -FilePath (Join-Path $root 'Router\bin\Debug\net10.0\Router.exe') -ArgumentList $routerArgs `
        -WorkingDirectory (Join-Path $root 'Router\bin\Debug\net10.0') `
        -RedirectStandardOutput $routerLog -RedirectStandardError $routerErr -PassThru -WindowStyle Hidden
    Write-Run "Router pid=$($router.Id)"

    $ready = $false
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline -and -not $router.HasExited) {
        if ((Test-Path $routerLog) -and (Select-String -LiteralPath $routerLog -Pattern 'Ctrl+C to stop' -SimpleMatch -Quiet)) {
            $ready = $true
            break
        }
        Start-Sleep -Milliseconds 200
    }
    Write-Run "Router ready=$ready exited=$($router.HasExited)"
    if (-not $ready -or $router.HasExited) { throw 'Router did not become ready' }

    Write-Run "Router integrated UDP policy ready for $Seconds seconds; run lan-client.ps1 on the LAN client now"
    Start-Sleep -Seconds $Seconds
}
catch {
    Write-Run "RUN ERROR: $_"
    throw
}
finally {
    foreach ($process in @($router)) {
        if ($process -and -not $process.HasExited) {
            try { Stop-Process -Id $process.Id -Force -ErrorAction Stop } catch { Write-Run "stop pid=$($process.Id) error: $_" }
        }
    }
    foreach ($idx in @($lanIdx, $wanIdx)) {
        foreach ($family in @('IPv4', 'IPv6')) {
            $target = $fwdBefore["$idx-$family"]
            try {
                Set-NetIPInterface -InterfaceIndex $idx -AddressFamily $family -Forwarding $target -ErrorAction Stop
                Write-Run "forward $idx-$family restored=$target"
            } catch { Write-Run "restore forward $idx-$family error: $_" }
        }
    }
    if ($icsBefore -eq 'Running') {
        try { Start-Service SharedAccess -ErrorAction Stop; Write-Run 'ICS restored=Running' } catch { Write-Run "restore ICS error: $_" }
    }
    Write-Run "ICS after=$((Get-Service SharedAccess).Status)"
    Write-Run "END $([DateTimeOffset]::Now.ToString('o'))"
}
