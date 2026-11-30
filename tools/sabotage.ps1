# Mutation harness: prove an offline suite's assertions actually bite. Each case replaces one anchor in a
# source file with a wrong value, rebuilds, and reports what the suite turned red. A mutation that fails to
# compile, or that the built binary does not contain, covers nothing - so those outcomes are named rather
# than counted as passing.
#
# usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\sabotage.ps1 -Source <file> -Test <csproj> -Artifact <dll> -Run <exe> -Cases <file> [-AllowDirty]
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Test,
    [Parameter(Mandatory = $true)][string]$Artifact,
    [Parameter(Mandatory = $true)][string]$Run,
    [Parameter(Mandatory = $true)][string]$Cases,
    [switch]$AllowDirty
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$RepoRoot = Split-Path -Parent $PSScriptRoot

function Resolve-RepoPath([string]$Path) {
    if (-not [IO.Path]::IsPathRooted($Path)) {
        $Path = Join-Path $RepoRoot $Path
    }
    $full = [IO.Path]::GetFullPath($Path)
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "no such file: $full" }
    return $full
}

$Source = Resolve-RepoPath $Source
$Test = Resolve-RepoPath $Test
$Cases = Resolve-RepoPath $Cases

# A mutation edits the source in place, so it must not silently run over somebody's uncommitted work.
$dirty = & git -C $RepoRoot status --porcelain -- $Source
if ($LASTEXITCODE -ne 0) { throw 'git status failed' }
if ($dirty -and -not $AllowDirty) {
    throw "$Source is not clean; commit or stash it, or pass -AllowDirty for a reviewed working copy"
}

$Out = Join-Path ([IO.Path]::GetTempPath()) ("sabotage-" + [IO.Path]::GetFileNameWithoutExtension($Source) + '\')
[IO.Directory]::CreateDirectory($Out) | Out-Null
$OutWindows = $Out
$Bin = Join-Path $Out 'Debug\net10.0\'
$Pristine = Join-Path $Out 'pristine.cs'
$Log = Join-Path $Out 'log'
$BuildLog = Join-Path $Out 'build.txt'
$RunLog = Join-Path $Out 'run.txt'
$Exe = Join-Path $Bin $Run
$BuiltArtifact = Join-Path $Bin $Artifact
[IO.File]::WriteAllText($Log, '')
$script:NeedsRestore = $false

function Write-Log([string]$Message) {
    [IO.File]::AppendAllText($Log, "$Message`r`n", [Text.UTF8Encoding]::new($false))
}

function Read-SourceState([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $offset = 0
    $hasBom = $false
    $encoding = [Text.UTF8Encoding]::new($false)
    if ($bytes.Length -ge 4 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE -and
        $bytes[2] -eq 0 -and $bytes[3] -eq 0) {
        $encoding = [Text.UTF32Encoding]::new($false, $true)
        $offset = 4
        $hasBom = $true
    }
    elseif ($bytes.Length -ge 4 -and $bytes[0] -eq 0 -and $bytes[1] -eq 0 -and
        $bytes[2] -eq 0xFE -and $bytes[3] -eq 0xFF) {
        $encoding = [Text.UTF32Encoding]::new($true, $true)
        $offset = 4
        $hasBom = $true
    }
    elseif ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $encoding = [Text.UTF8Encoding]::new($true)
        $offset = 3
        $hasBom = $true
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
        $encoding = [Text.UnicodeEncoding]::new($false, $true)
        $offset = 2
        $hasBom = $true
    }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
        $encoding = [Text.UnicodeEncoding]::new($true, $true)
        $offset = 2
        $hasBom = $true
    }
    return [pscustomobject]@{
        Text = $encoding.GetString($bytes, $offset, $bytes.Length - $offset)
        Encoding = $encoding
        HasBom = $hasBom
    }
}

function Write-SourceState([string]$Path, $State) {
    $payload = $State.Encoding.GetBytes($State.Text)
    if ($State.HasBom) {
        $preamble = $State.Encoding.GetPreamble()
        $combined = New-Object byte[] ($preamble.Length + $payload.Length)
        [Array]::Copy($preamble, 0, $combined, 0, $preamble.Length)
        [Array]::Copy($payload, 0, $combined, $preamble.Length, $payload.Length)
        $payload = $combined
    }
    [IO.File]::WriteAllBytes($Path, $payload)
}

function Touch-Source {
    (Get-Item -LiteralPath $Source).LastWriteTime = Get-Date
}

function Restore-Source {
    Copy-Item -LiteralPath $Pristine -Destination $Source -Force
    Touch-Source
}

function Build-Sabotage {
    $arguments = @('build', $Test, '--nologo', '-v', 'q', '--no-incremental', "-p:BaseOutputPath=$OutWindows")
    $previousPreference = $ErrorActionPreference
    try {
        # Windows PowerShell turns redirected native stderr into a terminating error under Stop.
        $ErrorActionPreference = 'Continue'
        & dotnet @arguments *> $BuildLog
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    return ($exitCode -eq 0 -and (Select-String -LiteralPath $BuildLog -SimpleMatch ' 0 Error(s)' -Quiet))
}

function Run-Suite {
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $Exe *> $RunLog
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    return $exitCode
}

function Test-SuiteGreen {
    $exitCode = Run-Suite
    return ($exitCode -eq 0 -and -not (Select-String -LiteralPath $RunLog -Pattern 'FAIL \(' -Quiet))
}

function Test-ArtifactFresh {
    return (Test-Path -LiteralPath $BuiltArtifact -PathType Leaf) -and
        ((Get-Item -LiteralPath $BuiltArtifact).LastWriteTimeUtc -gt (Get-Item -LiteralPath $Source).LastWriteTimeUtc)
}

function Invoke-Case([string]$Name, [string]$Old, [string]$New, [string]$Expected) {
    Restore-Source
    $state = Read-SourceState $Source
    $first = $state.Text.IndexOf($Old, [StringComparison]::Ordinal)
    if ($first -lt 0 -or $Old.Length -eq 0) {
        Write-Log "=== $Name ANCHOR-FAILED (mutation never applied; covers nothing)"
        return
    }
    $second = $state.Text.IndexOf($Old, $first + $Old.Length, [StringComparison]::Ordinal)
    if ($second -ge 0) {
        Write-Log "=== $Name ANCHOR-FAILED (anchor is not unique; mutation never applied; covers nothing)"
        return
    }
    $state.Text = $state.Text.Substring(0, $first) + $New + $state.Text.Substring($first + $Old.Length)
    Write-SourceState $Source $state
    if ((Get-FileHash -LiteralPath $Pristine -Algorithm SHA256).Hash -eq
        (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash) {
        Write-Log "=== $Name SOURCE-UNCHANGED (covers nothing)"
        return
    }
    if (-not (Build-Sabotage)) {
        Write-Log "=== $Name BUILD-FAILED (covers nothing; see $BuildLog)"
        return
    }
    # Without a trailing backslash on BaseOutputPath, MSBuild puts a referenced project's output in a
    # sibling directory and the exe here runs a dll that was never rebuilt.
    if (-not (Test-ArtifactFresh)) {
        Write-Log "=== $Name STALE-BINARY: $Artifact is not newer than $Source"
        return
    }
    $null = Run-Suite
    $output = [IO.File]::ReadAllText($RunLog)
    $failure = [regex]::Match($output, 'FAIL \(([0-9]+)\)')
    $red = if ($failure.Success) { [int]$failure.Groups[1].Value } else { 0 }
    Write-Log "=== $Name  red=$red  predicted: $Expected"
    [IO.File]::ReadAllLines($RunLog) | Where-Object { $_ -match '\]   ' } |
        Select-Object -First 6 | ForEach-Object { Write-Log $_ }
}

try {
    Copy-Item -LiteralPath $Source -Destination $Pristine -Force
    Touch-Source
    $script:NeedsRestore = $true

    # The control comes first: red is only attributable to the mutation if the same suite was green a moment ago.
    if (-not (Build-Sabotage)) {
        Write-Host "the suite does not build clean before any mutation - see $BuildLog"
        exit 1
    }
    if (-not (Test-SuiteGreen)) {
        Write-Host "the suite is not green before any mutation - every case below would be ambiguous; see $RunLog"
        exit 1
    }
    Write-Log '=== baseline: green, before any mutation ==='

    . $Cases

    Restore-Source
    if (-not (Build-Sabotage)) {
        Write-Log "--- restored, but the forced rebuild failed: the run damaged $Source ---"
    }
    elseif (-not (Test-ArtifactFresh)) {
        Write-Log "--- restored, but STALE-BINARY: $Artifact is not newer than $Source ---"
    }
    elseif (Test-SuiteGreen) {
        $script:NeedsRestore = $false
        Write-Log '--- restored, forced rebuild, still green ---'
        $tail = [IO.File]::ReadAllLines($RunLog) | Select-Object -Last 1
        if ($tail) { Write-Log $tail }
    }
    else {
        Write-Log "--- restored but the suite is NOT green after the restore: the run damaged $Source ---"
    }
}
finally {
    if ($script:NeedsRestore) {
        Restore-Source
        Write-Log "--- restored $Source ---"
    }
}

[IO.File]::ReadAllText($Log, [Text.UTF8Encoding]::new($false, $true)) | Write-Host
