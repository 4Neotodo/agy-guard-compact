[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$RecordBaseline,

    [switch]$Enable,

    [switch]$Disable,

    [string]$Resolve = "",

    [switch]$ResetCorrupt,

    [switch]$ReEnableHealth,

    [string]$AppDir = "",

    [string]$VerifiedConversation = "",

    [string]$Cid = "",

    [string[]]$ExpectedDeltaTypes = @(),

    [string]$Reason = "",

    [string]$PythonPath = "",

    [string]$PluginRoot = "",

    [hashtable]$ImplOverrides = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {
}

function Test-IsWindowsAppsStub {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) {
        return $false
    }
    return ($CandidatePath -match "(?i)[\\/]WindowsApps([\\/]|$)")
}

function Resolve-PythonExecutable {
    param(
        [string]$ExplicitPath,
        [hashtable]$ImplTable
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $full = [System.IO.Path]::GetFullPath($ExplicitPath)
        if (Test-IsWindowsAppsStub -CandidatePath $full) {
            throw "Refusing WindowsApps Python stub: $full"
        }
        return $full
    }
    $found = @(& $ImplTable.GetCommands "python.exe")
    foreach ($cmd in $found) {
        $src = ""
        if ($cmd -is [string]) {
            $src = $cmd
        } elseif ($null -ne $cmd -and $null -ne $cmd.PSObject.Properties["Source"] -and $null -ne $cmd.Source) {
            $src = [string]$cmd.Source
        } elseif ($null -ne $cmd -and $null -ne $cmd.PSObject.Properties["Path"] -and $null -ne $cmd.Path) {
            $src = [string]$cmd.Path
        }
        if ((-not [string]::IsNullOrWhiteSpace($src)) -and (-not (Test-IsWindowsAppsStub -CandidatePath $src))) {
            return $src
        }
    }
    throw "Unable to locate a non-WindowsApps python.exe. Pass -PythonPath explicitly."
}

$defaultImpl = @{
    GetCommands = {
        param([string]$Name)
        return @(Get-Command -Name $Name -All -CommandType Application -ErrorAction SilentlyContinue)
    }
    InvokePython = {
        param([string]$Exe, [string[]]$PyArgs)
        $out = & $Exe @PyArgs 2>&1
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Output   = ($out -join "`n")
        }
    }
}

if (-not (Test-Path -Path "variable:script:Impl") -or $null -eq $script:Impl) {
    $script:Impl = @{}
}
foreach ($k in $defaultImpl.Keys) {
    if (-not $script:Impl.ContainsKey($k)) {
        $script:Impl[$k] = $defaultImpl[$k]
    }
}
if ($null -ne $ImplOverrides) {
    foreach ($k in $ImplOverrides.Keys) {
        $script:Impl[$k] = $ImplOverrides[$k]
    }
}

$resolvedRoot = if ([string]::IsNullOrWhiteSpace($PluginRoot)) {
    [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd("\")
} else {
    [System.IO.Path]::GetFullPath($PluginRoot).TrimEnd("\")
}

$resolvedPython = Resolve-PythonExecutable -ExplicitPath $PythonPath -ImplTable $script:Impl
$adminScript = Join-Path $resolvedRoot "agc\compact\admin.py"

$modeCount = 0
if ($RecordBaseline) { $modeCount++ }
if ($Enable) { $modeCount++ }
if ($Disable) { $modeCount++ }
if ((-not [string]::IsNullOrWhiteSpace($Resolve)) -or $ResetCorrupt) { $modeCount++ }

if ($modeCount -ne 1) {
    Write-Error "Specify exactly one action: -RecordBaseline, -Enable, -Disable, -Resolve <cid>, or -ResetCorrupt."
    exit 2
}

$pyArgs = New-Object System.Collections.ArrayList
[void]$pyArgs.Add("-I")
[void]$pyArgs.Add("-B")
[void]$pyArgs.Add($adminScript)

$opTarget = ""
$opDesc = ""

if ($RecordBaseline) {
    $targetCid = if (-not [string]::IsNullOrWhiteSpace($Cid)) { $Cid } else { $VerifiedConversation }
    if ([string]::IsNullOrWhiteSpace($AppDir) -or [string]::IsNullOrWhiteSpace($targetCid)) {
        Write-Error "-RecordBaseline requires -AppDir and -Cid (or -VerifiedConversation)."
        exit 2
    }
    [void]$pyArgs.Add("record-baseline")
    [void]$pyArgs.Add("--app-dir")
    [void]$pyArgs.Add($AppDir)
    [void]$pyArgs.Add("--cid")
    [void]$pyArgs.Add($targetCid)
    $opTarget = "${AppDir}:${targetCid}"
    $opDesc = "Record M1 transcript baseline via agc.compact.admin"
} elseif ($Enable) {
    if ([string]::IsNullOrWhiteSpace($AppDir) -or [string]::IsNullOrWhiteSpace($VerifiedConversation)) {
        Write-Error "-Enable requires -AppDir and -VerifiedConversation."
        exit 2
    }
    [void]$pyArgs.Add("enable-channel")
    [void]$pyArgs.Add("--app-dir")
    [void]$pyArgs.Add($AppDir)
    [void]$pyArgs.Add("--verified-conversation")
    [void]$pyArgs.Add($VerifiedConversation)
    if ($ExpectedDeltaTypes.Count -gt 0) {
        [void]$pyArgs.Add("--expected-delta-types")
        [void]$pyArgs.Add(($ExpectedDeltaTypes -join ","))
    }
    $opTarget = "channel:$AppDir"
    $opDesc = "Verify M1 checkpoint evidence and enable ACP channel via agc.compact.admin"
} elseif ($Disable) {
    if ([string]::IsNullOrWhiteSpace($AppDir)) {
        Write-Error "-Disable requires -AppDir."
        exit 2
    }
    [void]$pyArgs.Add("disable-channel")
    [void]$pyArgs.Add("--app-dir")
    [void]$pyArgs.Add($AppDir)
    if (-not [string]::IsNullOrWhiteSpace($Reason)) {
        [void]$pyArgs.Add("--reason")
        [void]$pyArgs.Add($Reason)
    }
    $opTarget = "channel:$AppDir"
    $opDesc = "Disable ACP channel via agc.compact.admin"
} else {
    [void]$pyArgs.Add("resolve")
    if (-not [string]::IsNullOrWhiteSpace($Resolve)) {
        [void]$pyArgs.Add("--cid")
        [void]$pyArgs.Add($Resolve)
    }
    if (-not [string]::IsNullOrWhiteSpace($AppDir)) {
        [void]$pyArgs.Add("--app-dir")
        [void]$pyArgs.Add($AppDir)
    }
    if ($ReEnableHealth) {
        [void]$pyArgs.Add("--re-enable-health")
    }
    if ($ResetCorrupt) {
        [void]$pyArgs.Add("--reset-corrupt")
    }
    $opTarget = if (-not [string]::IsNullOrWhiteSpace($Resolve)) { "incident:$Resolve" } else { "state:corrupt" }
    $opDesc = "Resolve compaction incident via agc.compact.admin"
}

$argArray = [string[]]$pyArgs.ToArray([string])

if ($PSCmdlet.ShouldProcess($opTarget, $opDesc)) {
    $res = & $script:Impl.InvokePython $resolvedPython $argArray
    if (-not [string]::IsNullOrWhiteSpace($res.Output)) {
        Write-Output $res.Output
    }
    exit $res.ExitCode
}

$whatIfSummary = [ordered]@{
    whatIf   = $true
    target   = $opTarget
    action   = $opDesc
    command  = $resolvedPython
    args     = $argArray
    executed = $false
}
$whatIfSummary | ConvertTo-Json -Depth 5
exit 0
