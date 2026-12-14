[CmdletBinding()]
param(
    [string]$PluginRoot = "",

    [string]$PythonPath = "",

    [switch]$Json,

    [hashtable]$ImplOverrides = $null
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
} catch {
}

$TaskPath = "\"
$TaskName = "agy-guard-compact-IdleScan"
$MarkerPrefix = "agy-guard-compact:v1:"

$callerImpl = @{}
if ((Test-Path -Path "variable:script:Impl") -and ($null -ne $script:Impl) -and ($script:Impl -is [hashtable])) {
    foreach ($k in $script:Impl.Keys) {
        $callerImpl[$k] = $script:Impl[$k]
    }
}
if ($null -ne $ImplOverrides) {
    foreach ($k in $ImplOverrides.Keys) {
        $callerImpl[$k] = $ImplOverrides[$k]
    }
}

if ([string]$env:AGC_TEST_MODE -eq "1") {
    if ((-not $callerImpl.ContainsKey("GetScheduledTask")) -or (-not ($callerImpl["GetScheduledTask"] -is [scriptblock]))) {
        throw "AGC_TEST_MODE=1 fail-closed guard: refusing to query real Windows Task Scheduler without explicit -ImplOverrides scriptblock (missing: GetScheduledTask)."
    }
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
    return $null
}

$defaultImpl = @{
    GetCommands = {
        param([string]$Name)
        return @(Get-Command -Name $Name -All -CommandType Application -ErrorAction SilentlyContinue)
    }
    GetScheduledTask = {
        param([string]$Path, [string]$Name)
        if ([string]$env:AGC_TEST_MODE -eq "1") {
            throw "AGC_TEST_MODE=1 forbids calling real Get-ScheduledTask without -ImplOverrides."
        }
        try {
            return Get-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction SilentlyContinue
        } catch {
            return $null
        }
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

$script:Impl = @{}
foreach ($k in $defaultImpl.Keys) {
    $script:Impl[$k] = $defaultImpl[$k]
}
foreach ($k in $callerImpl.Keys) {
    $script:Impl[$k] = $callerImpl[$k]
}

$resolvedRoot = if ([string]::IsNullOrWhiteSpace($PluginRoot)) {
    [System.IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot)).TrimEnd("\")
} else {
    [System.IO.Path]::GetFullPath($PluginRoot).TrimEnd("\")
}

$resolvedPython = Resolve-PythonExecutable -ExplicitPath $PythonPath -ImplTable $script:Impl
$resolvedPythonw = $null
if (-not [string]::IsNullOrWhiteSpace($resolvedPython)) {
    $sib = Join-Path (Split-Path -Parent $resolvedPython) "pythonw.exe"
    if (Test-Path -LiteralPath $sib -PathType Leaf) {
        $resolvedPythonw = $sib
    }
}

$taskObj = & $script:Impl.GetScheduledTask $TaskPath $TaskName
$taskInfo = [ordered]@{
    taskPath    = $TaskPath
    taskName    = $TaskName
    exists      = ($null -ne $taskObj)
    owned       = $false
    state       = ""
    description = ""
}
if ($null -ne $taskObj) {
    if ($null -ne $taskObj.PSObject.Properties["Description"] -and $null -ne $taskObj.Description) {
        $taskInfo.description = [string]$taskObj.Description
        $taskInfo.owned = $taskInfo.description.StartsWith($MarkerPrefix, [System.StringComparison]::Ordinal)
    }
    if ($null -ne $taskObj.PSObject.Properties["State"] -and $null -ne $taskObj.State) {
        $taskInfo.state = [string]$taskObj.State
    }
}

$adminStatus = $null
$adminError = ""
if (-not [string]::IsNullOrWhiteSpace($resolvedPython)) {
    $adminScript = Join-Path $resolvedRoot "agc\compact\admin.py"
    $pyRes = & $script:Impl.InvokePython $resolvedPython @("-I", "-B", $adminScript, "status", "--plugin-root", $resolvedRoot)
    if ($pyRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($pyRes.Output))) {
        try {
            $adminStatus = $pyRes.Output | ConvertFrom-Json
        } catch {
            $adminError = "Failed to parse admin status JSON: $($_.Exception.Message)"
        }
    } else {
        $adminError = "admin status exited with code $($pyRes.ExitCode)"
    }
} else {
    $adminError = "No non-WindowsApps python.exe found"
}

$report = [ordered]@{
    readOnly      = $true
    pluginRoot    = $resolvedRoot
    pythonPath    = $resolvedPython
    pythonwPath   = $resolvedPythonw
    scheduledTask = $taskInfo
    adminStatus   = $adminStatus
    adminError    = $adminError
}

if ($Json) {
    $report | ConvertTo-Json -Depth 8
    exit 0
}

Write-Output "=== agy-guard-compact Status (Read-Only) ==="
Write-Output ("Plugin Root : " + $resolvedRoot)
Write-Output ("Python      : " + ($(if ($resolvedPython) { $resolvedPython } else { "<not found>" })))
Write-Output ("Pythonw     : " + ($(if ($resolvedPythonw) { $resolvedPythonw } else { "<not found>" })))
Write-Output ("Idle Task   : " + ($(if ($taskInfo.exists) { "$($taskInfo.state) (owned=$($taskInfo.owned))" } else { "Not registered" })))
if ($null -ne $adminStatus) {
    Write-Output ("Enabled     : " + $adminStatus.compactEnabled + " (" + $adminStatus.compactEnabledReason + ")")
    Write-Output ("Agy Binary  : " + ($(if ($adminStatus.agyBin) { $adminStatus.agyBin } else { "<not found>" })))
    Write-Output ("Agy Version : " + ($(if ($adminStatus.agyVersion) { $adminStatus.agyVersion } else { "<unknown>" })))
    Write-Output ("State File  : " + $adminStatus.stateStatus)
    Write-Output ("Unresolved  : " + $adminStatus.unresolvedCount)
    Write-Output ("Pending M1  : " + $adminStatus.pendingManualThresholdCount + " conversations above threshold waiting on manual channel verification")
    foreach ($st in @($adminStatus.stores)) {
        Write-Output ("  Store [$($st.appDir)]: channel=$($st.effectiveChannel) ($($st.reason)), idle=$($st.idleCandidates), aboveThreshold=$($st.aboveIdleThreshold)")
    }
    $logs = @($adminStatus.recentLogs)
    if ($logs.Count -gt 0) {
        Write-Output "--- Recent Logs (last $($logs.Count) lines) ---"
        foreach ($line in $logs) {
            Write-Output $line
        }
    }
} elseif (-not [string]::IsNullOrWhiteSpace($adminError)) {
    Write-Output ("Admin Error : " + $adminError)
}
exit 0
