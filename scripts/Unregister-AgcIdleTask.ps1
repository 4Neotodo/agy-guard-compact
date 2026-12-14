[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$PluginRoot = "",

    [switch]$DryRun,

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

if (([string]$env:AGC_TEST_MODE -eq "1") -and (-not $DryRun)) {
    $requiredMocks = @("GetScheduledTask", "UnregisterScheduledTask")
    $missingMocks = New-Object System.Collections.ArrayList
    foreach ($reqKey in $requiredMocks) {
        if ((-not $callerImpl.ContainsKey($reqKey)) -or (-not ($callerImpl[$reqKey] -is [scriptblock]))) {
            [void]$missingMocks.Add($reqKey)
        }
    }
    if ($missingMocks.Count -gt 0) {
        $missingText = ($missingMocks -join ", ")
        throw "AGC_TEST_MODE=1 fail-closed guard: refusing to access real Windows Task Scheduler without -DryRun and explicit -ImplOverrides scriptblocks (missing: $missingText)."
    }
}

$defaultImpl = @{
    GetScheduledTask = {
        param([string]$Path, [string]$Name, [bool]$IsDryRun)
        if ([string]$env:AGC_TEST_MODE -eq "1") {
            if ($IsDryRun) {
                return $null
            }
            throw "AGC_TEST_MODE=1 forbids calling real Get-ScheduledTask without -DryRun or -ImplOverrides."
        }
        try {
            return Get-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction SilentlyContinue
        } catch {
            if ($IsDryRun) {
                return $null
            }
            throw
        }
    }
    UnregisterScheduledTask = {
        param([string]$Path, [string]$Name)
        if ([string]$env:AGC_TEST_MODE -eq "1") {
            throw "AGC_TEST_MODE=1 forbids calling real Unregister-ScheduledTask without -ImplOverrides."
        }
        Unregister-ScheduledTask -TaskPath $Path -TaskName $Name -Confirm:$false
    }
}

$script:Impl = @{}
foreach ($k in $defaultImpl.Keys) {
    $script:Impl[$k] = $defaultImpl[$k]
}
foreach ($k in $callerImpl.Keys) {
    $script:Impl[$k] = $callerImpl[$k]
}

$existing = & $script:Impl.GetScheduledTask $TaskPath $TaskName ([bool]$DryRun)
if ($null -eq $existing) {
    $notFoundPlan = [ordered]@{
        action     = "unregister"
        dryRun     = [bool]$DryRun
        taskPath   = $TaskPath
        taskName   = $TaskName
        exists     = $false
        owned      = $false
        willDelete = $false
        deleted    = $false
    }
    $notFoundPlan | ConvertTo-Json -Depth 4
    exit 0
}

$existingDesc = ""
if ($null -ne $existing.PSObject.Properties["Description"] -and $null -ne $existing.Description) {
    $existingDesc = [string]$existing.Description
}

$owned = $existingDesc.StartsWith($MarkerPrefix, [System.StringComparison]::Ordinal)
if (-not $owned) {
    Write-Error "Refusing to unregister task '$TaskPath$TaskName' not owned by agy-guard-compact (description: '$existingDesc')."
    exit 2
}

if (-not [string]::IsNullOrWhiteSpace($PluginRoot)) {
    $expectedDesc = "$MarkerPrefix" + [System.IO.Path]::GetFullPath($PluginRoot).TrimEnd("\")
    if (-not [string]::Equals($existingDesc, $expectedDesc, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Error "Refusing to unregister task '$TaskPath$TaskName' belonging to a different plugin root ('$existingDesc' != '$expectedDesc')."
        exit 2
    }
}

$plan = [ordered]@{
    action      = "unregister"
    dryRun      = [bool]$DryRun
    taskPath    = $TaskPath
    taskName    = $TaskName
    exists      = $true
    owned       = $true
    description = $existingDesc
    willDelete  = $true
    deleted     = $false
}

if ($DryRun) {
    $plan | ConvertTo-Json -Depth 4
    exit 0
}

$targetLabel = "$TaskPath$TaskName"
if ($PSCmdlet.ShouldProcess($targetLabel, "Unregister scheduled task")) {
    & $script:Impl.UnregisterScheduledTask $TaskPath $TaskName
    $plan.deleted = $true
}

$plan | ConvertTo-Json -Depth 4
exit 0
