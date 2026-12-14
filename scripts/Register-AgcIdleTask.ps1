[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateRange(1, 1440)]
    [int]$IntervalMinutes = 5,

    [string]$PythonwPath = "",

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

function Test-IsWindowsAppsStub {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) {
        return $false
    }
    return ($CandidatePath -match "(?i)[\\/]WindowsApps([\\/]|$)")
}

function Resolve-PluginRootPath {
    param([string]$InputRoot)
    if ([string]::IsNullOrWhiteSpace($InputRoot)) {
        $base = Split-Path -Parent $PSScriptRoot
    } else {
        $base = $InputRoot
    }
    return [System.IO.Path]::GetFullPath($base).TrimEnd("\")
}

function Resolve-PythonwExecutable {
    param(
        [string]$ExplicitPath,
        [hashtable]$ImplTable
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        $full = [System.IO.Path]::GetFullPath($ExplicitPath)
        if (Test-IsWindowsAppsStub -CandidatePath $full) {
            throw "Refusing WindowsApps Python stub: $full"
        }
        if (-not (& $ImplTable.TestPath $full)) {
            throw "Specified PythonwPath does not exist: $full"
        }
        return $full
    }

    $candidates = New-Object System.Collections.ArrayList
    foreach ($cmdName in @("pythonw.exe", "python.exe")) {
        $found = @(& $ImplTable.GetCommands $cmdName)
        foreach ($cmd in $found) {
            $src = ""
            if ($null -ne $cmd) {
                if ($cmd -is [string]) {
                    $src = $cmd
                } elseif ($null -ne $cmd.PSObject.Properties["Source"] -and $null -ne $cmd.Source) {
                    $src = [string]$cmd.Source
                } elseif ($null -ne $cmd.PSObject.Properties["Path"] -and $null -ne $cmd.Path) {
                    $src = [string]$cmd.Path
                }
            }
            if ([string]::IsNullOrWhiteSpace($src)) {
                continue
            }
            if (Test-IsWindowsAppsStub -CandidatePath $src) {
                continue
            }
            if ($cmdName -eq "pythonw.exe") {
                if (& $ImplTable.TestPath $src) {
                    [void]$candidates.Add($src)
                }
            } else {
                $dir = Split-Path -Parent $src
                $sibling = Join-Path $dir "pythonw.exe"
                if ((-not (Test-IsWindowsAppsStub -CandidatePath $sibling)) -and (& $ImplTable.TestPath $sibling)) {
                    [void]$candidates.Add($sibling)
                }
            }
        }
    }

    if ($candidates.Count -eq 0) {
        throw "Unable to locate a non-WindowsApps pythonw.exe. Pass -PythonwPath explicitly."
    }
    return [string]$candidates[0]
}

$defaultImpl = @{
    TestPath = {
        param([string]$Path)
        return (Test-Path -LiteralPath $Path -PathType Leaf)
    }
    GetCommands = {
        param([string]$Name)
        return @(Get-Command -Name $Name -All -CommandType Application -ErrorAction SilentlyContinue)
    }
    GetCurrentUser = {
        return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
    GetScheduledTask = {
        param([string]$Path, [string]$Name, [bool]$IsDryRun)
        try {
            return Get-ScheduledTask -TaskPath $Path -TaskName $Name -ErrorAction SilentlyContinue
        } catch {
            if ($IsDryRun) {
                return $null
            }
            throw
        }
    }
    NewScheduledTaskAction = {
        param([string]$Execute, [string]$Argument, [string]$WorkingDirectory)
        return New-ScheduledTaskAction -Execute $Execute -Argument $Argument -WorkingDirectory $WorkingDirectory
    }
    NewScheduledTaskTrigger = {
        param([int]$Minutes)
        return New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes $Minutes)
    }
    NewScheduledTaskSettingsSet = {
        return New-ScheduledTaskSettingsSet `
            -MultipleInstances IgnoreNew `
            -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
            -StartWhenAvailable `
            -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries
    }
    NewScheduledTaskPrincipal = {
        param([string]$UserId)
        return New-ScheduledTaskPrincipal -UserId $UserId -LogonType Interactive -RunLevel Limited
    }
    RegisterScheduledTask = {
        param($Path, $Name, $Action, $Trigger, $Settings, $Principal, $Description)
        return Register-ScheduledTask `
            -TaskPath $Path `
            -TaskName $Name `
            -Action $Action `
            -Trigger $Trigger `
            -Settings $Settings `
            -Principal $Principal `
            -Description $Description `
            -Force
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

$resolvedPluginRoot = Resolve-PluginRootPath -InputRoot $PluginRoot
$resolvedPythonw = Resolve-PythonwExecutable -ExplicitPath $PythonwPath -ImplTable $script:Impl
$scanScript = Join-Path $resolvedPluginRoot "bin\agc-idle-scan.py"
$quotedScan = '"' + ($scanScript -replace '"', '\"') + '"'
$taskArgs = "-I -B $quotedScan"
$description = "$MarkerPrefix$resolvedPluginRoot"
$currentUser = [string](& $script:Impl.GetCurrentUser)

$existing = & $script:Impl.GetScheduledTask $TaskPath $TaskName ([bool]$DryRun)
$existingDesc = ""
$existingOwned = $false
if ($null -ne $existing) {
    if ($null -ne $existing.PSObject.Properties["Description"] -and $null -ne $existing.Description) {
        $existingDesc = [string]$existing.Description
    }
    if ($existingDesc.StartsWith($MarkerPrefix, [System.StringComparison]::Ordinal)) {
        $existingOwned = $true
    } else {
        Write-Error "Refusing to overwrite existing task '$TaskPath$TaskName' not owned by agy-guard-compact (description: '$existingDesc')."
        exit 2
    }
}

$plan = [ordered]@{
    action                    = "register"
    dryRun                    = [bool]$DryRun
    taskPath                  = $TaskPath
    taskName                  = $TaskName
    description               = $description
    markerPrefix              = $MarkerPrefix
    pluginRoot                = $resolvedPluginRoot
    execute                   = $resolvedPythonw
    arguments                 = $taskArgs
    workingDirectory          = $resolvedPluginRoot
    intervalMinutes           = $IntervalMinutes
    repetitionIndefinite      = $true
    multipleInstances         = "IgnoreNew"
    executionTimeLimitMinutes = 10
    startWhenAvailable        = $true
    allowStartIfOnBatteries   = $true
    dontStopIfGoingOnBatteries = $true
    userId                    = $currentUser
    logonType                 = "Interactive"
    runLevel                  = "Limited"
    existingTaskFound         = ($null -ne $existing)
    existingTaskOwned         = $existingOwned
    registered                = $false
}

if ($DryRun) {
    $plan | ConvertTo-Json -Depth 6
    exit 0
}

$targetLabel = "$TaskPath$TaskName"
if ($PSCmdlet.ShouldProcess($targetLabel, "Register scheduled task with interval $IntervalMinutes min")) {
    $action = & $script:Impl.NewScheduledTaskAction $resolvedPythonw $taskArgs $resolvedPluginRoot
    $trigger = & $script:Impl.NewScheduledTaskTrigger $IntervalMinutes
    $settings = & $script:Impl.NewScheduledTaskSettingsSet
    $principal = & $script:Impl.NewScheduledTaskPrincipal $currentUser
    [void](& $script:Impl.RegisterScheduledTask $TaskPath $TaskName $action $trigger $settings $principal $description)
    $plan.registered = $true
}

$plan | ConvertTo-Json -Depth 6
exit 0
