<#
.SYNOPSIS
    Native Windows idempotent developer environment reconciler for XWorkmate.
.DESCRIPTION
    Consumes the shared public tool catalog (`tool-catalog.yaml` or JSON equivalent)
    and a desired environment manifest (`xworkmate-desired-env.json` or YAML).
    Defaults to read-only `-DryRun`. Mutating installs require BOTH `-DryRun:$false`
    AND explicit `-AllowApply`. Uses `winget`, `scoop`, or `mise` with argument arrays
    (never invokes shell string evaluation or handles plaintext secrets).

.EXITCODES
    0 = Success (dry-run plan generated or apply converged with zero errors)
    1 = Runtime error during tool installation
    2 = Invalid arguments, schema error, or security policy rejection
    3 = Apply requested without -AllowApply confirmation gate
#>
[CmdletBinding()]
param(
    [switch]$DryRun = $true,
    [string]$CatalogPath = (Join-Path $PSScriptRoot 'tool-catalog.yaml'),
    [Parameter(Mandatory = $true)]
    [string]$DesiredPath,
    [switch]$AllowApply,
    [ValidateSet('auto', 'winget', 'scoop', 'mise')]
    [string]$PreferredManager = 'auto'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ForbiddenSecretKeys = @(
    'secret', 'secrets', 'token', 'tokens', 'password', 'passwords',
    'apikey', 'api_key', 'api_secret', 'private_key', 'credential', 'credentials',
    'env', 'dotenv'
)

function Write-JsonResult {
    param(
        [hashtable]$Payload
    )
    $Payload | ConvertTo-Json -Depth 10
}

function Test-ForbiddenContent {
    param(
        $Value,
        [string]$Path = 'desired'
    )
    if ($null -eq $Value) { return }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            $k = [string]$key
            if ($ForbiddenSecretKeys -contains $k.ToLowerInvariant()) {
                throw "Security policy violation: forbidden secret key '$k' at $Path.$k"
            }
            Test-ForbiddenContent -Value $Value[$key] -Path "$Path.$k"
        }
    }
    elseif ($Value -is [PSCustomObject]) {
        foreach ($prop in $Value.PSObject.Properties) {
            $k = [string]$prop.Name
            if ($ForbiddenSecretKeys -contains $k.ToLowerInvariant()) {
                throw "Security policy violation: forbidden secret key '$k' at $Path.$k"
            }
            Test-ForbiddenContent -Value $prop.Value -Path "$Path.$k"
        }
    }
    elseif ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $idx = 0
        foreach ($item in $Value) {
            Test-ForbiddenContent -Value $item -Path "$Path[$idx]"
            $idx++
        }
    }
    elseif ($Value -is [string]) {
        if ($Value -match 'https?://[^/\s:@]+:[^/\s@]+@') {
            throw "Security policy violation: credentialed URL rejected at $Path"
        }
        if ($Value -match '(?i)(/Users/|/home/|C:\\Users\\)') {
            throw "Security policy violation: unnormalized absolute user path rejected at $Path"
        }
        if ($Value.Trim() -match '(?i)^[A-Z][A-Z0-9_]*(TOKEN|SECRET|KEY|PASSWORD|PASS|CREDENTIAL)\s*=') {
            throw "Security policy violation: .env secret assignment rejected at $Path"
        }
    }
}

function Parse-SimpleToolCatalogYaml {
    param([string]$Text)
    # Lightweight deterministic subset parser for `tool-catalog.yaml` schema_version: 1
    # when PowerShell's optional ConvertFrom-Yaml module is unavailable.
    $tools = @{}
    $inTools = $false
    $currentTool = $null
    $currentSection = $null
    $currentPlatform = $null

    foreach ($rawLine in ($Text -split "`r?`n")) {
        $trimmed = $rawLine.Trim()
        if ($trimmed -eq '' -or $trimmed.StartsWith('#') -or $trimmed -eq '---') { continue }
        $indent = $rawLine.Length - $rawLine.TrimStart(' ').Length

        if ($indent -eq 0) {
            $inTools = ($trimmed -eq 'tools:')
            $currentTool = $null
            $currentSection = $null
            $currentPlatform = $null
            continue
        }
        if (-not $inTools) { continue }

        if ($indent -eq 2 -and $trimmed.EndsWith(':')) {
            $currentTool = $trimmed.Substring(0, $trimmed.Length - 1)
            $tools[$currentTool] = @{ platforms = @{} }
            $currentSection = $null
            $currentPlatform = $null
        }
        elseif ($indent -eq 4 -and $currentTool) {
            if ($trimmed -eq 'platforms:') {
                $currentSection = 'platforms'
                $currentPlatform = $null
            }
            elseif ($trimmed -match '^([A-Za-z0-9_]+):\s*(.*)$') {
                $currentSection = $null
                $k = $Matches[1]
                $v = $Matches[2].Trim().Trim('"', "'")
                $tools[$currentTool][$k] = $v
            }
        }
        elseif ($indent -eq 6 -and $currentSection -eq 'platforms' -and $trimmed.EndsWith(':')) {
            $currentPlatform = $trimmed.Substring(0, $trimmed.Length - 1)
            $tools[$currentTool].platforms[$currentPlatform] = @{}
        }
        elseif ($indent -eq 8 -and $currentPlatform -and $trimmed -match '^([A-Za-z0-9_]+):\s*(.*)$') {
            $k = $Matches[1]
            $v = $Matches[2].Trim().Trim('"', "'")
            $tools[$currentTool].platforms[$currentPlatform][$k] = $v
        }
    }

    return @{
        schema_version = 1
        tools = $tools
    }
}

function Read-StructuredFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "File not found: $Path"
    }
    $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    $trimmed = $raw.TrimStart()
    if ($trimmed.StartsWith('{') -or $trimmed.StartsWith('[')) {
        return $raw | ConvertFrom-Json
    }
    if (Get-Command -Name 'ConvertFrom-Yaml' -ErrorAction SilentlyContinue) {
        return $raw | ConvertFrom-Yaml
    }
    return Parse-SimpleToolCatalogYaml -Text $raw
}

function Get-FieldValue {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $Default
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Resolve-WindowsManagerAndPackage {
    param(
        $PlatformSpec,
        [string]$Preferred
    )
    $defaultMgr = [string](Get-FieldValue $PlatformSpec 'manager' '')
    $wingetPkg = [string](Get-FieldValue $PlatformSpec 'winget_package' '')
    if (-not $wingetPkg -and $defaultMgr -eq 'winget') {
        $wingetPkg = [string](Get-FieldValue $PlatformSpec 'package' '')
    }
    $scoopPkg = [string](Get-FieldValue $PlatformSpec 'scoop_package' '')
    if (-not $scoopPkg -and $defaultMgr -eq 'scoop') {
        $scoopPkg = [string](Get-FieldValue $PlatformSpec 'package' '')
    }
    $miseTool = [string](Get-FieldValue $PlatformSpec 'mise_tool' '')

    $candidates = @()
    if ($Preferred -ne 'auto') {
        $candidates = @($Preferred)
    }
    else {
        if ($defaultMgr) { $candidates += $defaultMgr }
        foreach ($fallback in @('mise', 'winget', 'scoop')) {
            if ($candidates -notcontains $fallback) { $candidates += $fallback }
        }
    }

    foreach ($mgr in $candidates) {
        if ($mgr -eq 'mise' -and $miseTool) {
            return @{ manager = 'mise'; package = $miseTool }
        }
        if ($mgr -eq 'winget' -and $wingetPkg) {
            return @{ manager = 'winget'; package = $wingetPkg }
        }
        if ($mgr -eq 'scoop' -and $scoopPkg) {
            return @{ manager = 'scoop'; package = $scoopPkg }
        }
    }
    return $null
}

if (-not $DryRun -and -not $AllowApply) {
    Write-JsonResult @{
        ok = $false
        schemaVersion = 1
        platform = 'windows'
        dryRun = $false
        allowApply = $false
        sudoRequired = $false
        error = 'Refusing mutating apply without explicit -AllowApply switch.'
    }
    exit 3
}

$actions = New-Object System.Collections.ArrayList
$errors = New-Object System.Collections.ArrayList
$changed = $false
$installedCount = 0
$skippedCount = 0

try {
    $catalog = Read-StructuredFile -Path $CatalogPath
    $desired = Read-StructuredFile -Path $DesiredPath
    Test-ForbiddenContent -Value $desired

    $catalogTools = Get-FieldValue $catalog 'tools'
    if ($null -eq $catalogTools) {
        throw 'Catalog missing required tools mapping.'
    }

    $desiredTools = Get-FieldValue $desired 'tools' @()
    foreach ($entry in $desiredTools) {
        if ($entry -is [string]) {
            $toolId = $entry.Trim()
            $reqVersion = $null
        }
        else {
            $toolId = [string](Get-FieldValue $entry 'id' '')
            $reqVersion = Get-FieldValue $entry 'version' $null
        }
        if (-not $toolId) {
            throw 'Desired tool entry is missing id.'
        }

        $toolSpec = Get-FieldValue $catalogTools $toolId $null
        if ($null -eq $toolSpec) {
            throw "Unknown tool ID '$toolId' (not present in catalog)."
        }

        $version = if ($reqVersion) { [string]$reqVersion } else { [string](Get-FieldValue $toolSpec 'version' '') }
        $binary = [string](Get-FieldValue $toolSpec 'binary' $toolId)
        $platforms = Get-FieldValue $toolSpec 'platforms' $null
        $winSpec = Get-FieldValue $platforms 'windows' $null
        if ($null -eq $winSpec) {
            throw "Tool '$toolId' is missing windows platform mapping."
        }

        $resolved = Resolve-WindowsManagerAndPackage -PlatformSpec $winSpec -Preferred $PreferredManager
        if ($null -eq $resolved) {
            throw "Tool '$toolId' has no package mapping for manager '$PreferredManager'."
        }

        $mgr = $resolved.manager
        $pkg = $resolved.package
        $existingCmd = Get-Command -Name $binary -ErrorAction SilentlyContinue
        if ($null -ne $existingCmd) {
            $skippedCount++
            [void]$actions.Add(@{
                id = $toolId
                manager = $mgr
                package = $pkg
                version = $version
                action = 'noop'
                reason = 'binary_already_on_path'
            })
            continue
        }

        $cmdArgs = switch ($mgr) {
            'winget' { @('install', '--id', $pkg, '--exact', '--silent', '--accept-source-agreements', '--accept-package-agreements') }
            'scoop'  { @('install', $pkg) }
            'mise'   { @('install', "${pkg}@${version}") }
        }

        if ($DryRun) {
            [void]$actions.Add(@{
                id = $toolId
                manager = $mgr
                package = $pkg
                version = $version
                action = 'plan_install'
                command = @($mgr) + $cmdArgs
            })
            continue
        }

        $mgrCmd = Get-Command -Name $mgr -ErrorAction SilentlyContinue
        if ($null -eq $mgrCmd) {
            [void]$errors.Add("Package manager '$mgr' is not installed on PATH for tool '$toolId'.")
            continue
        }

        & $mgrCmd.Source @cmdArgs | Out-Null
        if ($LASTEXITCODE -ne 0) {
            [void]$errors.Add("Failed installing '$toolId' via $mgr (exit=$LASTEXITCODE).")
            continue
        }

        $changed = $true
        $installedCount++
        [void]$actions.Add(@{
            id = $toolId
            manager = $mgr
            package = $pkg
            version = $version
            action = 'installed'
        })
    }
}
catch {
    Write-JsonResult @{
        ok = $false
        schemaVersion = 1
        platform = 'windows'
        dryRun = [bool]$DryRun
        allowApply = [bool]$AllowApply
        sudoRequired = $false
        error = $_.Exception.Message
    }
    exit 2
}

$ok = ($errors.Count -eq 0)
Write-JsonResult @{
    ok = $ok
    schemaVersion = 1
    platform = 'windows'
    dryRun = [bool]$DryRun
    allowApply = [bool]$AllowApply
    preferredManager = $PreferredManager
    sudoRequired = $false
    changed = $changed
    actions = @($actions)
    errors = @($errors)
    summary = @{
        totalActions = $actions.Count
        installed = $installedCount
        skipped = $skippedCount
        failed = $errors.Count
    }
}

if ($ok) { exit 0 } else { exit 1 }
