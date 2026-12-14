#Requires -PSEdition Desktop
# Run on a dedicated Windows test laptop in an elevated Windows PowerShell 5.1
# window (powershell.exe). PowerShell 7 cannot load the local-account cmdlets on
# current Windows builds (New-LocalUser fails with a TelemetryAPI type-load
# error), so the script refuses to start there instead of failing half-way.
# Usage:
#   .\prepare-test-laptop.ps1 -ControllerIPv4 192.168.1.10 -PublicKeyPath .\socksit-test.pub
#   .\prepare-test-laptop.ps1 -Remove

[CmdletBinding(DefaultParameterSetName = 'Setup')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Setup')]
    [string]$ControllerIPv4,

    [Parameter(Mandatory = $true, ParameterSetName = 'Setup')]
    [string]$PublicKeyPath,

    [Parameter(ParameterSetName = 'Setup')]
    [ValidatePattern('^[A-Za-z][A-Za-z0-9_-]{2,19}$')]
    [string]$AccountName = 'SocksItTest',

    [Parameter(Mandatory = $true, ParameterSetName = 'Remove')]
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from PowerShell started as Administrator.'
}

$stateDir = Join-Path $env:ProgramData 'SocksItTestAccess'
$statePath = Join-Path $stateDir 'setup.json'
$authorizedKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$defaultRule = 'OpenSSH-Server-In-TCP'
$testRule = 'SocksIt-Test-SSH-In'

function Assert-Icacls([string[]]$AclArgs) {
    & icacls.exe @AclArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit $LASTEXITCODE)" }
}

function Get-SetupState {
    if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { return $null }
    return Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
}

if ($Remove) {
    $state = Get-SetupState
    if ($null -eq $state) { throw "No SocksIt test setup found at $statePath" }

    # Do not delete an authorized-keys file that someone has edited since setup.
    if (Test-Path -LiteralPath $authorizedKeys -PathType Leaf) {
        $currentKey = (Get-Content -LiteralPath $authorizedKeys -Raw).Trim()
        if ($currentKey -ne $state.PublicKey) {
            throw "The SSH authorized-keys file changed. Remove the test key manually before retrying: $authorizedKeys"
        }
    }

    if (Get-NetFirewallRule -Name $testRule -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -Name $testRule
    }
    if ($state.DefaultRuleWasEnabled -and (Get-NetFirewallRule -Name $defaultRule -ErrorAction SilentlyContinue)) {
        Enable-NetFirewallRule -Name $defaultRule
    }
    if (Test-Path -LiteralPath $authorizedKeys -PathType Leaf) {
        Remove-Item -LiteralPath $authorizedKeys
    }
    $account = Get-LocalUser -Name $state.AccountName -ErrorAction SilentlyContinue
    if ($null -ne $account) {
        if ($account.SID.Value -ne $state.AccountSID) {
            throw 'The test account SID changed. Refusing to remove a different account.'
        }
        Remove-LocalUser -Name $state.AccountName
    }
    if (-not $state.SshdWasRunning) {
        Stop-Service -Name sshd -ErrorAction SilentlyContinue
        Set-Service -Name sshd -StartupType $state.OriginalSshdStartupType
    }
    Remove-Item -LiteralPath $statePath
    Remove-Item -LiteralPath $stateDir
    Write-Host 'SocksIt test SSH access removed. OpenSSH Server remains installed.'
    return
}

$parsedIP = $null
if (-not [System.Net.IPAddress]::TryParse($ControllerIPv4, [ref]$parsedIP) -or
    $parsedIP.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    $parsedIP.Equals([System.Net.IPAddress]::Any) -or
    [System.Net.IPAddress]::IsLoopback($parsedIP)) {
    throw 'ControllerIPv4 must be a usable IPv4 address of the controlling PC.'
}
$ControllerIPv4 = $parsedIP.ToString()

$publicKey = (Get-Content -LiteralPath $PublicKeyPath -Raw).Trim()
$keyMatch = [regex]::Match($publicKey, '^ssh-ed25519 ([A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?$')
if (-not $keyMatch.Success -or
    $publicKey.Length -gt 2048 -or $publicKey.Contains("`n")) {
    throw 'PublicKeyPath must contain exactly one ssh-ed25519 public key.'
}
try { $keyBytes = [Convert]::FromBase64String($keyMatch.Groups[1].Value) } catch { throw 'The SSH public key is not valid Base64.' }
if ($keyBytes.Length -lt 40) { throw 'The SSH public key is too short.' }

$existingState = Get-SetupState
if ($null -ne $existingState) {
    if ($existingState.AccountName -ne $AccountName -or
        $existingState.ControllerIPv4 -ne $ControllerIPv4 -or
        $existingState.PublicKey -ne $publicKey) {
        throw 'Test access is already configured with different parameters. Run -Remove first.'
    }
    if ((Get-Service sshd).Status -ne 'Running' -or
        -not (Get-NetFirewallRule -Name $testRule -ErrorAction SilentlyContinue) -or
        -not (Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue) -or
        -not (Test-Path -LiteralPath $authorizedKeys -PathType Leaf)) {
        throw 'Existing test setup is incomplete; inspect it before retrying.'
    }
    Write-Host "Already configured: ssh $AccountName@$env:COMPUTERNAME"
    return
}

if (Get-LocalUser -Name $AccountName -ErrorAction SilentlyContinue) {
    throw "The local account $AccountName already exists; refusing to take it over."
}
if (Test-Path -LiteralPath $authorizedKeys -PathType Leaf) {
    throw "An administrator SSH key file already exists: $authorizedKeys. Refusing to overwrite it."
}
if (Get-NetFirewallRule -Name $testRule -ErrorAction SilentlyContinue) {
    throw "Firewall rule $testRule already exists without a setup record."
}
$sshd = Get-Service sshd -ErrorAction SilentlyContinue
if ($null -ne $sshd -and $sshd.Status -eq 'Running') {
    throw 'OpenSSH Server is already running. This script only prepares an unused test SSH setup.'
}
$originalSshdStartupType = if ($null -eq $sshd) { 'Manual' } else { $sshd.StartType.ToString() }

$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
if ($capability.State -ne 'Installed') {
    Write-Host 'Installing Windows OpenSSH Server...'
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
}
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    throw 'OpenSSH Server installation did not create the sshd service.'
}

# Generate a password that is never displayed or written to disk. The test
# account signs in through the public key, and can be removed with -Remove.
$randomBytes = New-Object byte[] 48
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($randomBytes) } finally { $rng.Dispose() }
$password = ConvertTo-SecureString ([Convert]::ToBase64String($randomBytes)) -AsPlainText -Force
$wasEnabled = $false
$originalRule = Get-NetFirewallRule -Name $defaultRule -ErrorAction SilentlyContinue
$accountCreated = $false
$keyCreated = $false
$ruleCreated = $false
$defaultRuleDisabled = $false
$serviceStarted = $false
$startupChanged = $false
try {
    $account = New-LocalUser -Name $AccountName -Password $password -PasswordNeverExpires -Description 'Temporary SocksIt test access'
    $accountCreated = $true
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    Add-LocalGroupMember -Group $admins.Name -Member "$env:COMPUTERNAME\$AccountName"

    New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
    Assert-Icacls -AclArgs @($stateDir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    New-Item -ItemType Directory -Path (Split-Path -Parent $authorizedKeys) -Force | Out-Null
    Set-Content -LiteralPath $authorizedKeys -Value $publicKey -Encoding Ascii
    $keyCreated = $true
    Assert-Icacls -AclArgs @($authorizedKeys, '/inheritance:r', '/grant:r', '*S-1-5-18:F', '*S-1-5-32-544:F')

    if ($null -ne $originalRule) {
        $wasEnabled = $originalRule.Enabled -eq 'True'
        Disable-NetFirewallRule -Name $defaultRule
        $defaultRuleDisabled = $true
    }
    New-NetFirewallRule -Name $testRule -DisplayName 'SocksIt test SSH from controller' `
        -Direction Inbound -Action Allow -Enabled True -Profile Any `
        -Protocol TCP -LocalPort 22 -RemoteAddress $ControllerIPv4 | Out-Null
    $ruleCreated = $true

    $sshdExe = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
    $sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
    # A freshly installed OpenSSH Server has neither sshd_config nor host keys:
    # the service writes both on its first start. Until then `sshd -t` has
    # nothing to read and fails, so an existing config is validated before the
    # start and a new one right after it. The firewall is already narrowed to
    # the controller at this point, so the first start exposes nothing more.
    $configExisted = Test-Path -LiteralPath $sshdConfig -PathType Leaf
    if ($configExisted) {
        & $sshdExe -t
        if ($LASTEXITCODE -ne 0) { throw 'sshd configuration validation failed.' }
    }
    Set-Service -Name sshd -StartupType Automatic
    $startupChanged = $true
    Start-Service -Name sshd
    $serviceStarted = $true
    (Get-Service sshd).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    if (-not $configExisted) {
        & $sshdExe -t
        if ($LASTEXITCODE -ne 0) { throw 'sshd configuration validation failed after the first start.' }
    }

    @{
        AccountName = $AccountName
        AccountSID = $account.SID.Value
        ControllerIPv4 = $ControllerIPv4
        PublicKey = $publicKey
        DefaultRuleWasEnabled = $wasEnabled
        SshdWasRunning = $false
        OriginalSshdStartupType = $originalSshdStartupType
    } | ConvertTo-Json | Set-Content -LiteralPath $statePath -Encoding Ascii
} catch {
    $setupError = $_
    # Best-effort rollback of changes made by this run. OpenSSH may remain installed.
    if ($serviceStarted) { Stop-Service -Name sshd -ErrorAction SilentlyContinue }
    if ($startupChanged) { Set-Service -Name sshd -StartupType $originalSshdStartupType -ErrorAction SilentlyContinue }
    if ($ruleCreated) { Remove-NetFirewallRule -Name $testRule -ErrorAction SilentlyContinue }
    if ($defaultRuleDisabled -and $wasEnabled) { Enable-NetFirewallRule -Name $defaultRule -ErrorAction SilentlyContinue }
    if ($keyCreated) { Remove-Item -LiteralPath $authorizedKeys -ErrorAction SilentlyContinue }
    if ($accountCreated) { Remove-LocalUser -Name $AccountName -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $statePath) { Remove-Item -LiteralPath $statePath -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $stateDir) { Remove-Item -LiteralPath $stateDir -ErrorAction SilentlyContinue }
    throw $setupError
}

$hostKey = Join-Path $env:ProgramData 'ssh\ssh_host_ed25519_key.pub'
Write-Host "Ready: ssh $AccountName@$env:COMPUTERNAME"
Write-Host "Allowed source IPv4: $ControllerIPv4"
if (Test-Path -LiteralPath $hostKey) {
    Write-Host 'Verify this host-key fingerprint on the first connection:'
    & (Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe') -lf $hostKey
}
Write-Host 'When testing is finished, run this script with -Remove on the laptop.'
