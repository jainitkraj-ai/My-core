<#
.SYNOPSIS
  Zero-Cost Windows Launcher for MyCore / RAVAN Brain Authoritative Server.
  - Credentials (.pairing_key and .king_pin) are encrypted at rest via Windows DPAPI and masked on startup.
  - Pass -RevealSecrets only during initial pairing with your Redmi A4 5G.
  - Configures Windows Defender Firewall for private subnets only (TCP 5050 + UDP 5051 PCS discovery)
    with explicit elevation reporting, and restores original AC standby power timeout on exit.
#>
param(
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 5050,
    [string]$OutDir = "C:\MyCore_Core\inbox",
    [string]$PairingKey = "",
    [string]$KingPin = "",
    [switch]$RevealSecrets
)

$ErrorActionPreference = "Stop"

function Ensure-PrivateFirewallRule {
    param(
        [string]$DisplayName,
        [string]$Protocol,
        [int]$LocalPort
    )
    try {
        $existing = Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-NetFirewallRule `
                -DisplayName $DisplayName `
                -Direction Inbound `
                -Protocol $Protocol `
                -LocalPort $LocalPort `
                -RemoteAddress LocalSubnet,192.168.0.0/16,10.0.0.0/8,100.64.0.0/10 `
                -Action Allow `
                -ErrorAction Stop | Out-Null
            Write-Host "[MyCore] Created firewall rule: $DisplayName" -ForegroundColor Cyan
        }
    } catch {
        Write-Warning "[MyCore] Could not configure firewall rule '$DisplayName' (run PowerShell as Administrator if peer connections are blocked): $($_.Exception.Message)"
    }
}

function Get-CurrentAcStandbySeconds {
    try {
        $raw = powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>$null
        foreach ($line in $raw) {
            if ($line -match "Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)") {
                return [Convert]::ToInt32($Matches[1], 16)
            }
        }
    } catch {}
    return $null
}

Write-Host "[MyCore] Checking private-network firewall rules (TCP $Port, UDP 5051)..." -ForegroundColor Cyan
Ensure-PrivateFirewallRule -DisplayName "MyCore NDM TCP $Port (Private)" -Protocol "TCP" -LocalPort $Port
Ensure-PrivateFirewallRule -DisplayName "MyCore PCS Discovery UDP 5051 (Private)" -Protocol "UDP" -LocalPort 5051

$originalAcStandbySec = Get-CurrentAcStandbySeconds
if ($null -ne $originalAcStandbySec -and $originalAcStandbySec -ne 0) {
    $origMin = [Math]::Ceiling($originalAcStandbySec / 60)
    Write-Host "[MyCore] Temporarily disabling AC standby (will restore ${origMin}m on exit)..." -ForegroundColor DarkCyan
    powercfg /change standby-timeout-ac 0 | Out-Null
}

$pyArgs = @("receiver.py", "--bind", $BindHost, "--port", $Port, "--out", $OutDir)
if ($PairingKey -ne "") {
    $pyArgs += @("--pairing-key", $PairingKey)
}
if ($KingPin -ne "") {
    $pyArgs += @("--king-pin", $KingPin)
}
if ($RevealSecrets) {
    $pyArgs += "--reveal-secrets"
}

try {
    Write-Host "[MyCore] Starting Authoritative RAVAN Brain Server (DPAPI Credential Vault Active)..." -ForegroundColor Green
    & python @pyArgs
} finally {
    if ($null -ne $originalAcStandbySec -and $originalAcStandbySec -ne 0) {
        $restoreMin = [Math]::Ceiling($originalAcStandbySec / 60)
        powercfg /change standby-timeout-ac $restoreMin | Out-Null
        Write-Host "[MyCore] Restored AC standby timeout to ${restoreMin}m." -ForegroundColor DarkCyan
    }
}
