<#
  Manual foreground launcher for the PC Agent on Windows.

  This script only runs the agent in the current terminal. It installs nothing and
  registers nothing: closing the window or pressing Ctrl+C stops the agent.

  Standalone (no monorepo): build the self-contained artifact on a dev machine with
    bun run --cwd pc-agent build:standalone
  then copy pc-agent/ to the target PC and run scripts\start-agent.ps1 there. The launcher
  uses dist\pc-agent.js whenever the monorepo is absent (see pc-agent\.env.example).
#>
param(
  [string]$RelayUrl,
  [string]$WorkstationId,
  [string]$AgentToken
)

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$agentRoot = Split-Path -Parent $scriptDir

if (-not (Get-Command bun -ErrorAction SilentlyContinue)) {
  Write-Error 'Bun is not installed or not on PATH. Install Bun (https://bun.sh) and run this script again.'
  exit 1
}

# Read .env first: a machine that is already configured must not be prompted again (AUD-H07).
# A value already present in the environment wins over the file.
$envFile = Join-Path $agentRoot ".env"
if (Test-Path -LiteralPath $envFile) {
  foreach ($line in Get-Content -LiteralPath $envFile) {
    if ($line -notmatch '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$') { continue }
    $name = $Matches[1]
    $value = $Matches[2].Trim()
    if (($value.Length -ge 2) -and (
      ($value.StartsWith('"') -and $value.EndsWith('"')) -or
      ($value.StartsWith("'") -and $value.EndsWith("'"))
    )) {
      $value = $value.Substring(1, $value.Length - 2)
    }
    if (-not $value) { continue }
    if (-not [Environment]::GetEnvironmentVariable($name)) { Set-Item -Path "env:$name" -Value $value }
  }
}

if ($RelayUrl) { $env:RELAY_URL = $RelayUrl }
if ($WorkstationId) { $env:WORKSTATION_ID = $WorkstationId }
if ($AgentToken) { $env:AGENT_TOKEN = $AgentToken }

# Read-Host without -AsSecureString echoes the token on screen, so it is read hidden and the
# BSTR copy is freed immediately (AUD-H07).
function Read-RequiredSecret([string]$Prompt) {
  $secure = Read-Host -Prompt $Prompt -AsSecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

if (-not $env:RELAY_URL) { $env:RELAY_URL = Read-Host "RELAY_URL (wss://...)" }
if (-not $env:WORKSTATION_ID) { $env:WORKSTATION_ID = Read-Host "WORKSTATION_ID" }
if (-not $env:AGENT_TOKEN) { $env:AGENT_TOKEN = Read-RequiredSecret "AGENT_TOKEN (input is hidden)" }

Write-Host ''
Write-Host "Starting the PC Agent in this terminal. Press Ctrl+C or close the window to stop it." -ForegroundColor Yellow
Write-Host "Nothing is installed as a background service or auto-start entry." -ForegroundColor DarkGray
Write-Host ''

# pc-agent\tsconfig.json extends ..\tsconfig.base.json, so that file marks the monorepo. Without
# it this is a copy on a user PC and the only runnable thing is the bundled artifact.
$bundle = Join-Path $agentRoot "dist\pc-agent.js"
$monorepoMarker = Join-Path (Split-Path -Parent $agentRoot) "tsconfig.base.json"
if ((Test-Path -LiteralPath $bundle) -and -not (Test-Path -LiteralPath $monorepoMarker)) {
  & bun $bundle
  exit $LASTEXITCODE
}

Push-Location $agentRoot
try {
  & bun run start
} finally {
  Pop-Location
}
