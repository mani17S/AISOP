<#
.SYNOPSIS
  One-command LOCAL deployment of AISOP: zero billing, nothing leaves the machine.

.DESCRIPTION
  Brings up, in order, using the existing scripts:
    1. the database container, Ollama with the local models, the backend under its supervisor and the frontend dev server
       (scripts\demo_check.ps1 -Start; with -Restart the backend is stopped first so it loads the current code);
    2. a production build of the frontend (npm run build -> frontend\dist);
    3. the HTTPS reverse proxy on 127.0.0.1 (scripts\proxy_up.ps1: nginx, read-only, self-signed localhost certificate on D:)
       serving the built frontend and proxying /api to the backend;
    4. checks: every item of demo_check, the HTTPS front page, the HTTPS API health, and that the AI provider is the LOCAL Ollama
       model (loopback). Exit code 1 if anything fails.
  Everything binds to 127.0.0.1. No cloud service, no account, no billing. Run from any directory:
      pwsh -File D:\AISOP\scripts\deploy_local.ps1 [-Restart] [-SkipBuild]
  Stop: pwsh -File D:\AISOP\scripts\demo_check.ps1 -Stop ; pwsh -File D:\AISOP\scripts\proxy_up.ps1 -Down
#>
param([switch]$Restart, [switch]$SkipBuild, [int]$HttpsPort = 8443, [int]$Port = 8010)
$ErrorActionPreference = "Stop"
$root = "D:\AISOP"
$fail = 0
function Step($t) { "`n== $t" }
function Item($name, $ok, $detail = "") { if ($ok) { "OK    $name $detail" } else { $script:fail++; "FAIL  $name $detail" } }

Step "1. database, local models, backend, frontend"
if ($Restart) { & "$root\scripts\demo_check.ps1" -Stop | Out-Null }
$check = & "$root\scripts\demo_check.ps1" -Start 2>&1
$check | ForEach-Object { "$_" }
if (-not ($check | Select-String "All checks OK")) { $fail++ }

if (-not $SkipBuild) {
  Step "2. production build of the frontend"
  Push-Location "$root\frontend"
  try { $out = npm run build 2>&1; $ok = $LASTEXITCODE -eq 0; Item "frontend build" $ok ($out | Select-Object -Last 1) } finally { Pop-Location }
}

Step "3. HTTPS reverse proxy on 127.0.0.1:$HttpsPort"
$running = (docker inspect aisop-proxy --format '{{.State.Running}}' 2>$null) -eq 'true'
if (-not $running) { & "$root\scripts\proxy_up.ps1" -Port $HttpsPort } else { "proxy already running (serves frontend\dist read-only, so the new build is live)" }

Step "4. checks"
function Code($url) { try { (Invoke-WebRequest $url -UseBasicParsing -SkipHttpErrorCheck -SkipCertificateCheck -TimeoutSec 10).StatusCode } catch { 0 } }
Item "https front page" ((Code "https://127.0.0.1:$HttpsPort/") -eq 200) "https://127.0.0.1:$HttpsPort/"
Item "https API health" ((Code "https://127.0.0.1:$HttpsPort/api/v1/health") -eq 200)
try {
  $ready = Invoke-RestMethod "http://127.0.0.1:$Port/api/v1/health/ready" -TimeoutSec 20
  $llm = $ready.checks.llm_provider
  Item "AI provider is a local model" ($null -ne $llm -and $llm.status -eq "healthy" -and $llm.provider -eq "ollama") "provider=$($llm.provider) model=$($llm.model) (Ollama on 127.0.0.1:11434; the backend refuses a non-loopback Ollama URL unless explicitly allowed)"
} catch { Item "backend readiness" $false "not reachable" }
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @($Port, $HttpsPort, 3010, 5433, 11434) }
$exposed = $listen | Where-Object { $_.LocalAddress -notin @("127.0.0.1", "::1") }
Item "services bound to loopback only" (-not $exposed) (($exposed | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ", ")

"`n" + $(if ($fail) { "DEPLOYMENT HAS $fail FAILURE(S)" } else { "AISOP is deployed locally: https://127.0.0.1:$HttpsPort/ (self-signed certificate: D:\AISOP-Local\tls\local.crt). Zero billing; local model; nothing leaves the machine." })
if ($fail) { exit 1 }
