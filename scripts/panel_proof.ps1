<#
.SYNOPSIS
  Live panel proofs against the running local AISOP deployment (thin wrapper around scripts\panel_proof.py).

.DESCRIPTION
  Each proof prints one line: [PASS|FAIL|SKIP] <ID> <claim> - <observed evidence>, then a summary. Exit code 1 if any proof failed.
  Loopback only; synthetic data with a per-run marker; demo keys are read from the owner's local access file and never shown.
  Examples:
    pwsh -File D:\AISOP\scripts\panel_proof.ps1                 # all proofs
    pwsh -File D:\AISOP\scripts\panel_proof.ps1 -List           # list proof ids
    pwsh -File D:\AISOP\scripts\panel_proof.ps1 -Only P06,P11   # selected proofs
    pwsh -File D:\AISOP\scripts\panel_proof.ps1 -Base http://127.0.0.1:8010/api/v1
#>
param([string[]]$Only = @(), [switch]$List, [string]$Base = "")
$py = "D:\AISOP\.venv\Scripts\python.exe"
$script = "D:\AISOP\scripts\panel_proof.py"
$argv = @($script)
if ($List) { $argv += "--list" }
foreach ($id in $Only) { foreach ($part in ($id -split ",")) { if ($part.Trim()) { $argv += @("--only", $part.Trim()) } } }
if ($Base) { $argv += @("--base", $Base) }
Push-Location "D:\AISOP"
try { & $py @argv; $code = $LASTEXITCODE } finally { Pop-Location }
exit $code
