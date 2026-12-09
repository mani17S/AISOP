<#
.SYNOPSIS
  Verify the tamper-evident audit hash chain of the local demo database (ADR-025 step 2).

.DESCRIPTION
  Recomputes every chained row of case_audit_events and checks every external anchor recorded by scripts/anchor_audit_chain.ps1.
  Connects as the runtime role aisop_app (read access is enough), with the password file written by scripts/demo_up.ps1
  (never printed). Prints counts, the head and the first break; never audit payload contents.
  Exit code: 0 intact or empty, 2 broken, 1 error.
      pwsh -File D:\AISOP\scripts\verify_audit_chain.ps1 [-Json]
#>
param(
  [string]$Db = "aisop_demo",
  [string]$LogDir = "D:\AISOP-Backups\AISOP_Dev_Logs_20261120",
  [string]$AnchorFile = "D:\AISOP-Backups\audit_anchors\anchors.log",
  [switch]$Json,
  [string]$AppendAnchor = ""
)
$ErrorActionPreference = "Stop"
if (-not $LogDir.StartsWith("D:\") -or -not $AnchorFile.StartsWith("D:\")) { throw "Paths must be on D:" }
$root = "D:\AISOP"; $py = "$root\.venv\Scripts\python.exe"
$pw = (Get-Content "$LogDir\aisop_app_db_password_DO_NOT_COMMIT.txt" -Raw).Trim()
$env:DATABASE_URL = "postgresql+psycopg://aisop_app:$pw@127.0.0.1:5433/$Db"
$argv = @("$root\backend\scripts\verify_audit_chain.py", "--anchors", $AnchorFile)
if ($Json) { $argv += "--json" }
if ($AppendAnchor) { $argv += @("--append-anchor", $AppendAnchor) }
try { & $py @argv; $code = $LASTEXITCODE } finally { Remove-Item Env:\DATABASE_URL -ErrorAction SilentlyContinue }
exit $code
