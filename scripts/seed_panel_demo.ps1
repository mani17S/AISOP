<#
.SYNOPSIS
  Seed the two panel demo cases (Demo 1A one submitter -> LIMITED SAME_SUBMITTER_ONLY; Demo 1B independent sources -> SUFFICIENT)
  on the running local AISOP deployment. Thin wrapper around scripts\seed_panel_demo.py. Creates exactly 2 cases.
.EXAMPLE
  pwsh -File D:\AISOP\scripts\seed_panel_demo.ps1 -Label panel
#>
param([string]$Label = "", [string]$Base = "", [double]$MaxWaitMinutes = 60)
$argv = @("D:\AISOP\scripts\seed_panel_demo.py", "--max-wait-minutes", "$MaxWaitMinutes")
if ($Label) { $argv += @("--label", $Label) }
if ($Base) { $argv += @("--base", $Base) }
Push-Location "D:\AISOP"
try { & "D:\AISOP\.venv\Scripts\python.exe" @argv; $code = $LASTEXITCODE } finally { Pop-Location }
exit $code
