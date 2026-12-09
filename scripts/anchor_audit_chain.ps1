<#
.SYNOPSIS
  Record an external anchor of the audit hash chain (ADR-025 step 2, option (e)).

.DESCRIPTION
  Verifies the chain (and every earlier anchor) first; only if it is intact, appends one line
      <UTC time> seq=<head seq> hash=<head hash> chained=<n> pre_chain=<n>
  to an append-only text log OUTSIDE the repository (default D:\AISOP-Backups\audit_anchors\anchors.log). A later verification
  checks each recorded (seq, hash) still matches, so a history rewritten by the database owner (who can disable triggers) is
  detected up to the last anchor. Copy the log somewhere the database host cannot rewrite (printout, removable media) for the
  anchor to resist a host attacker. Nothing is appended when the chain is broken (exit code 2).
      pwsh -File D:\AISOP\scripts\anchor_audit_chain.ps1
#>
param(
  [string]$Db = "aisop_demo",
  [string]$AnchorFile = "D:\AISOP-Backups\audit_anchors\anchors.log"
)
$ErrorActionPreference = "Stop"
if (-not $AnchorFile.StartsWith("D:\")) { throw "AnchorFile must be on D:" }
if ($AnchorFile.StartsWith("D:\AISOP\", [StringComparison]::OrdinalIgnoreCase)) { throw "The anchor log must be outside the repository" }
New-Item -ItemType Directory -Force -Path (Split-Path $AnchorFile) | Out-Null
& pwsh -NoProfile -File "D:\AISOP\scripts\verify_audit_chain.ps1" -Db $Db -AnchorFile $AnchorFile -AppendAnchor $AnchorFile
exit $LASTEXITCODE
