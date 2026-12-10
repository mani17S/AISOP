"""
Database dumps default to a folder outside the repository and are git-ignored (security audit 2026-12-07, B-12/E-08).

Static checks only: the backup script is read as text and never executed; no Docker, no database.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "backup_postgres.ps1"


def _script() -> str:
    return SCRIPT.read_text(encoding="utf-8")


def test_the_default_backup_directory_is_outside_the_repository():
    text = _script()
    defaults = re.findall(r'\$BackupDir\s*=\s*"([^"]+)"', text)
    assert defaults == ["D:\\AISOP-Backups\\db_backups"], defaults
    assert 'Join-Path $RepoRoot "backups"' not in text


def test_a_backup_directory_inside_the_repository_is_warned_about():
    text = _script()
    assert "$backupFull.StartsWith($repoFull" in text and "Write-Warning" in text


def test_dumps_and_the_old_in_repo_folder_are_git_ignored():
    lines = {ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()}
    assert {"/backups/", "*.dump", "*.dump.*"} <= lines
