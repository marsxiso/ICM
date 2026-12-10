# ICM Render Postgres backup / restore helper for Windows PowerShell.
# Requires PostgreSQL 18 command-line tools (pg_dump.exe and pg_restore.exe).
# This script never stores database URLs or passwords on disk.

$ErrorActionPreference = 'Stop'

function Find-PgTool([string]$name) {
  $cmd = Get-Command $name -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $roots = @('C:\Program Files\PostgreSQL')
  foreach ($root in $roots) {
    if (Test-Path $root) {
      $found = Get-ChildItem $root -Directory | Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName "bin\$name.exe" } |
        Where-Object { Test-Path $_ } | Select-Object -First 1
      if ($found) { return $found }
    }
  }
  throw "$name.exe not found. Install PostgreSQL command-line tools and reopen PowerShell."
}

$mode = Read-Host 'Enter BACKUP or RESTORE'
if ($mode -notin @('BACKUP', 'RESTORE')) { throw 'Choose BACKUP or RESTORE.' }

if ($mode -eq 'BACKUP') {
  $pgDump = Find-PgTool 'pg_dump'
  $databaseUrl = Read-Host 'Paste Render External Database URL (input is visible only in this PowerShell window)'
  if ($databaseUrl -notmatch '^postgres(ql)?://') { throw 'The database URL does not look like a PostgreSQL connection URL.' }

  $backupDir = Join-Path $env:USERPROFILE 'MIC-Backups'
  New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $backupFile = Join-Path $backupDir "MIC-$stamp.dump"

  & $pgDump --format=custom --no-owner --no-acl --verbose --file=$backupFile $databaseUrl
  if ($LASTEXITCODE -ne 0) { Remove-Item $backupFile -ErrorAction SilentlyContinue; throw "pg_dump failed with exit code $LASTEXITCODE." }

  $hash = (Get-FileHash $backupFile -Algorithm SHA256).Hash
  @"
ICM database backup
Created: $(Get-Date -Format o)
File: $backupFile
SHA256: $hash
"@ | Set-Content -Encoding UTF8 "$backupFile.txt"

  Write-Host ''
  Write-Host 'BACKUP COMPLETE' -ForegroundColor Green
  Write-Host "File: $backupFile"
  Write-Host "SHA256: $hash"
  Write-Host 'Copy both files to another safe location (USB drive or cloud storage).'
}
else {
  $pgRestore = Find-PgTool 'pg_restore'
  $backupFile = Read-Host 'Enter full path to existing database backup file'
  if (-not (Test-Path $backupFile -PathType Leaf)) { throw 'Backup file not found.' }
  $databaseUrl = Read-Host 'Paste the NEW empty database External Database URL'
  if ($databaseUrl -notmatch '^postgres(ql)?://') { throw 'The database URL does not look like a PostgreSQL connection URL.' }

  Write-Host ''
  Write-Host 'WARNING: restore replaces matching schemas/objects in the TARGET database.'
  Write-Host 'Use a newly created EMPTY Render Postgres database. Do not use the old production database.'
  $confirm = Read-Host 'Type RESTORE to continue'
  if ($confirm -ne 'RESTORE') { throw 'Restore cancelled.' }

  & $pgRestore --verbose --exit-on-error --clean --if-exists --no-owner --no-acl --dbname=$databaseUrl $backupFile
  if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE. Keep the backup file and inspect the error." }

  Write-Host ''
  Write-Host 'RESTORE COMMAND COMPLETED.' -ForegroundColor Green
  Write-Host 'Check the ICM application and its records before changing or deleting any database.'
}
