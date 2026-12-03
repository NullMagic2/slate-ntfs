# Module: tests.windows.compaction
# Purpose: Validate live-file content and NTFS consistency after interrupted compaction.
# Created: 2026-12-03
# Architecture: guest_agent.py attaches a private recovered image identified by serial.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WitnessCount = 36
$ExpectedHash = 'E123319CBD5781935CAB45E09DB844ADF75ABB2F27CAF55018DF82EE6ABB78D9'
$DiscoveryAttempts = 20
$DiscoveryDelayMs = 500
$disk = @()
for ($attempt = 0; $attempt -lt $DiscoveryAttempts; $attempt++) {
    $disk = @(Get-Disk | Where-Object { $_.SerialNumber.Trim() -eq '__SLATE_SERIAL__' })
    if ($disk.Count -eq 1) {
        break
    }
    Start-Sleep -Milliseconds $DiscoveryDelayMs
}
if ($disk.Count -ne 1 -or $disk[0].IsBoot -or $disk[0].IsSystem) {
    throw 'Unexpected fixture disk'
}
if ($disk[0].IsOffline) {
    Set-Disk -Number $disk[0].Number -IsOffline $false
}
$partitions = @(Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.Type -ne 'Reserved' })
if ($partitions.Count -ne 1) {
    throw 'Expected one fixture partition'
}
$partition = $partitions[0]
if (!$partition.DriveLetter) {
    $partition | Add-PartitionAccessPath -AssignDriveLetter
    $partition = Get-Partition -DiskNumber $disk[0].Number | Where-Object { $_.DriveLetter }
}
$root = "$($partition.DriveLetter):"
$files = @(Get-ChildItem -LiteralPath "$root\" -Filter 'tail-witness-*.bin')
if ($files.Count -ne $WitnessCount) {
    throw "Witness count $($files.Count)"
}
foreach ($file in $files) {
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw "Wrong content: $($file.Name)"
    }
}
& chkdsk.exe $root
if ($LASTEXITCODE -ne 0) {
    throw "CHKDSK exit $LASTEXITCODE"
}
'COMPACTION_WINDOWS_PASS'
