# Module: tests.windows.writing_access
# Purpose: Judge inherited access, WSL mode metadata and file contents natively.
# Created: 2026-12-03
# Architecture: guest_agent.py attaches a private fixture; this judge uses
# Windows file access, security descriptors, EA queries and CHKDSK.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class SlateAccess
{
    const int EaNameLengthOffset = 5;
    const int EaValueLengthOffset = 6;
    const int EaHeaderBytes = 8;
    const int EaBufferBytes = 65536;
    const uint TokenAll = 0xF01FF;
    const uint DisablePrivileges = 1;
    const uint ShareAll = 7;
    const uint OpenExisting = 3;
    const uint ReadEa = 8;

    [StructLayout(LayoutKind.Sequential)]
    struct IoStatus
    {
        public IntPtr Status;
        public UIntPtr Information;
    }

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool CreateRestrictedToken(IntPtr token, uint flags, uint count,
        IntPtr groups, uint pcount, IntPtr privileges, uint rcount,
        IntPtr restricted, out IntPtr result);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool ImpersonateLoggedOnUser(IntPtr token);
    [DllImport("advapi32.dll")]
    static extern bool RevertToSelf();
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("ntdll.dll")]
    static extern uint NtQueryEaFile(SafeFileHandle file, out IoStatus status,
        byte[] buffer, uint length, bool single, IntPtr list, uint listLength,
        IntPtr index, bool restart);

    public static int Check(string path, uint rights)
    {
        IntPtr token, restricted;
        if (!OpenProcessToken(GetCurrentProcess(), TokenAll, out token))
        {
            throw new Win32Exception();
        }
        try
        {
            if (!CreateRestrictedToken(token, DisablePrivileges, 0, IntPtr.Zero,
                0, IntPtr.Zero, 0, IntPtr.Zero, out restricted))
            {
                throw new Win32Exception();
            }
            try
            {
                if (!ImpersonateLoggedOnUser(restricted))
                {
                    throw new Win32Exception();
                }
                try
                {
                    using (var file = CreateFile(path, rights, ShareAll, IntPtr.Zero,
                        OpenExisting, 0, IntPtr.Zero))
                    {
                        return file.IsInvalid ? Marshal.GetLastWin32Error() : 0;
                    }
                }
                finally
                {
                    RevertToSelf();
                }
            }
            finally
            {
                CloseHandle(restricted);
            }
        }
        finally
        {
            CloseHandle(token);
        }
    }

    public static Dictionary<string, string> Eas(string path)
    {
        using (var file = CreateFile(path, ReadEa, ShareAll, IntPtr.Zero,
            OpenExisting, 0, IntPtr.Zero))
        {
            if (file.IsInvalid)
            {
                throw new Win32Exception();
            }
            byte[] bytes = new byte[EaBufferBytes];
            IoStatus info;
            uint status = NtQueryEaFile(file, out info, bytes, (uint)bytes.Length,
                false, IntPtr.Zero, 0, IntPtr.Zero, true);
            if (status != 0)
            {
                throw new Exception("NtQueryEaFile " + status.ToString("X8"));
            }
            var result = new Dictionary<string, string>();
            int offset = 0;
            while (true)
            {
                uint next = BitConverter.ToUInt32(bytes, offset);
                int names = bytes[offset + EaNameLengthOffset];
                int length = BitConverter.ToUInt16(bytes, offset + EaValueLengthOffset);
                string name = System.Text.Encoding.ASCII.GetString(bytes, offset + EaHeaderBytes, names);
                byte[] value = new byte[length];
                Array.Copy(bytes, offset + EaHeaderBytes + names + 1, value, 0, length);
                result.Add(name, Convert.ToBase64String(value));
                if (next == 0)
                {
                    break;
                }
                offset += (int)next;
            }
            return result;
        }
    }
}
'@
$ReadData = 1
$WriteData = 2
$AccessDenied = 5
$UnixRegularFile = 0x8000
$OwnerReadWriteGroupRead = 0x1A0
$ExpectedOwner = 'S-1-5-21-7-8-9-1000'
$ExpectedGroup = 'S-1-5-21-7-8-9-513'
$disk = @(Get-Disk | Where-Object { $_.SerialNumber.Trim() -eq '__SLATE_SERIAL__' })
if ($disk.Count -ne 1 -or $disk[0].IsSystem -or $disk[0].IsBoot) {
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
$root = "$($partition.DriveLetter):\"
$results = @()
$expectedHashes = @{
    'allow\inherited.bin' = 'EEE37C3E5C10E16E3559E1F41802095172CF518CD8AFEC8DD4FD881D5CE50C91'
    'deny-write\inherited.bin' = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855'
    'posix.bin' = '288A9F09FB031AC389C40AB4F9C8729B8002708A5360CD4639FBAFB3E145A2AF'
}
foreach ($relative in $expectedHashes.Keys) {
    $path = $root + $relative
    $acl = Get-Acl -LiteralPath $path
    $read = [SlateAccess]::Check($path, $ReadData)
    $write = [SlateAccess]::Check($path, $WriteData)
    $inherited = @($acl.Access | Where-Object { $_.IsInherited }).Count
    if ($read -ne 0) {
        throw "Read denied for $relative"
    }
    if ($relative -eq 'deny-write\inherited.bin') {
        if ($write -ne $AccessDenied) {
            throw "Expected access-denied write control, got $write"
        }
    } elseif ($write -ne 0) {
        throw "Unexpected write denial $relative $write"
    }
    if ($inherited -lt 1) {
        throw "No inherited rules for $relative"
    }
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    if ($hash -ne $expectedHashes[$relative]) {
        throw "Wrong content $relative"
    }
    if ($relative -eq 'posix.bin') {
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $group = $acl.GetGroup([Security.Principal.SecurityIdentifier]).Value
        if ($owner -ne $ExpectedOwner -or $group -ne $ExpectedGroup) {
            throw 'Wrong mapped owner or group'
        }
    }
    $results += @{
        path = $relative
        read = $read
        write = $write
        inherited_rules = $inherited
        sha256 = $hash
        sddl = $acl.Sddl
    }
}
$eas = [SlateAccess]::Eas($root + 'posix.bin')
$mode = [BitConverter]::ToUInt32([Convert]::FromBase64String($eas['$LXMOD']), 0)
if ($mode -ne ($UnixRegularFile -bor $OwnerReadWriteGroupRead)) {
    throw 'Wrong Linux mode EA'
}
$custom = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($eas['user.slate_validation']))
if ($custom -ne 'retained extended attribute') {
    throw 'Wrong custom EA'
}
'EA_RESULT=' + ($eas | ConvertTo-Json -Compress)
'ACCESS_RESULT=' + ($results | ConvertTo-Json -Depth 5 -Compress)
& chkdsk.exe "$($partition.DriveLetter):"
if ($LASTEXITCODE -ne 0) {
    throw "CHKDSK exit $LASTEXITCODE"
}
'WINDOWS_ACCESS_PASS'
