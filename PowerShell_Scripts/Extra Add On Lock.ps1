#Requires -Version 5.1
<#
.SYNOPSIS
    Permanent Lockdown for TiWorker / LanguageComponentsInstaller / WaaSMedic WU Attempts
.DESCRIPTION
    Compatible with Windows11_System_Lockdown.ps1.
    1. Auto-elevates via UAC into a 64-bit PowerShell session and enables SeTakeOwnership/SeRestore privileges.
    2. Terminates active TiWorker, TrustedInstaller, and LanguageComponentsInstaller taskhostw processes.
    3. Blocks Windows Update internet/UUP capability lookups via Group Policy registry keys.
    4. Disables and SYSTEM-locks LanguageComponentsInstaller, WaaSMedic, UpdateOrchestrator, and WindowsUpdate tasks.
    5. Registers a SYSTEM startup guard to keep these tasks disabled on every boot.
#>

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "SilentlyContinue"

# ==============================================================================
# 0. ELEVATION & PRIVILEGE INITIALIZATION
# ==============================================================================
function Assert-Elevated64BitSession {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)

    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if (-not $PSCommandPath) {
            Write-Error "Save this script to a .ps1 file before running so it can auto-elevate."
            exit 1
        }

        $psExe = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
            Join-Path $env:WINDIR "Sysnative\WindowsPowerShell\v1.0\powershell.exe"
        } else {
            Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe"
        }

        try {
            $argsList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"")
            $proc = Start-Process -FilePath $psExe -ArgumentList $argsList -Verb RunAs -Wait -PassThru
            exit $proc.ExitCode
        } catch {
            Write-Error "Elevation failed or was cancelled. $($_.Exception.Message)"
            exit 1
        }
    }
}

function Enable-Win32Privileges {
    $csCode = @"
using System;
using System.Runtime.InteropServices;

public class PrivilegeHelper {
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    internal static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    internal static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    internal static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);

    [DllImport("advapi32.dll", SetLastError = true)]
    internal static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct TokPriv1Luid {
        public int Count;
        public long Luid;
        public int Attr;
    }

    public static void Enable(string privilege) {
        IntPtr htok = IntPtr.Zero;
        if (OpenProcessToken(GetCurrentProcess(), 0x00000028, ref htok)) {
            TokPriv1Luid tp = new TokPriv1Luid { Count = 1, Luid = 0, Attr = 0x00000002 };
            if (LookupPrivilegeValue(null, privilege, ref tp.Luid)) {
                AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
        }
    }
}
"@
    if (-not ([System.Management.Automation.PSTypeName]'PrivilegeHelper').Type) {
        Add-Type -TypeDefinition $csCode -ErrorAction SilentlyContinue
    }
    [PrivilegeHelper]::Enable("SeTakeOwnershipPrivilege")
    [PrivilegeHelper]::Enable("SeRestorePrivilege")
    [PrivilegeHelper]::Enable("SeSecurityPrivilege")
    [PrivilegeHelper]::Enable("SeBackupPrivilege")
}

# ==============================================================================
# HELPER FUNCTIONS (Matching Windows11_System_Lockdown.ps1)
# ==============================================================================
function Set-RegistryDword {
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [int]$Value
    )
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type DWord -Force
}

function Seize-AndLockRegistryTree {
    param(
        [Parameter(Mandatory)] [string]$SubKeyPath,
        [switch]$ApplySystemDeny
    )
    $adminSid  = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-18")

    $allSubKeys = @($SubKeyPath)
    try {
        $base = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($SubKeyPath)
        if ($base) {
            foreach ($child in $base.GetSubKeyNames()) {
                $allSubKeys += "$SubKeyPath\$child"
            }
            $base.Close()
        }
    } catch {}

    foreach ($currentKey in $allSubKeys) {
        try {
            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                $currentKey,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                [System.Security.AccessControl.RegistryRights]::TakeOwnership
            )
            if ($key) {
                $acl = $key.GetAccessControl()
                $acl.SetOwner($adminSid)
                $key.SetAccessControl($acl)
                $key.Close()
            }

            $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                $currentKey,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                [System.Security.AccessControl.RegistryRights]::ChangePermissions
            )
            if ($key) {
                $acl = $key.GetAccessControl()
                $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
                    Where-Object { $_.AccessControlType -eq "Deny" } |
                    ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }

                $allowAdmin = [System.Security.AccessControl.RegistryAccessRule]::new(
                    $adminSid, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow"
                )
                $acl.AddAccessRule($allowAdmin)

                if ($ApplySystemDeny) {
                    $denySystem = [System.Security.AccessControl.RegistryAccessRule]::new(
                        $systemSid, "SetValue,CreateSubKey,Delete", "ContainerInherit,ObjectInherit", "None", "Deny"
                    )
                    $acl.AddAccessRule($denySystem)
                }

                $key.SetAccessControl($acl)
                $key.Close()
            }
        } catch {}
    }
}

function Disable-ProtectedTask {
    param(
        [Parameter(Mandatory)] [string]$TaskPath,
        [Parameter(Mandatory)] [string]$TaskName
    )
    $fullTask     = "$TaskPath$TaskName"
    $relativePath = $fullTask.TrimStart('\')
    $taskXmlFile  = Join-Path "$env:SystemRoot\System32\Tasks" $relativePath
    $taskRegKey   = "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\$relativePath"

    if (Test-Path -LiteralPath $taskXmlFile) {
        & takeown.exe /F $taskXmlFile /A | Out-Null
        & icacls.exe $taskXmlFile /grant "*S-1-5-32-544:F" | Out-Null
    }

    Seize-AndLockRegistryTree -SubKeyPath $taskRegKey
    & schtasks.exe /Change /TN $fullTask /DISABLE 2>&1 | Out-Null
    Disable-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
    Seize-AndLockRegistryTree -SubKeyPath $taskRegKey -ApplySystemDeny
}

# ==============================================================================
# MAIN EXECUTION
# ==============================================================================
Assert-Elevated64BitSession
Enable-Win32Privileges

# 1. STOP CURRENTLY RUNNING CULPRIT PROCESSES
Write-Host "`n=== 1. Stopping Active Capability / Servicing / Update Processes ===" -ForegroundColor Cyan

# Stop taskhostw hosting LanguageComponentsInstaller (CommandLine: taskhostw.exe Install ...)
Get-CimInstance Win32_Process -Filter "Name='taskhostw.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Install*" } |
    ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "  [OK] Killed LanguageComponentsInstaller taskhostw (PID $($_.ProcessId))" -ForegroundColor Green
    }

foreach ($procName in @("TiWorker", "TrustedInstaller")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
        Write-Host "  [OK] Stopped $procName (PID $($_.Id))" -ForegroundColor Green
    }
}

# 2. BLOCK CBS / UUP / CAPABILITY ACCESS TO WINDOWS UPDATE INTERNET LOCATIONS
Write-Host "`n=== 2. Applying UUP & Capability Windows Update Policy Blocks ===" -ForegroundColor Cyan
$wuPolicy = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
Set-RegistryDword -Path $wuPolicy -Name "DisableWindowsUpdateAccess" -Value 1
Set-RegistryDword -Path $wuPolicy -Name "DoNotConnectToWindowsUpdateInternetLocations" -Value 1
Write-Host "  [OK] Blocked Windows Update internet/UUP locations via Group Policy." -ForegroundColor Green

# 3. DISABLE & LOCK PROTECTED SCHEDULED TASKS (WITH TRAILING BACKSLASHES)
Write-Host "`n=== 3. Disabling & Locking Update, WaaSMedic & LanguageInstaller Tasks ===" -ForegroundColor Cyan
$targetTaskPaths = @(
    "\Microsoft\Windows\LanguageComponentsInstaller\",
    "\Microsoft\Windows\WaaSMedic\",
    "\Microsoft\Windows\UpdateOrchestrator\",
    "\Microsoft\Windows\WindowsUpdate\"
)

foreach ($path in $targetTaskPaths) {
    $tasks = Get-ScheduledTask -TaskPath $path -ErrorAction SilentlyContinue
    foreach ($task in $tasks) {
        if ($task.State -eq "Running") {
            Stop-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction SilentlyContinue
        }
        Disable-ProtectedTask -TaskPath $task.TaskPath -TaskName $task.TaskName

        $check = Get-ScheduledTask -TaskPath $task.TaskPath -TaskName $task.TaskName -ErrorAction SilentlyContinue
        if ($check -and $check.State -eq "Disabled") {
            Write-Host "  [OK] Disabled & locked task: $($task.TaskPath)$($task.TaskName)" -ForegroundColor Green
        } elseif ($check) {
            Write-Warning "  [!] Task remains $($check.State): $($task.TaskPath)$($task.TaskName)"
        }
    }
}

# 4. BOOT-TIME TASK WATCHDOG (RE-ENFORCES DISABLED STATE AT EVERY STARTUP)
Write-Host "`n=== 4. Registering Boot-Time Task Lockdown Guard ===" -ForegroundColor Cyan
$guardCmd = @(
    'schtasks /Change /TN "\Microsoft\Windows\LanguageComponentsInstaller\Installation" /DISABLE',
    'schtasks /Change /TN "\Microsoft\Windows\LanguageComponentsInstaller\ReconcileLanguageResources" /DISABLE',
    'schtasks /Change /TN "\Microsoft\Windows\WaaSMedic\PerformRemediation" /DISABLE'
) -join ' & '

$action    = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c $guardCmd"
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
Register-ScheduledTask -TaskName "WU_Lockdown_Guard_Tasks" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "  [OK] Registered SYSTEM startup guard task: WU_Lockdown_Guard_Tasks" -ForegroundColor Green

# 5. AUDIT
Write-Host "`n=== 5. Verification Audit ===" -ForegroundColor Cyan
$remaining = foreach ($path in $targetTaskPaths) {
    Get-ScheduledTask -TaskPath $path -ErrorAction SilentlyContinue | Where-Object { $_.State -ne "Disabled" }
}
if ($remaining) {
    Write-Warning "  [!] $(@($remaining).Count) task(s) remain non-disabled:"
    $remaining | ForEach-Object { Write-Warning "      $($_.TaskPath)$($_.TaskName) ($($_.State))" }
} else {
    Write-Host "  [OK] All LanguageComponentsInstaller, WaaSMedic, UpdateOrchestrator, and WindowsUpdate tasks are Disabled." -ForegroundColor Green
}