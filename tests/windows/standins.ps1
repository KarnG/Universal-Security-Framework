# Stands in for Windows, so that scripts/windows-evidence.ps1 can run on Linux. The shapes are those of Microsoft's documentation, the names are invented.
# Nothing here proves how a real Windows answers. Usage: pwsh -File standins.ps1 SCRIPT WHAT, where WHAT is `healthy`, `nobody` (no administrator) or `broken`.
param([string] $Script, [string] $What = 'healthy')
$global:What = $What
$env:COMPUTERNAME = 'FS1'; $env:SystemDrive = 'C:'; $env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
$env:SystemRoot = Join-Path (Split-Path $Script) 'Windows'      # holds a whoami.exe and a secedit.exe made by the test

function global:Row([hashtable] $Given) { [pscustomobject]$Given }
function global:Get-CimInstance {
    param([Parameter(Position = 0)] $ClassName, $Namespace, $Filter)
    if ($global:What -eq 'broken') { throw "Access to $ClassName was refused" }
    switch ($ClassName) {
        'Win32_OperatingSystem' { Row @{ Caption = 'Microsoft Windows Server 2022 Standard'; BuildNumber = '20348'; ProductType = [uint32]3; LastBootUpTime = [datetime]'2026-12-10T04:00:00' } }
        'Win32_ComputerSystem' { Row @{ Name = 'FS1'; DNSHostName = 'fs1'; Domain = 'corp.example'; PartOfDomain = $true } }
        'Win32_NetworkAdapterConfiguration' { Row @{ IPAddress = @('10.20.0.30', 'fe80::1') } }
        'Win32_UserAccount' {
            Row @{ Name = 'Administrator'; SID = 'S-1-5-21-1-2-3-500'; Disabled = $true; PasswordRequired = $true }
            Row @{ Name = 'Guest'; SID = 'S-1-5-21-1-2-3-501'; Disabled = $true; PasswordRequired = $false }
            Row @{ Name = 'fs-admin'; SID = 'S-1-5-21-1-2-3-1001'; Disabled = $false; PasswordRequired = $true }
        }
        'Win32_Group' {
            Row @{ Name = 'Administrators'; SID = 'S-1-5-32-544' }; Row @{ Name = 'Users'; SID = 'S-1-5-32-545' }; Row @{ Name = 'Backup Operators'; SID = 'S-1-5-32-551' }
            Row @{ Name = 'Remote Desktop Users'; SID = 'S-1-5-32-555' }
        }
        'Win32_DeviceGuard' { Row @{ SecurityServicesRunning = [uint32[]](1, 2) } }
        'Win32_Service' {
            Row @{ Name = 'Spooler'; StartName = 'LocalSystem'; StartMode = 'Auto'; State = 'Running'; PathName = 'C:\Windows\System32\spoolsv.exe' }
            Row @{ Name = 'InvoiceSync'; StartName = 'CORP\svc-invoice$'; StartMode = 'Auto'; State = 'Running'; PathName = '"C:\Program Files\Invoice Sync\sync.exe" --password Winter-2026 --db=hr' }
            Row @{ Name = 'Dash'; StartName = 'LocalSystem'; StartMode = 'Auto'; State = 'Running'; PathName = 'C:\Program Files\Acme - Sync\svc.exe -token abc123' }
            Row @{ Name = 'Dash2'; StartName = 'LocalSystem'; StartMode = 'Auto'; State = 'Running'; PathName = 'C:\Tools\old - 2\run -token abc123' }
            Row @{ Name = 'Odd'; StartName = 'LocalSystem'; StartMode = 'Manual'; State = 'Stopped'; PathName = 'C:\Tools\run -token abc123 second.exe' }
        }
        'Win32_EncryptableVolume' { Row @{ DriveLetter = 'C:'; VolumeType = [uint32]0; ProtectionStatus = [uint32]1 } }
        'Win32_ShadowCopy' { }
        default { throw "no stand-in for $ClassName" }
    }
}
function global:Get-HotFix {
    Row @{ HotFixID = 'KB5072033'; Description = 'Security Update'; InstalledOn = [datetime]'2026-12-10' }
    Row @{ HotFixID = 'KB5066139'; Description = 'Update'; InstalledOn = $null }
}
$global:Registry = @{
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' = @{ EditionID = 'ServerStandard'; UBR = 4529 }
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' = @{ LmCompatibilityLevel = 5; RunAsPPL = 1 }
    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' = @{ }
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' = @{ fDenyTSConnections = 0 }
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' = @{ UserAuthentication = 1 }
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' = @{ AutoAdminLogon = '0'; CachedLogonsCount = '4'; DefaultPassword = 'Winter-2026' }
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' = @{ BackupDirectory = 2 }
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' = @{ EnableScriptBlockLogging = 1 }
}
function global:Test-Path { param($LiteralPath, $PathType) if ($PathType -eq 'Leaf') { return $LiteralPath -in 'C:\Program Files\Acme - Sync\svc.exe', 'C:\Tools\old - 2\run.exe' }; if ($LiteralPath -like 'HKLM:*') { $global:Registry.ContainsKey($LiteralPath) -or $LiteralPath -like '*AdmPwd' } else { [IO.File]::Exists($LiteralPath) } }
function global:Get-Item {
    param($LiteralPath)
    if ($LiteralPath -like 'WSMan:*Basic') { return Row @{ Value = 'false' } }
    if ($LiteralPath -like 'WSMan:*AllowUnencrypted') { return Row @{ Value = 'false' } }
    if ($LiteralPath -like '*AdmPwd') { throw 'Requested registry access is not allowed.' }
    $key = Row @{ Values = $global:Registry[$LiteralPath] }
    $key | Add-Member ScriptMethod GetValueNames { @($this.Values.Keys) }
    $key | Add-Member ScriptMethod GetValue { param($Name) if ($Name -eq 'DefaultPassword') { throw 'the script opened a password' }; $this.Values[$Name] }
    $key
}
function global:New-Object {
    param([Parameter(Position = 0)] $TypeName, [Parameter(Position = 1)] $ArgumentList)
    switch -Wildcard ($TypeName) {
        '*NTAccount' {
            $sid = @{ 'Everyone' = 'S-1-1-0'; 'CORP\alpha' = 'S-1-5-21-7-8-9-3001'; 'BUILTIN\Administrators' = 'S-1-5-32-544' }[[string]$ArgumentList]
            $name = Row @{ Sid = $sid }
            $name | Add-Member ScriptMethod Translate { param($Type) if (-not $this.Sid) { throw 'Some or all identity references could not be translated.' }; Row @{ Value = $this.Sid } }
            $name
        }
        '*SecurityIdentifier' { Row @{ Value = [Text.Encoding]::ASCII.GetString([byte[]]$ArgumentList[0]) } }
        '*DirectoryEntry' {
            if ($ArgumentList -isnot [string]) { return $ArgumentList }
            $group = Row @{ Address = $ArgumentList }
            $group | Add-Member ScriptMethod Invoke {
                param($Verb)
                if ($this.Address -like '*/Remote Desktop Users,group') { throw 'The network path was not found.' }
                if ($this.Address -like '*/Administrators,group') {
                    foreach ($one in @(('WinNT://CORP/FS1/Administrator', 'S-1-5-21-1-2-3-500', 'User'), ('WinNT://CORP/FS1/fs-admin', 'S-1-5-21-1-2-3-1001', 'User'), ('WinNT://CORP/storage-admins', 'S-1-5-21-7-8-9-3100', 'Group'))) {
                        Row @{ Path = $one[0]; SchemaClassName = $one[2]; Properties = @{ objectSid = (Row @{ Value = [Text.Encoding]::ASCII.GetBytes($one[1]) }) } }
                    }
                }
            }
            $group
        }
        default { throw "no stand-in for $TypeName" }
    }
}
function global:Get-SmbShare {
    Row @{ Name = 'ADMIN$'; Path = 'C:\Windows'; Special = $true; ShareType = 'FileSystemDirectory' }
    Row @{ Name = 'IPC$'; Path = ''; Special = $true; ShareType = 'InterprocessCommunication' }
    Row @{ Name = 'alpha'; Path = 'D:\Projects\alpha'; Special = $false; ShareType = 'FileSystemDirectory' }
}
function global:Get-SmbShareAccess {
    param($Name)
    Row @{ Name = $Name; AccountName = 'CORP\alpha'; AccessControlType = 'Allow'; AccessRight = 'Change' }
    Row @{ Name = $Name; AccountName = 'BUILTIN\Administrators'; AccessControlType = 'Allow'; AccessRight = 'Full' }
}
function global:Get-Acl {
    param($LiteralPath)
    if ($LiteralPath -like '\\*') { throw 'the script opened a path on another computer' }
    if ($LiteralPath -like 'D:\*') { return Row @{ Sddl = 'O:BAG:DUD:PAI(A;OICI;0x1301bf;;;S-1-5-21-7-8-9-3001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' } }
    if ($LiteralPath -like '*(x86)*') { throw "Cannot find path '$LiteralPath' because it does not exist." }
    Row @{ Sddl = 'O:SYG:SYD:PAI(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)' }
}
function global:Get-SmbServerConfiguration { Row @{ EnableSMB1Protocol = $false; RequireSecuritySignature = $true; EncryptData = $false } }
function global:Get-SmbClientConfiguration { Row @{ RequireSecuritySignature = $true } }
function global:Get-Service { param($Name) Row @{ Name = $Name; Status = 'Running' } }
function global:Get-NetFirewallProfile { param($PolicyStore) 'Domain', 'Private', 'Public' | ForEach-Object { Row @{ Name = $_; Enabled = 'True'; DefaultInboundAction = 'Block' } } }
function global:Get-MpComputerStatus { Row @{ AMRunningMode = 'Normal'; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = [uint32]0 } }
function global:Get-ScheduledTask {
    Row @{ TaskPath = '\'; TaskName = 'Nightly copy'; State = 'Ready'; Principal = (Row @{ UserId = 'svc-copy$'; GroupId = $null; LogonType = 'Password'; RunLevel = 'Limited' })
        Actions = @((Row @{ Execute = '"D:\Jobs\copy.exe"'; Arguments = '-pw Winter-2026' }), (Row @{ Execute = '\\files\tools\sync.cmd'; Arguments = '' }), (Row @{ ClassId = '{0000}' })) }
}
function global:Get-NetTCPConnection { param($State) Row @{ LocalPort = [uint16]445; LocalAddress = '::'; OwningProcess = [uint32]4 } }
function global:Get-Process { Row @{ Id = 4; Name = 'System' } }

& $Script -Folder 'D:\HR'
