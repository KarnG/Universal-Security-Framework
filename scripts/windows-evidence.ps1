#Requires -Version 5.1
<#
What this is: questions to this one Windows computer, for a security review with usvaf. Read it, open PowerShell as administrator, run
it there, and send back the file. The names after -Folder are the folders with the important data.

    Unblock-File .\windows-evidence.ps1
    Set-ExecutionPolicy -Scope Process RemoteSigned
    .\windows-evidence.ps1 -Folder 'D:\Projects\alpha', 'D:\HR'

What it reads: the build and the updates; accounts and groups of this computer and who is in them; shares and who may open them; who may open the
shared folders, the system's folders, the folders after -Folder and the programs of services and tasks; settings of SMB, NTLM, LDAP, LSA, remote
desktop, WinRM, LAPS and PowerShell logging; firewall, Defender, BitLocker, shadow copies; services, tasks and listening ports; user rights.

What it never reads: passwords, hashes, keys, tokens, the content of files, the arguments of programs. Where Windows would sign in by itself with a
stored password, it looks whether a value of that name is there and does not open it. BitLocker: on or off, no recovery key.

What it changes: nothing. No network, no download, no module is installed. It writes one file next to itself: usvaf-COMPUTER.json. Windows gives out
user rights only as a file, so secedit.exe writes one with a random name into your temporary folder. This script reads and deletes it at once.

Without administrator rights some answers are missing. The end of the run and the file say which.
#>
param([string[]] $Folder = @())
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$Same = [Globalization.CultureInfo]::InvariantCulture
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { throw 'This is the 32-bit PowerShell, which sees other settings than Windows itself. Open the ordinary one.' }
$System32 = Join-Path $env:SystemRoot 'System32'
$Answers = [ordered]@{}
# 12288 and 16384 are the marks of a window that was opened as administrator, and of the system itself
$Elevated = "$(& (Join-Path $System32 'whoami.exe') /groups)" -match 'S-1-16-(12288|16384)'

# One question. If anything in it fails, the whole answer counts as missing, with the reason. It never looks like an empty list.
function Answer([string] $Name, [switch] $Admin, [scriptblock] $Read) {
    try {
        if ($Admin -and -not $Elevated) { throw 'needs administrator rights' }
        $rows = @(& $Read)
        $Answers[$Name] = [ordered]@{ out = [string](ConvertTo-Json -InputObject $rows -Depth 5 -Compress); code = 0 }
    } catch { $Answers[$Name] = [ordered]@{ out = ''; code = 1; why = Reason $_ } }
}

function Reason($Problem) { $text = [string]$Problem.Exception.Message; $text.Substring(0, [Math]::Min(150, $text.Length)) }

# A list that cannot be empty on a working Windows
function Some($Rows, [string] $What) { if (-not @($Rows)) { throw "Windows named no $What" }; $Rows }

function Is-DomainController { (Get-CimInstance Win32_OperatingSystem).ProductType -eq 2 }

# A value that is not there is an answer: Windows then uses its default. A key that cannot be opened is no answer.
function Read-Value([string] $Key, [string] $Name, [switch] $OnlyWhetherThere) {
    try {
        if (-not (Test-Path -LiteralPath $Key)) { return @{ present = $false } }
        $item = Get-Item -LiteralPath $Key
        if ($item.GetValueNames() -notcontains $Name) { return @{ present = $false } }
        if ($OnlyWhetherThere) { return @{ present = $true } }
        @{ present = $true; value = $item.GetValue($Name) }
    } catch { @{ failed = Reason $_ } }
}

function Sid-Of([string] $Name) {
    try { (New-Object System.Security.Principal.NTAccount $Name).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $null }
}

# Only the program, never what stands behind it, because passwords stand there. Not sure where the program ends: no path at all.
function Program-Of([string] $Line) {
    $text = [Environment]::ExpandEnvironmentVariables($Line).Trim()
    if ($text -match '^"([^"]+)"') { return @{ path = $Matches[1]; quoted = $true } }
    if ($text -match '^([^"]+?\.exe)(\s|$)' -and $Matches[1] -notmatch '\s[-/]|=') { return @{ path = $Matches[1]; quoted = $false } }
    if ($text -match '^\S+$') { return @{ path = $text; quoted = $false } }
    # Windows itself tries the line up to each space until a file is there. So does this, and it writes down only the name of a file that exists
    if ($text -notmatch '^[\\/]{2}|"') {
        for ($at = $text.IndexOf(' '); $at -gt 0; $at = if ($at -lt $text.Length) { $text.IndexOf(' ', $at + 1) } else { -1 }) {
            foreach ($try in $text.Substring(0, $at), ($text.Substring(0, $at) + '.exe')) { if (Is-File $try) { return @{ path = $try; quoted = $false } } }
        }
        foreach ($try in $text, ($text + '.exe')) { if (Is-File $try) { return @{ path = $try; quoted = $false } } }
    }
    @{ path = $null; quoted = $null }
}

function Is-File([string] $Path) { try { Test-Path -LiteralPath $Path -PathType Leaf } catch { $false } }

# A path on another computer is not opened, because this script stays on this one
function Rights-Of([string] $Path) {
    if ($Path -match '^[\\/]{2}|^\\\?\?') { return @{ failed = 'it lies on another computer' } }
    try { @{ sddl = [string](Get-Acl -LiteralPath $Path).Sddl } } catch { @{ failed = Reason $_ } }
}

Answer 'system' {
    $os = Get-CimInstance Win32_OperatingSystem
    $computer = Get-CimInstance Win32_ComputerSystem
    $version = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cards = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')
    [ordered]@{
        name = $computer.Name; dns_name = $computer.DNSHostName; domain = $computer.Domain; joined = [bool]$computer.PartOfDomain
        title = $os.Caption; edition = [string]$version.GetValue('EditionID'); build = [int]$os.BuildNumber; revision = [int]$version.GetValue('UBR')
        role = switch ([int]$os.ProductType) { 1 { 'client' } 2 { 'domain controller' } 3 { 'server' } }
        started = $os.LastBootUpTime.ToString('yyyy-MM-dd', $Same); on = [DateTime]::UtcNow.ToString('yyyy-MM-dd', $Same)
        addresses = @($cards | ForEach-Object { $_.IPAddress }); elevated = $Elevated
    }
}

Answer 'updates' {
    Some (Get-HotFix) 'update' | ForEach-Object {
        [ordered]@{ id = $_.HotFixID; kind = $_.Description; on = if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd', $Same) } else { $null } }
    }
}

Answer 'settings' {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; $ntds = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    $desktop = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'; $desktopPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $logon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; $windows = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
    [ordered]@{
        ntlm_level = Read-Value $lsa 'LmCompatibilityLevel'
        lsa_protected = Read-Value $lsa 'RunAsPPL'
        wdigest = Read-Value 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        ldap_signing = Read-Value $ntds 'LDAPServerIntegrity'
        ldap_signing_2025 = Read-Value $ntds 'LDAPServerEnforceIntegrity'
        ldap_binding = Read-Value $ntds 'LdapEnforceChannelBinding'
        desktop_off = Read-Value $desktop 'fDenyTSConnections'
        desktop_off_policy = Read-Value $desktopPolicy 'fDenyTSConnections'
        desktop_nla = Read-Value "$desktop\WinStations\RDP-Tcp" 'UserAuthentication'
        desktop_nla_policy = Read-Value $desktopPolicy 'UserAuthentication'
        auto_logon = Read-Value $logon 'AutoAdminLogon'
        auto_logon_password = Read-Value $logon 'DefaultPassword' -OnlyWhetherThere
        cached_logons = Read-Value $logon 'CachedLogonsCount'
        laps_csp = Read-Value 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
        laps_policy = Read-Value "$windows\Policies\LAPS" 'BackupDirectory'
        laps_local = Read-Value "$windows\LAPS\Config" 'BackupDirectory'
        laps_old = Read-Value 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
        script_logging = Read-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    }
}

# A domain controller has no accounts of its own. Its accounts are those of the domain, and the directory is asked for them.
Answer 'accounts' {
    if (Is-DomainController) { return }
    Some (Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True') 'account' | ForEach-Object {
        [ordered]@{ name = $_.Name; sid = $_.SID; disabled = [bool]$_.Disabled; needs_password = [bool]$_.PasswordRequired }
    }
}

function Own-Groups {
    $all = Get-CimInstance Win32_Group -Filter 'LocalAccount=True'
    if (Is-DomainController) { $all = $all | Where-Object { $_.SID -like 'S-1-5-32-*' } }
    Some $all 'group'
}

Answer 'groups' { Own-Groups | ForEach-Object { [ordered]@{ name = $_.Name; sid = $_.SID } } }

Answer 'members' {
    foreach ($group in @(Own-Groups)) {
        $here = @{ group = $group.Name; group_sid = $group.SID }
        try {
            $entry = New-Object System.DirectoryServices.DirectoryEntry "WinNT://$env:COMPUTERNAME/$($group.Name),group"
            foreach ($one in @($entry.Invoke('Members'))) {
                $member = New-Object System.DirectoryServices.DirectoryEntry $one
                $sid = New-Object System.Security.Principal.SecurityIdentifier ([byte[]]$member.Properties['objectSid'].Value), 0
                $here + @{ who = [string]$member.Path; sid = $sid.Value; kind = $(try { [string]$member.SchemaClassName } catch { '' }) }
            }
        } catch { $here + @{ failed = Reason $_ } }
    }
}

Answer 'shares' -Admin { Get-SmbShare | ForEach-Object { [ordered]@{ name = $_.Name; path = $_.Path; special = [bool]$_.Special; type = [string]$_.ShareType } } }

Answer 'share_rights' -Admin {
    foreach ($share in @(Get-SmbShare | Where-Object { -not $_.Special })) {
        foreach ($one in @(Get-SmbShareAccess -Name $share.Name)) {
            [ordered]@{ share = $share.Name; who = $one.AccountName; sid = Sid-Of $one.AccountName; type = [string]$one.AccessControlType; right = [string]$one.AccessRight }
        }
    }
}

Answer 'folders' -Admin {
    $paths = @(Get-SmbShare | Where-Object { -not $_.Special -and $_.Path } | ForEach-Object { $_.Path })
    $paths += @("$env:SystemDrive\", $env:SystemRoot, $System32, $env:ProgramFiles, ${env:ProgramFiles(x86)}) + $Folder
    $paths | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { @{ path = $_ } + (Rights-Of $_) }
}

Answer 'smb' -Admin {
    $server = Get-SmbServerConfiguration
    [ordered]@{ smb1 = [bool]$server.EnableSMB1Protocol; must_sign = [bool]$server.RequireSecuritySignature; encrypts = [bool]$server.EncryptData
        client_must_sign = [bool](Get-SmbClientConfiguration).RequireSecuritySignature }
}

Answer 'guard' -Admin {
    $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' Win32_DeviceGuard
    [ordered]@{ running = @($guard.SecurityServicesRunning | ForEach-Object { [int]$_ }) }
}

# Asked only where the service runs. Otherwise Windows would offer to start it.
Answer 'winrm' -Admin {
    if ([string](Get-Service WinRM).Status -ne 'Running') { return @{ running = $false } }
    $setting = 'WSMan:\localhost\Service'
    [ordered]@{ running = $true; basic = [string](Get-Item "$setting\Auth\Basic").Value; unencrypted = [string](Get-Item "$setting\AllowUnencrypted").Value }
}

Answer 'firewall' { Some (Get-NetFirewallProfile -PolicyStore ActiveStore) 'profile' | ForEach-Object { [ordered]@{ profile = $_.Name; on = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction } } }

Answer 'defender' {
    $state = Get-MpComputerStatus
    [ordered]@{ mode = [string]$state.AMRunningMode; live = [bool]$state.RealTimeProtectionEnabled; days_old = [long]$state.AntivirusSignatureAge }
}

function Services-Here {
    Some (Get-CimInstance Win32_Service) 'service' | ForEach-Object {
        @{ name = $_.Name; runs_as = $_.StartName; start = $_.StartMode; state = $_.State } + (Program-Of $_.PathName)
    }
}

Answer 'services' { Services-Here }

function Tasks-Here {
    Some (Get-ScheduledTask) 'task' | ForEach-Object {
        $who = $_.Principal
        $programs = @($_.Actions | Where-Object { $_.PSObject.Properties['Execute'] } | ForEach-Object { (Program-Of $_.Execute).path })      # empty where it is not clear which program that is
        [ordered]@{ name = $_.TaskPath + $_.TaskName; user = $who.UserId; group = $who.GroupId; logon = [string]$who.LogonType; level = [string]$who.RunLevel; state = [string]$_.State; programs = $programs }
    }
}

# Without administrator rights Windows shows only a part of the tasks and does not say so
Answer 'tasks' -Admin { Tasks-Here }

Answer 'programs' -Admin {
    $paths = @(Services-Here | ForEach-Object { $_.path }) + @(Tasks-Here | ForEach-Object { $_.programs })
    $paths | Where-Object { $_ -like '*\*' } | Sort-Object -Unique | ForEach-Object {
        [ordered]@{ path = $_; file = Rights-Of $_; folder = Rights-Of ($_ -replace '\\[^\\]*$', '\') }
    }
    # Those of which nobody knows the program are named, so that they do not look as if they were judged
    $unclear = @{ failed = 'it is not clear which program it starts' }
    $names = @(Services-Here | Where-Object { -not $_.path } | ForEach-Object { 'service ' + $_.name }) + @(Tasks-Here | Where-Object { @($_.programs | Where-Object { -not $_ }).Count } | ForEach-Object { 'task ' + $_.name })
    $names | ForEach-Object { [ordered]@{ path = $_; file = $unclear; folder = $unclear } }
}

Answer 'listening' {
    $names = @{}; Get-Process | ForEach-Object { $names[[string]$_.Id] = $_.Name }
    Some (Get-NetTCPConnection -State Listen) 'listening port' | ForEach-Object { [ordered]@{ port = [int]$_.LocalPort; address = $_.LocalAddress; program = $names[[string]$_.OwningProcess] } }
}

Answer 'user_rights' -Admin {
    $file = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName())
    try {
        & (Join-Path $System32 'secedit.exe') /export /areas USER_RIGHTS /cfg $file /quiet | Out-Null
        $lines = @([IO.File]::ReadAllLines($file) | Where-Object { $_ -match '^Se\w+ *=' })
    } finally { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file } }
    Some $lines 'user right' | ForEach-Object {
        $right, $who = $_ -split ' *= *', 2
        [ordered]@{ right = $right; who = @($who -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ }) }
    }
}

Answer 'bitlocker' -Admin {
    Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' Win32_EncryptableVolume | ForEach-Object { [ordered]@{ drive = $_.DriveLetter; type = [int]$_.VolumeType; protection = [int]$_.ProtectionStatus } }
}

Answer 'shadows' -Admin { Get-CimInstance Win32_ShadowCopy | ForEach-Object { [ordered]@{ on = $_.InstallDate.ToString('yyyy-MM-dd', $Same); over_smb = [bool]$_.ClientAccessible } } }

$out = Join-Path $PSScriptRoot "usvaf-$env:COMPUTERNAME.json"
$all = [ordered]@{ usvaf = 1; made = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $Same); of = $env:COMPUTERNAME; answers = $Answers }
[IO.File]::WriteAllText($out, (ConvertTo-Json -InputObject $all -Depth 5))

$missing = @($Answers.Keys | Where-Object { $Answers[$_].code -ne 0 })
Write-Output "$($Answers.Count - $missing.Count) of $($Answers.Count) answers are in $out"
foreach ($name in $missing) { Write-Output "MISSING  ${name}: $($Answers[$name].why)" }
Write-Output 'It holds names of accounts, groups, shares and programs. Read it, then send it in a protected way.'
