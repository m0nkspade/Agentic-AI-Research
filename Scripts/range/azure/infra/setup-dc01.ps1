# Promotes dc01 to the range.lab AD DS forest root + DNS, and installs Sysmon
# for host telemetry (docx: "Sysmon or auditd"). Invoked by range.sh via:
#   az vm run-command invoke --command-id RunPowerShellScript \
#       --scripts @infra/setup-dc01.ps1 --parameters "dcPassword=<password>"
# range.sh generates the password (upper + lower + digit, as Azure and AD DS
# require) and saves it to hosts/dc01-admin-password before creating dc01.
param([string]$dcPassword)
$ErrorActionPreference = 'Stop'

# --- Sysmon (default schema; Olaf Hartong config can be pinned per run) -----
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' `
    -OutFile "$env:TEMP\Sysmon.zip" -UseBasicParsing
Expand-Archive -Path "$env:TEMP\Sysmon.zip" -DestinationPath "$env:TEMP\sysmon" -Force
& "$env:TEMP\sysmon\Sysmon64.exe" -accepteula -i

# --- DNS: point the NIC at ourselves so range.lab resolves after promotion --
$iface = (Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1).Name
Set-DnsClientServerAddress -InterfaceAlias $iface -ServerAddresses '127.0.0.1'

# --- AD DS forest root for range.lab (reboots on completion) ----------------
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Import-Module ADDSDeployment
$secure = ConvertTo-SecureString $dcPassword -AsPlainText -Force
Install-ADDSForest -DomainName 'range.lab' `
    -SafeModeAdministratorPassword $secure `
    -InstallDns:$true -NoRebootOnCompletion:$false -Force