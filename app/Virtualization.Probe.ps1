#requires -Version 5.1
param([ValidateSet('System','Features','BCD','Security','BitLocker','Reboot','Dependencies','SEB','Events','Health')][string]$Task,[string]$OutputFile,[string]$OriginSid,[string]$LogRoot)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Modules\ConsoleCore.ps1')
. (Join-Path $PSScriptRoot 'Modules\Virtualization.Core.ps1')
$script:vOriginSid=$OriginSid;$script:vLogRoot=$LogRoot
try {
    $data=switch($Task){System{V-GetSystem};Features{V-ReadFeatures};BCD{V-ReadBcd};Security{V-GetSecurity};BitLocker{V-GetBitLocker};Reboot{V-GetReboot};Dependencies{V-GetDependencies};SEB{V-GetSEB};Events{V-GetEvents};Health{V-GetHealth}}
    Write-AtomicJson ([pscustomobject]@{Ok=$true;Data=$data;Error=$null}) $OutputFile
} catch { Write-AtomicJson ([pscustomobject]@{Ok=$false;Data=$null;Error=$_.Exception.Message}) $OutputFile }
