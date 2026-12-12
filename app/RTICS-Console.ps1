#requires -Version 5.1
[CmdletBinding()]
param([string]$OriginSid='')
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') { throw 'LabPolicy CLI requiere Windows.' }
$script:appRoot=$PSScriptRoot
$script:packageRoot=Split-Path $PSScriptRoot -Parent
$id=[Security.Principal.WindowsIdentity]::GetCurrent();$script:currentSid=$id.User.Value
if (!$OriginSid) { $OriginSid=$script:currentSid }
if ($OriginSid -notmatch '^S-1-[0-9-]+$') { throw 'SID original no válido.' }
$principal=New-Object Security.Principal.WindowsPrincipal($id)
$script:isAdmin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
. (Join-Path $PSScriptRoot 'Modules\ConsoleCore.ps1')
. (Join-Path $PSScriptRoot 'Modules\PolicyControls.ps1')
. (Join-Path $PSScriptRoot 'Modules\Toolbox.ps1')
. (Join-Path $PSScriptRoot 'Modules\Virtualization.ps1')
$script:sessionBase=$null
foreach($candidate in @((Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RTICS-Herramientas'),(Join-Path $script:packageRoot 'datos\Sesiones'))) {
    try {
        [void](New-Item -ItemType Directory -Path $candidate -Force)
        $probe=Join-Path $candidate ([guid]::NewGuid().ToString('N')+'.tmp');[IO.File]::WriteAllText($probe,'RTICS');[IO.File]::Delete($probe)
        $script:sessionBase=$candidate;break
    } catch {}
}
if (!$script:sessionBase) { throw 'No hay una carpeta escribible para informes y respaldos.' }
$consoleSession=New-Session 'consola';$script:consoleLog=Join-Path $consoleSession 'CONSOLA.txt'
while ($true) {
    Show-MainMenu -Account $id.Name -Elevated $script:isAdmin
    $choice=(Read-Host).Trim().ToUpperInvariant()
    if ($choice -eq '0') { break }
    try {
        switch ($choice) {
            '1' { Launch-Legacy 'Diagnostic';Run-Inventory @('Restrictions') -CompactPolicy }
            '2' { Launch-Legacy 'Wizard' }
            '3' { Policy-Menu }
            '4' {
                UI-Line '[1] POLITICAS.json: bloqueos seleccionables   [2] RESTAURAR.json: desbloqueo avanzado' Cyan
                switch (Read-Host '  Tipo de respaldo') { '1' { Restore-PolicyMenu }; '2' { Launch-Legacy 'Restore' }; default { UI-Line 'Cancelado.' } }
            }
            '5' { Functional-Menu }
            '6' { Run-Inventory @('Network') }
            '7' { Run-Inventory @('Machine') }
            '8' { Run-Inventory @('Storage') }
            '9' { Run-Inventory @('Devices') }
            '10' { Run-Inventory @('Users') }
            '11' { Run-Inventory @('Software') }
            '12' { Run-Inventory @('Startup') }
            '13' { Run-Inventory @('Security') }
            '14' { Connectivity-Menu }
            '15' { Run-Inventory @('Machine','Network','Storage','Devices','Users','Software','Startup','Security','Restrictions','Functionality') }
            '16' { Show-LocalReports }
            '17' { Virtualization-Menu }
            'E' {
                if ($script:isAdmin) { UI-Line 'Esta consola ya está elevada.' Yellow }
                else {
                    $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -OriginSid "'+$OriginSid+'"'
                    [void](Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -ErrorAction Stop)
                    UI-Line 'Continúa en la ventana elevada. Esta ventana conserva la sesión original para pruebas funcionales.' Cyan
                }
            }
            default { UI-Line 'Opción no válida. Elige un número del 1 al 17, E o 0.' Yellow }
        }
    } catch { UI-Line ('No se completó la operación: '+$_.Exception.Message) Red }
    UI-Pause
}
