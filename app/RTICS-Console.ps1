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
    UI-Title
    $permissionLabel=if ($script:isAdmin) { 'Administrador' } else { 'Usuario estándar' }
    UI-Line ("Cuenta: $($id.Name)  |  Permisos: $permissionLabel") White
    UI-Line 'Uso exclusivo en equipos propios o con autorización administrativa.' Yellow
    UI-Section 'DIAGNÓSTICO Y ADMINISTRACIÓN DE DIRECTIVAS'
    UI-Line '[1] Diagnosticar restricciones y generar respaldo inicial' Cyan
    UI-Line '[2] Revisar y recuperar restricciones locales (asistente avanzado)' Cyan
    UI-Line '[3] Administrar directivas locales seleccionadas' Magenta
    UI-Line '[4] Restaurar cambios desde un respaldo' Magenta
    UI-Line '[5] Comprobar funcionamiento y realizar pruebas guiadas' Cyan
    UI-Section 'INVENTARIO Y HERRAMIENTAS DE SOPORTE'
    UI-Line '[6] Red: IP, MAC, DNS y puerta de enlace' White
    UI-Line '[7] Equipo: modelo, serie, procesador, RAM y Windows' White
    UI-Line '[8] Discos, espacio, BitLocker y batería' White
    UI-Line '[9] Dispositivos, controladores e impresoras' White
    UI-Line '[10] Usuarios, perfiles y grupos administradores' White
    UI-Line '[11] Software y actualizaciones instaladas' White
    UI-Line '[12] Servicios, tareas e inicio automático' White
    UI-Line '[13] Seguridad, firewall, TPM y certificados' White
    UI-Line '[14] Prueba de conexión: ping y puerto TCP' White
    UI-Line '[15] Informe técnico completo de solo lectura' White
    UI-Line '[16] Ver carpetas de resultados y respaldos' White
    UI-Line '[17] Compatibilidad y virtualización (Safe Exam Browser)' Cyan
    UI-Section 'SESIÓN'
    UI-Line '[E] Abrir con permisos de administrador   [0] Salir' Yellow
    $choice=(Read-Host '  Elige una opción').Trim().ToUpperInvariant()
    if ($choice -eq '0') { break }
    try {
        switch ($choice) {
            '1' { Launch-Legacy 'Diagnostic';Run-Inventory @('Restrictions') }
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
            default { UI-Line 'Opción no válida.' Yellow }
        }
    } catch { UI-Line ('No se completó la operación: '+$_.Exception.Message) Red }
    UI-Pause
}
