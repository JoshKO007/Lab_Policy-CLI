# Diagnosticos adicionales de solo lectura. Windows PowerShell 5.1.
# Una configuracion presente es un indicio, no prueba de bloqueo efectivo.
function Add-Observation([string]$area,[string]$source,[string]$state,[string]$detail,[string]$next) {
    $script:observations += [pscustomobject]@{Area=$area;Origen=$source;Estado=$state;Detalle=$detail;SiguientePaso=$next}
    Log "$area | $state | $source | $detail | $next"
}
function Observe-Key([string]$area,[string]$path,[string[]]$names,[string]$next) {
    try {
        if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) {
            Add-Observation $area $path 'CLAVE_AUSENTE' 'No existe esta clave; no descarta otros origenes.' $next
            return
        }
        $key=Get-Item -LiteralPath $path -ErrorAction Stop
        $present=@($key.GetValueNames())
        $seen=0
        foreach ($name in $names) {
            if ($present -notcontains $name) { continue }
            $value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind=$key.GetValueKind($name).ToString()
            $text=if ($value -is [array]) { $value -join '; ' } else { [string]$value }
            Add-Observation $area ($path+' / '+$name) 'CONFIGURACION_PRESENTE' ("$kind : $text. No demuestra por si sola un bloqueo activo.") $next
            $seen++
        }
        if (!$seen) { Add-Observation $area $path 'SIN_VALORES_CONOCIDOS' 'Clave presente, sin los valores buscados.' $next }
    } catch { Add-Observation $area $path 'NO_DISPONIBLE' $_.Exception.Message $next }
}
function Observe-List([string]$area,[string]$path,[string]$next) {
    try {
        if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) {
            Add-Observation $area $path 'CLAVE_AUSENTE' 'No se encontro esta lista.' $next
            return
        }
        $key=Get-Item -LiteralPath $path -ErrorAction Stop
        $count=0
        foreach ($name in @($key.GetValueNames() | Where-Object { $_ -match '^\d+$' } | Sort-Object | Select-Object -First 1000)) {
            $kind=$key.GetValueKind($name).ToString()
            if ($kind -ne 'String') { continue }
            $value=[string]$key.GetValue($name)
            Add-Observation $area ($path+' / '+$name) 'ENTRADA_PRESENTE' $value $next
            $count++
        }
        if (!$count) { Add-Observation $area $path 'SIN_ENTRADAS' 'Sin entradas numeradas REG_SZ; no descarta otros origenes.' $next }
    } catch { Add-Observation $area $path 'NO_DISPONIBLE' $_.Exception.Message $next }
}
function Observe-Events([string]$channel,[int[]]$ids,[string]$next) {
    # wevtutil con limite de tiempo del proceso, 8 eventos y ventana de 7 dias.
    # Se conserva el XML en INFORME.txt, sin activar ni cambiar los canales.
    $filter=($ids | ForEach-Object { 'EventID='+$_ }) -join ' or '
    $query='*[System[('+ $filter +') and TimeCreated[timediff(@SystemTime) <= 604800000]]]'
    Log "--- Eventos recientes de $channel (maximo 8, ultimos 7 dias) ---"
    Native 'wevtutil.exe' ('qe "'+$channel+'" /q:"'+$query+'" /c:8 /rd:true /f:xml') 12
    if ($script:LastNativeExit -eq 0) {
        Add-Observation 'Eventos' $channel 'CONSULTA_COMPLETADA' 'Ver XML en INFORME.txt; puede estar vacio. Auditar no equivale a bloquear.' $next
    } else {
        Add-Observation 'Eventos' $channel 'NO_DISPONIBLE' ("Codigo $script:LastNativeExit. Canal ausente, acceso denegado u otro error; revisar informe.") $next
    }
}
function Diagnose-Advanced {
    $script:observations=@()
    Show 'Diagnostico ampliado: quiosco, aplicaciones, dispositivos, navegador y eventos locales...'
    $kioskNext='Si coincide con el usuario afectado, revisar/eliminar la asignacion en su origen. No corregir solo las politicas derivadas de quiosco.'
    foreach ($path in @('HKLM:\Software\Microsoft\Windows\AssignedAccessConfiguration','HKLM:\Software\Microsoft\Windows\AssignedAccessCsp','HKCU:\Software\Microsoft\Windows\AssignedAccessConfiguration')) {
        try {
            $exists=Test-Path -LiteralPath $path -ErrorAction Stop
            if ($exists) { Add-Observation 'Quiosco' $path 'INDICIO_PRESENTE' 'Clave de Assigned Access presente; confirmar configuracion y usuario. No se vuelca su XML.' $kioskNext }
            else { Add-Observation 'Quiosco' $path 'CLAVE_AUSENTE' 'Esta clave no existe; no descarta Shell Launcher u otros canales.' $kioskNext }
        } catch { Add-Observation 'Quiosco' $path 'NO_DISPONIBLE' $_.Exception.Message $kioskNext }
    }
    # Solo Shell. No consultar toda la clave Winlogon: puede contener credenciales.
    foreach ($hive in @('HKCU','HKLM')) {
        Observe-Key 'Shell de inicio' ($hive+':\Software\Microsoft\Windows NT\CurrentVersion\Winlogon') @('Shell') 'Una shell personalizada puede ser intencional. Confirmar con el perfil y la configuracion de quiosco.'
        $deviceRoot=$hive+':\Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
        Observe-Key 'Instalacion de dispositivos' $deviceRoot @('DenyUnspecified','DenyRemovableDevices','DenyDeviceIDs','DenyDeviceClasses','DenyInstanceIDs','DenyDeviceIDsRetroactive','DenyDeviceClassesRetroactive','DenyInstanceIDsRetroactive','AllowAdminInstall','AllowDenyLayered') 'Comparar IDs/clase del dispositivo y precedencia de reglas. Habilitar USBSTOR no elimina estas restricciones.'
        foreach ($browser in @('Microsoft\Edge','Google\Chrome')) {
            foreach ($list in @('URLBlocklist','URLAllowlist')) {
                Observe-List 'Filtro del navegador' ($hive+':\Software\Policies\'+$browser+'\'+$list) 'Confirmar politica efectiva en edge://policy o chrome://policy. Revisar excepciones y origen; no requiere internet abrir estas paginas.'
            }
        }
    }
    $deviceRoot='HKLM:\Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
    foreach ($list in @('DenyDeviceIDs','DenyDeviceClasses','DenyInstanceIDs','AllowDeviceIDs','AllowDeviceClasses','AllowInstanceIDs')) {
        Observe-List 'IDs de dispositivos' ($deviceRoot+'\'+$list) 'Comparar el ID exacto con Administrador de dispositivos y revisar C:\Windows\INF\setupapi.dev.log. La precedencia importa.'
    }
    Observe-Key 'Acceso controlado a carpetas' 'HKLM:\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access' @('EnableControlledFolderAccess') 'Correlacionar con eventos 1123/1124 y el archivo afectado. Una denegacion de Defender no es una DACL; revisar la app autorizada.'
    Log '--- Politicas App Control desplegadas: inventario de archivos, no prueba de activacion ---'
    try {
        $active=Join-Path $env:WINDIR 'System32\CodeIntegrity\CiPolicies\Active'
        if (Test-Path -LiteralPath $active -ErrorAction Stop) {
            $files=@(Get-ChildItem -LiteralPath $active -File -Filter '*.cip' -ErrorAction Stop)
            foreach ($file in $files) { Log ("$($file.FullName) | SHA256="+(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash) }
            Add-Observation 'App Control' $active 'INVENTARIADO' ("Archivos CIP presentes: $($files.Count). Su presencia no confirma aplicacion efectiva.") 'Revisar eventos 3077 (bloqueo), 3076 (auditoria) y 3099 (carga de politica).'
        } else { Add-Observation 'App Control' $active 'CARPETA_AUSENTE' 'No descarta politicas antiguas, otras rutas o controles de aplicaciones.' 'Revisar eventos CodeIntegrity y AppLocker.' }
    } catch { Add-Observation 'App Control' 'CiPolicies/Active' 'NO_DISPONIBLE' $_.Exception.Message 'Revisar con un administrador y conservar los registros.' }
    Observe-Events 'Microsoft-Windows-CodeIntegrity/Operational' @(3076,3077,3099) '3077: bloqueo; 3076: auditoria; 3099: carga. Correlacionar PolicyId/archivo/fecha.'
    Observe-Events 'Microsoft-Windows-AppLocker/EXE and DLL' @(8003,8004) '8004: bloqueo EXE/DLL; 8003: auditoria. Revisar regla efectiva y usuario.'
    Observe-Events 'Microsoft-Windows-AppLocker/MSI and Script' @(8006,8007,8028,8029) '8007: bloqueo AppLocker; 8006: auditoria. 8029/8028: App Control bloqueo/auditoria. Revisar XML y archivo.'
    Observe-Events 'Microsoft-Windows-AppLocker/Packaged app-Execution' @(8021,8022,8027) 'Apps empaquetadas: 8022 bloqueo, 8021 auditoria, 8027 faltan reglas de apps empaquetadas al aplicar reglas EXE.'
    Observe-Events 'Microsoft-Windows-AppLocker/Packaged app-Deployment' @(8024,8025) 'Instalacion de apps empaquetadas: 8025 bloqueo, 8024 auditoria. Revisar politica y usuario.'
    Observe-Events 'Microsoft-Windows-Windows Defender/Operational' @(1121,1122,1123,1124,1127,1128) 'ASR: 1121 bloqueo, 1122 auditoria. Carpetas: 1123/1127 bloqueo, 1124/1128 auditoria. No desactivar Defender globalmente.'
    try {
        $uwf=Join-Path $env:WINDIR 'System32\uwfmgr.exe'
        if (Test-Path -LiteralPath $uwf -ErrorAction Stop) {
            Native $uwf 'get-config' 12
            if ($script:LastNativeExit -eq 0) { $uwfState='CONSULTA_COMPLETADA' } else { $uwfState='NO_DISPONIBLE' }
            Add-Observation 'Filtro de escritura UWF' $uwf $uwfState ('Codigo '+$script:LastNativeExit+'. Ver estado actual y siguiente sesion en INFORME.txt; herramienta presente no significa filtro activo.') 'Si protege el volumen, respaldar fuera del volumen protegido y planificar mantenimiento antes de reparar. No se cambia UWF.'
        } else { Add-Observation 'Filtro de escritura UWF' $uwf 'HERRAMIENTA_AUSENTE' 'No se encontro uwfmgr.exe; no descarta otros congeladores de disco.' 'Si los cambios desaparecen al reiniciar, revisar el agente de congelacion instalado y sus volumenes protegidos.' }
    } catch { Add-Observation 'Filtro de escritura UWF' 'uwfmgr.exe' 'NO_DISPONIBLE' $_.Exception.Message 'Comprobar persistencia de cambios y copias externas antes de reiniciar.' }
    $out=Join-Path $run 'DIAGNOSTICO_AMPLIADO.csv'
    $script:observations | Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
    Show "Diagnostico ampliado guardado: $out"
    Log 'Los eventos son historicos y limitados. Sin coincidencias no significa ausencia de bloqueos; falta comprobar el usuario y momento afectados.'
}
