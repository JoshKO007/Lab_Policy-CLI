#requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('Wizard','Diagnostic','Restore')][string]$Mode='Wizard', [string]$ExpectedUserSid='', [string]$InitialReportPath='')
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Path $PSScriptRoot -Parent
if ($env:OS -ne 'Windows_NT') { throw 'Esta herramienta requiere Windows.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $identity.User.Value
if (!$ExpectedUserSid) { $ExpectedUserSid = $sid }
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sameUser = $sid -eq $ExpectedUserSid
$base=$null; $run=$null
$storageCandidates=@()
if ([Environment]::GetFolderPath('LocalApplicationData')) { $storageCandidates+=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RTICS-Revision' }
if ($env:TEMP) { $storageCandidates+=Join-Path $env:TEMP 'RTICS-Revision' }
$storageCandidates+=Join-Path $packageRoot 'datos\Resultados'
foreach ($candidateBase in $storageCandidates) {
    try {
        if ($candidateBase.StartsWith('\\')) { continue }
        $candidateRun=Join-Path $candidateBase ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,6))
        New-Item -ItemType Directory -Path $candidateRun -Force | Out-Null
        $probe=Join-Path $candidateRun 'prueba-escritura.tmp'
        [IO.File]::WriteAllText($probe,'RTICS')
        [IO.File]::Delete($probe)
        $base=$candidateBase; $run=$candidateRun; break
    } catch { Write-Warning "No se puede guardar en $candidateBase : $($_.Exception.Message)" }
}
if (!$run) { throw 'No hay una carpeta local escribible para respaldar. No se intentara modificar Windows.' }
$report = Join-Path $run 'INFORME.txt'
function Log([string]$message) {
    $message | Out-File -LiteralPath $report -Encoding utf8 -Append
}
function Native([string]$exe, [string]$arguments, [int]$timeout = 15) {
    $script:LastNativeExit=-1
    Write-Progress -Activity 'LabPolicy CLI - Consultas locales' -Status "$exe $arguments"
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$exe; $info.Arguments=$arguments
    $info.UseShellExecute=$false; $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true
    $process=New-Object Diagnostics.Process
    $process.StartInfo=$info
    try {
        if (!$process.Start()) { throw 'No se inicio el proceso.' }
        $outTask=$process.StandardOutput.ReadToEndAsync()
        $errTask=$process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit($timeout*1000)) {
            $script:LastNativeExit=-2
            try { $process.Kill(); [void]$process.WaitForExit(3000) } catch {}
            Log "Tiempo agotado: $exe $arguments. La consulta no permite concluir ausencia de restricciones."
        } else {
            $script:LastNativeExit=$process.ExitCode
            Log "[$exe $arguments] Codigo: $script:LastNativeExit"
        }
        foreach ($task in @($outTask,$errTask)) {
            if ($task.Wait(1500)) { if ($task.Result) { Log $task.Result } }
            else { Log 'Salida incompleta por tiempo agotado; revisar manualmente.' }
        }
    } catch { Log "No se pudo consultar $exe : $($_.Exception.Message)" }
    finally { $process.Dispose(); Write-Progress -Activity 'LabPolicy CLI - Consultas locales' -Completed }
}

# Lista cerrada de valores reparables. No elimina claves completas ni archivos de politicas.
$rules = @(
    @{Sub='Software\Policies\Microsoft\Edge'; Names=@('DownloadRestrictions'); Scopes=@('HKCU','HKLM')},
    @{Sub='Software\Policies\Google\Chrome'; Names=@('DownloadRestrictions'); Scopes=@('HKCU','HKLM')},
    @{Sub='Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Names=@('NoControlPanel','SettingsPageVisibility','DisallowCpl','RestrictCpl','NoRun','DisallowRun','RestrictRun'); Scopes=@('HKCU','HKLM')},
    @{Sub='Software\Microsoft\Windows\CurrentVersion\Policies\System'; Names=@('DisableTaskMgr','DisableRegistryTools'); Scopes=@('HKCU')},
    @{Sub='Software\Policies\Microsoft\Windows\System'; Names=@('DisableCMD'); Scopes=@('HKCU')},
    @{Sub='Software\Policies\Microsoft\Windows\RemovableStorageDevices'; Names=@('Deny_All'); Scopes=@('HKCU','HKLM')},
    @{Sub='Software\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'; Names=@('Deny_Read','Deny_Write','Deny_Execute'); Scopes=@('HKCU','HKLM')},
    @{Sub='SYSTEM\CurrentControlSet\Control\StorageDevicePolicies'; Names=@('WriteProtect'); Scopes=@('HKLM')},
    @{Sub='Software\Policies\Microsoft\Windows\Installer'; Names=@('DisableMSI','DisableUserInstalls'); Scopes=@('HKLM')}
)
$allowed = @{}
foreach ($r in $rules) { foreach ($scope in $r.Scopes) { foreach ($n in $r.Names) {
    $allowed[($scope + ':\' + $r.Sub + '|' + $n)] = $true
} } }
function Candidates {
    foreach ($r in $rules) { foreach ($scope in $r.Scopes) {
        $path = $scope + ':\' + $r.Sub
        try {
            if (!(Test-Path -LiteralPath $path)) { continue }
            $key = Get-Item -LiteralPath $path
            foreach ($n in $r.Names) {
                if ($key.GetValueNames() -notcontains $n) { continue }
                $kind = $key.GetValueKind($n).ToString()
                $value = $key.GetValue($n)
                if (Is-Restriction $n $kind $value) {
                    [pscustomobject]@{Path=$path; Name=$n; Kind=$kind; Value=$value}
                }
            }
        } catch { Log "Lectura incompleta en $path : $($_.Exception.Message)" }
    } }
}
function Registry-Evidence([string]$key,[string]$valueName='') {
    try {
        $path=$null
        if ($key.StartsWith('HKLM\')) { $path='Registry::HKEY_LOCAL_MACHINE\'+$key.Substring(5) }
        elseif ($key.StartsWith('HKCU\')) { $path='Registry::HKEY_CURRENT_USER\'+$key.Substring(5) }
        else { throw 'Raiz de consulta no admitida.' }
        if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) { Log "No configurada (clave ausente): $key"; return }
        if ($valueName) {
            if ((Get-Item -LiteralPath $path -ErrorAction Stop).GetValueNames() -notcontains $valueName) { Log "No configurado (valor ausente): $key / $valueName"; return }
            Native 'reg.exe' ('query "'+$key+'" /v '+$valueName)
        } else { Native 'reg.exe' ('query "'+$key+'" /s') }
    } catch { Log "Consulta de registro NO disponible: $key / $valueName : $($_.Exception.Message)" }
}
function Diagnose {
    Log "LabPolicy CLI - Revisión local. Fecha: $(Get-Date -Format o)"
    Log "Equipo: $env:COMPUTERNAME | Usuario: $($identity.Name) | SID: $sid"
    Log "Administrador efectivo: $admin | Misma cuenta que al inicio: $sameUser"
    Log "PowerShell: $($PSVersionTable.PSVersion) | Lenguaje: $($ExecutionContext.SessionState.LanguageMode) | Proceso 64 bits: $([Environment]::Is64BitProcess)"
    Log 'Cada acceso denegado o consulta fallida es informacion NO disponible, no un resultado limpio.'
    $script:managed = $false
    $script:managementUnknown = $false
    try {
        $cs = Get-CimInstance Win32_ComputerSystem
        Log "Dominio/grupo: $($cs.Domain) | Unido a dominio: $($cs.PartOfDomain)"
        if ($cs.PartOfDomain) { $script:managed = $true }
    } catch { $script:managementUnknown = $true; Log "No se pudo comprobar dominio: $_" }
    try {
        $join = 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
        if (Test-Path -LiteralPath $join) {
            if (@(Get-ChildItem -LiteralPath $join).Count -gt 0) { $script:managed = $true; Log 'Hay indicios de union a Microsoft Entra.' }
        }
        $enroll = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
        if (Test-Path -LiteralPath $enroll) {
            $enrollmentTypes=@()
            foreach ($k in Get-ChildItem -LiteralPath $enroll) {
                try {
                    $type=$k.GetValue('EnrollmentType',$null)
                    if ($null -ne $type) { $enrollmentTypes += [string]$type }
                } catch { Log "Registro de inscripcion no legible: $($k.Name) : $($_.Exception.Message)" }
            }
            if ($enrollmentTypes.Count) {
                Log "Registros con EnrollmentType: $($enrollmentTypes.Count). Su presencia NO confirma inscripcion MDM activa ni administracion central."
                Log ($enrollmentTypes | Group-Object | Select-Object Name,Count | Format-Table -AutoSize | Out-String)
            }
        }
    } catch { $script:managementUnknown = $true; Log "Estado Entra/MDM no comprobado: $_" }
    Log "Indicios de dominio/union Entra: $script:managed | Comprobacion incompleta: $script:managementUnknown"
    Log 'Estado MDM activo: NO determinado por esta revision. Confirmar en su plataforma administrativa si procede.'
    Log '--- Identidad y directivas aplicadas ---'
    Native 'whoami.exe' '/groups'
    Native 'net.exe' 'user'
    Native 'gpresult.exe' '/r' 25
    Native 'dsregcmd.exe' '/status' 15
    Log '--- Valores locales candidatos a reparacion ---'
    if ($script:snapshot) {
        $script:found=@($script:snapshot.Registry | Where-Object {
            $_.Status -eq 'OK' -and $_.Present -and (Is-Restriction $_.Name $_.Kind $_.Value)
        } | Select-Object Path,Name,Kind,Value)
    } else { $script:found=@(Candidates) }
    if ($script:found.Count) { Log ($script:found | Format-Table -AutoSize | Out-String -Width 200) }
    else { Log 'No se encontraron valores reparables en la lista limitada. No descarta otros bloqueos.' }
    Log '--- Politicas adicionales: solo lectura ---'
    foreach ($key in @(
        'HKCU\Software\Microsoft\Windows\CurrentVersion\Policies',
        'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
        'HKLM\Software\Policies\Microsoft\Windows\Installer',
        'HKLM\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers',
        'HKLM\Software\Policies\Microsoft\Windows\SrpV2',
        'HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy',
        'HKCU\Software\Policies\Microsoft\Edge',
        'HKLM\Software\Policies\Microsoft\Edge',
        'HKCU\Software\Policies\Google\Chrome',
        'HKLM\Software\Policies\Google\Chrome',
        'HKLM\Software\Policies\Mozilla\Firefox',
        'HKCU\Software\Policies\Microsoft\Windows\System',
        'HKLM\Software\Policies\Microsoft\Windows\PowerShell'
        'HKLM\Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
        'HKLM\Software\Policies\Microsoft\Windows\RemovableStorageDevices'
        'HKCU\Software\Policies\Microsoft\Windows\RemovableStorageDevices'
    )) { Registry-Evidence $key }
    Log '--- Red: proxy, DNS y hosts. Su presencia no demuestra un bloqueo ---'
    Native 'netsh.exe' 'winhttp show proxy'
    Native 'ipconfig.exe' '/all'
    foreach ($n in @('ProxyEnable','ProxyServer','AutoConfigURL','ProxyOverride')) {
        Registry-Evidence 'HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings' $n
    }
    try { Log (Get-Content -LiteralPath (Join-Path $env:WINDIR 'System32\drivers\etc\hosts') -Raw) } catch { Log "Hosts no legible: $_" }
    Log '--- Posibles agentes: coincidencias de nombre, no prueba de causalidad ---'
    $pattern = 'Forti|Sophos|ESET|Kaspersky|Deep.?Freeze|Faronics|NetSupport|LanSchool|Veyon|Impero|Zscaler|Cisco.?Umbrella|Lightspeed|Securly|Intune|ManageEngine'
    try { Log (Get-Service | Where-Object { $_.DisplayName -match $pattern -or $_.Name -match $pattern } | Select-Object Name,DisplayName,Status | Format-Table -AutoSize | Out-String -Width 200) } catch { Log "Servicios no disponibles: $_" }
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
        try {
            if (Test-Path -LiteralPath $root) {
                foreach ($entry in Get-ChildItem -LiteralPath $root) {
                    try {
                        # Leer solo tres valores evita conversiones en campos ajenos
                        # como EstimatedSize; un registro defectuoso no corta el resto.
                        $displayName=$entry.GetValue('DisplayName',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($displayName -isnot [string] -or $displayName -notmatch $pattern) { continue }
                        $version=$entry.GetValue('DisplayVersion',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        $publisher=$entry.GetValue('Publisher',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        Log ([pscustomobject]@{DisplayName=$displayName;DisplayVersion=$version;Publisher=$publisher} | Format-List | Out-String)
                    } catch { Log "Programa omitido (se continua): $($entry.Name) : $($_.Exception.Message)" }
                }
            }
        } catch { Log "Inventario incompleto: $_" }
    }
    Diagnose-Advanced
    Log 'La revision no verifica acceso a sitios concretos ni demuestra que un filtro este activo.'
    Log 'No se recopilan contrasenas. El informe contiene nombres de cuenta/equipo, red y politicas; revisalo antes de compartirlo.'
    Log "Informe: $report"
}

function Save-Json($object,[string]$path) {
    $temp=$path+'.new'
    $json=ConvertTo-Json -InputObject $object -Depth 15
    $encoding=New-Object Text.UTF8Encoding($true)
    try {
        [IO.File]::WriteAllText($temp,$json,$encoding)
        $fs=[IO.File]::Open($temp,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::Read)
        try { $fs.Flush($true) } finally { $fs.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp,$path,$path+'.anterior') }
        else { [IO.File]::Move($temp,$path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function Journal([string]$action,[string]$target,[string]$result) {
    $row=[pscustomobject]@{Date=(Get-Date -Format o); Action=$action; Target=$target; Result=$result}
    $text=(ConvertTo-Json -InputObject $row -Compress)+[Environment]::NewLine
    $bytes=[Text.Encoding]::UTF8.GetBytes($text)
    $fs=[IO.File]::Open((Join-Path $run 'DIARIO.jsonl'),[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
    try { $fs.Write($bytes,0,$bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
}
function Copy-Stable([string]$source,[string]$destination) {
    $inputFile=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $outputFile=[IO.File]::Open($destination,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $inputFile.CopyTo($outputFile); $outputFile.Flush($true) } finally { $outputFile.Dispose() }
        $hash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        $copyHash=(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
        if ($hash -ne $copyHash) { throw 'La copia no coincide con el original.' }
        return $hash
    } finally { $inputFile.Dispose() }
}
function File-Header([string]$path) {
    $s=[IO.File]::OpenRead($path)
    try {
        $bytes=New-Object byte[] 32
        $count=$s.Read($bytes,0,32)
        $hex='(vacio)'; $signature=''; $version=$null
        if ($count -gt 0) { $hex=[BitConverter]::ToString($bytes,0,$count) }
        if ($count -ge 4) { $signature=[Text.Encoding]::ASCII.GetString($bytes,0,4) }
        if ($count -ge 8) { $version=[BitConverter]::ToUInt32($bytes,4) }
        return [pscustomobject]@{Length=$s.Length; Hex=$hex; Signature=$signature; Version=$version}
    } finally { $s.Dispose() }
}
function Registry-Snapshot {
    foreach ($rule in $rules) { foreach ($hive in $rule.Scopes) {
        $path=$hive+':\'+$rule.Sub
        foreach ($name in $rule.Names) {
            $row=[pscustomobject]@{Path=$path; Name=$name; Present=$false; Kind=$null; Value=$null; Status='OK'; Error=''}
            try {
                if (Test-Path -LiteralPath $path) {
                    $key=Get-Item -LiteralPath $path
                    if ($key.GetValueNames() -contains $name) {
                        $row.Present=$true
                        $row.Kind=$key.GetValueKind($name).ToString()
                        $row.Value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    }
                }
            } catch { $row.Status='ERROR'; $row.Error=$_.Exception.Message }
            $row
        }
    } }
}
function Early-Backup {
    $snapshotDir=Join-Path $run 'RespaldoInicial'
    New-Item -ItemType Directory -Path $snapshotDir -Force | Out-Null
    $script:snapshot=[pscustomobject]@{Format=4; Computer=$env:COMPUTERNAME; UserSid=$sid; Date=(Get-Date -Format o); Files=@(); Registry=@(); Issues=@(); Complete=$true}
    $paths=@()
    foreach ($root in @((Join-Path $env:WINDIR 'System32\GroupPolicy'),(Join-Path $env:WINDIR 'System32\GroupPolicyUsers'))) {
        try {
            if (Test-Path -LiteralPath $root) {
                $paths+=@(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction Stop | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Select-Object -ExpandProperty FullName)
            }
        } catch { $script:snapshot.Complete=$false; $script:snapshot.Issues+=($_.Exception.Message); Show "No se pudo inventariar completamente: $root" }
    }
    $requiredBytes=33554432L
    foreach ($path in $paths) { $requiredBytes+=3L*(Get-Item -LiteralPath $path).Length }
    $drive=New-Object IO.DriveInfo([IO.Path]::GetPathRoot($run))
    if ($drive.AvailableFreeSpace -lt $requiredBytes) { throw "Espacio insuficiente para respaldo y preparacion. Necesario estimado: $requiredBytes bytes. No se cambio Windows." }
    foreach ($path in @($paths | Select-Object -Unique)) {
        $relative=$path.Substring($env:WINDIR.Length).TrimStart('\')
        $copy=Join-Path $snapshotDir $relative
        $row=[pscustomobject]@{Source=$path; Copy=$copy; Status='OK'; Hash=''; Length=0; Header=''; Signature=''; Version=$null; Error=''}
        try {
            New-Item -ItemType Directory -Path (Split-Path $copy -Parent) -Force | Out-Null
            $row.Hash=Copy-Stable $path $copy
            $meta=File-Header $copy
            $row.Length=$meta.Length; $row.Header=$meta.Hex; $row.Signature=$meta.Signature; $row.Version=$meta.Version
        } catch { $row.Status='ERROR'; $row.Error=$_.Exception.Message; $script:snapshot.Complete=$false }
        $script:snapshot.Files+=$row
        # Guardar el indice tras cada copia, antes de intentar interpretar nada.
        Save-Json $script:snapshot (Join-Path $run 'RESPALDO_INICIAL.json')
    }
    $script:snapshot.Registry=@(Registry-Snapshot)
    if (@($script:snapshot.Registry | Where-Object Status -ne 'OK').Count) { $script:snapshot.Complete=$false }
    Save-Json $script:snapshot (Join-Path $run 'RESPALDO_INICIAL.json')
    $script:snapshot.Files | Export-Csv -LiteralPath (Join-Path $run 'ARCHIVOS_Y_CABECERAS.csv') -NoTypeInformation -Encoding utf8
    $script:snapshot.Registry | Export-Csv -LiteralPath (Join-Path $run 'REGISTRO_INICIAL.csv') -NoTypeInformation -Encoding utf8
    @'
RECUPERACIÓN | LabPolicy CLI (formato heredado 4)
Este respaldo cubre archivos de GPO locales y los valores conocidos que LabPolicy CLI
puede modificar. NO es una imagen de Windows ni un respaldo de documentos.

Fallo antes de APLICANDO: no se iniciaron reparaciones en Windows.
Archivo POL desconocido: revisar ARCHIVOS_Y_CABECERAS.csv y la copia exacta
en RespaldoInicial. El archivo afectado se conserva sin modificaciones.
Permisos insuficientes/copia fallida: ese ambito no es reparable automaticamente.
Fallo mientras se aplican cambios: se intenta revertir lo que LabPolicy CLI modificó.
Si hay conflictos con cambios de otro programa, no se sobrescriben a ciegas.
Corte de luz/cierre forzado: en el proximo inicio se detecta RESTAURAR.json
en estado APLICANDO. Usar utilidades\RESTAURAR.cmd antes de una nueva reparacion.
Fallo de gpupdate: la escritura puede estar completada y faltar su aplicacion.
Guardar trabajo y revisar tras volver a iniciar sesion; no se declara resuelto.
Cambio posterior ajeno a LabPolicy CLI: restauracion automatica omite el conflicto.
RESPALDO_INICIAL.json sirve de evidencia; no se importa directamente a Windows.
RESTAURAR.json se genera para la transaccion concreta antes de aplicarla.
Conservar la carpeta completa. La perdida de esta unidad puede perder el
respaldo: se intenta una segunda copia si la herramienta esta en otra unidad
local escribible. Revisar en pantalla si esa copia se logro.
'@ | Set-Content -LiteralPath (Join-Path $run 'RECUPERACION.txt') -Encoding utf8
    LP-Backup
    Mirror-Session
}
function Mirror-Session {
    try {
        $toolRoot=[IO.Path]::GetPathRoot($PSScriptRoot)
        $runRoot=[IO.Path]::GetPathRoot($run)
        if ($toolRoot -eq $runRoot -or $toolRoot.StartsWith('\\')) {
            if (!$script:mirrorNotice) { Show 'Respaldo en la unidad local. Para una segunda copia, ejecutar desde otra unidad local escribible.'; $script:mirrorNotice=$true }
            return
        }
        $dest=Join-Path $packageRoot ('datos\Respaldos\'+$env:COMPUTERNAME+'-'+(Split-Path $run -Leaf))
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        foreach ($file in Get-ChildItem -LiteralPath $run -Recurse -File) {
            $relative=$file.FullName.Substring($run.Length).TrimStart('\')
            $copy=Join-Path $dest $relative
            New-Item -ItemType Directory -Path (Split-Path $copy -Parent) -Force | Out-Null
            [void](Copy-Stable $file.FullName $copy)
        }
        $script:mirrorPath=$dest
        Show "Segunda copia verificada en otra unidad: $dest"
    } catch { Show "No se pudo completar la segunda copia: $($_.Exception.Message). El respaldo local se conserva." }
}
function Add-PolicyIssue($source,[string]$reason) {
    $script:policyIssues += [pscustomobject]@{Source=$source.Path; Scope=$source.Scope; Hive=$source.Hive; Reason=$reason; Action='CONSERVADO; requiere revision'}
    Log "POLITICA OMITIDA: $($source.Path) | $reason"
}
function Read-Recovery([string]$path) {
    foreach ($candidate in @($path,($path+'.anterior'))) {
        if (!(Test-Path -LiteralPath $candidate)) { continue }
        try {
            $data=Get-Content -LiteralPath $candidate -Raw | ConvertFrom-Json
            if ($data.Format -notin @(3,4,5) -or !$data.Computer -or !$data.State) { throw 'Indice de recuperacion incompleto.' }
            if ($candidate -ne $path) { Show "Se usa el indice anterior conservado: $candidate" }
            return $data
        } catch { Log "Indice no legible $candidate : $($_.Exception.Message)" }
    }
    throw 'No se pudo leer el indice actual ni su copia anterior. Conservar respaldos para revision manual.'
}
function Recovery-Pending {
    foreach ($folder in @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 25)) {
        $path=Join-Path $folder.FullName 'RESTAURAR.json'
        if (!(Test-Path -LiteralPath $path)) { continue }
        try {
            $old=Read-Recovery $path
            if ($old.State -in @('APLICANDO','REVERSION_PARCIAL','ERROR_APLICACION')) {
                Show "Hay una transaccion inconclusa: $path"
                Show 'Usa utilidades\RESTAURAR.cmd con ese archivo antes de iniciar otra reparacion.'
                return $true
            }
        } catch { Show "No se pudo leer el historial $path. Requiere revision antes de nuevas reparaciones."; return $true }
    }
    return $false
}
function Revert-Changes($backup,[string]$manifestFile) {
    $failures=@()
    if ($backup.PSObject.Properties.Name -contains 'Extras') {
        try { $failures+=@(Restore-Extras $backup.Extras) } catch { $failures+="Recuperacion complementaria: $($_.Exception.Message)" }
    }
    foreach ($file in @($backup.Files)) {
        try {
            if (!(Approved-PolicyPath $file.Target)) { throw 'Destino no permitido.' }
            $now=$null
            if (Test-Path -LiteralPath $file.Target) { $now=(Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash }
            if ($file.Existed -and $now -eq $file.BeforeHash) { continue }
            if (!$file.Existed -and !$now) { continue }
            if ($now -ne $file.AfterHash) { throw 'Contenido diferente al original y al aplicado; conflicto conservado.' }
            if ($file.Existed) {
                $backupPath=$null
                $relativeBackup=Join-Path (Split-Path $manifestFile -Parent) ('Respaldo\'+[IO.Path]::GetFileName($file.Backup))
                foreach ($candidate in @($relativeBackup,$file.Backup)) {
                    if ((Test-Path -LiteralPath $candidate) -and (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash -eq $file.BeforeHash) { $backupPath=$candidate; break }
                }
                if (!$backupPath) { throw 'Respaldo incompleto o alterado.' }
                Atomic-File $backupPath $file.Target
                if ((Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash -ne $file.BeforeHash) { throw 'Restauracion no coincide.' }
            } else { Remove-Item -LiteralPath $file.Target }
            Journal 'REVERTIR_ARCHIVO' $file.Target 'OK'
        } catch { $failures+="$($file.Target): $($_.Exception.Message)" }
    }
    foreach ($item in @($backup.Registry)) {
        try {
            if (!$allowed.ContainsKey(($item.Path+'|'+$item.Name)) -or $item.Kind -notin @('DWord','String')) { throw 'Valor fuera del alcance.' }
            if ($item.Path -like 'HKCU:*' -and $backup.UserSid -ne $sid) { throw 'Se requiere el usuario original.' }
            $present=$false; $key=$null
            if (Test-Path -LiteralPath $item.Path) { $key=Get-Item -LiteralPath $item.Path; $present=$key.GetValueNames() -contains $item.Name }
            if ($present) {
                $current=$key.GetValue($item.Name)
                if ($key.GetValueKind($item.Name).ToString() -eq $item.Kind -and $current -ceq $item.Value) { continue }
                # Si gpupdate ya aplico la politica preparada, puede existir 0/cadena vacia.
                if (($item.Kind -eq 'DWord' -and $current -ne 0) -or ($item.Kind -eq 'String' -and $current -cne '')) { throw 'Cambio posterior en el registro; conflicto conservado.' }
                if ($key.GetValueKind($item.Name).ToString() -ne $item.Kind) { throw 'Tipo posterior diferente; conflicto conservado.' }
            }
            if (!(Test-Path -LiteralPath $item.Path)) { New-Item -Path $item.Path -Force | Out-Null }
            $value=$item.Value; if ($item.Kind -eq 'DWord') { $value=[int]$value }
            New-ItemProperty -LiteralPath $item.Path -Name $item.Name -PropertyType $item.Kind -Value $value -Force | Out-Null
            if ((Get-Item -LiteralPath $item.Path).GetValue($item.Name) -cne $value) { throw 'Registro restaurado no coincide.' }
            Journal 'REVERTIR_REGISTRO' ($item.Path+'|'+$item.Name) 'OK'
        } catch { $failures+="$($item.Path)/$($item.Name): $($_.Exception.Message)" }
    }
    $backup.State='RESTAURADO'
    if ($failures.Count) { $backup.State='REVERSION_PARCIAL' }
    Save-Json $backup $manifestFile
    if ($failures.Count) { foreach ($failure in $failures) { Show "REQUIERE REVISION: $failure" }; return $false }
    return $true
}


function Banner {
    . (Join-Path $PSScriptRoot 'Modules\ConsoleCore.ps1')
    UI-Title
    Log 'LabPolicy CLI 8.2 | Asistente de diagnóstico y recuperación'
    Log 'Creado por Joshtin Yael Cortes López'
}
function Stage([int]$number,[string]$label) {
    if ($Mode -eq 'Diagnostic') { LP-Section $label; Log $label; return }
    $completed=''.PadLeft($number,'#')
    $remaining=''.PadLeft((6-$number),'-')
    Write-Host "`n +--------------------------------------------------------------------+" -ForegroundColor DarkCyan
    Write-Host " | [$completed$remaining] PASO $number DE 6: $label" -ForegroundColor Cyan
    Write-Host ' +--------------------------------------------------------------------+' -ForegroundColor DarkCyan
    Log "PASO $number : $label"
}
function Show([string]$message) {
    if ($Mode -eq 'Restore') { Write-Host " $message" }
    else {
        $color='Gray'
        if ($message -match '^(Fallo|No se pudo|OPERACION DETENIDA|Reversion parcial)') { $color='Red' }
        elseif ($message -match 'pendiente|incomplet|cancelad|omit|cambio de cuenta|no se obtuvo|administracion central') { $color='Yellow' }
        elseif ($message -match 'verificada') { $color='Green' }
        LP-Line $message $color
    }
    Log $message
}
function Load-Editor {
    Import-Module (Join-Path $PSScriptRoot 'Modules\PolicyFileEditor\PolicyFileEditor.psd1') -Global -ErrorAction Stop
}
function Validate-PolicyFile([string]$path) {
    # Validacion independiente: el editor puede tolerar archivos truncados.
    $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $reader=New-Object IO.BinaryReader($stream)
    try {
        if ($stream.Length -lt 8 -or $stream.Length -gt 67108864) { throw 'Tamano POL no admitido.' }
        $signature=$reader.ReadBytes(4)
        $version=$reader.ReadUInt32()
        $signatureText=[Text.Encoding]::ASCII.GetString($signature)
        if ($signatureText -cne 'PReg' -or $version -ne 1) { throw "Archivo POL no interpretable: cabecera=$([BitConverter]::ToString($signature)), version=$version, archivo=$path. Esto no demuestra una restriccion activa." }
        $readString={
            while ($true) {
                if ($stream.Length-$stream.Position -lt 2) { throw 'Cadena POL truncada.' }
                if ($reader.ReadUInt16() -eq 0) { break }
            }
        }
        while ($stream.Position -lt $stream.Length) {
            if ($reader.ReadUInt16() -ne 0x5b) { throw 'Inicio de registro POL invalido.' }
            & $readString
            if ($reader.ReadUInt16() -ne 0x3b) { throw 'Separador de clave POL invalido.' }
            & $readString
            if ($reader.ReadUInt16() -ne 0x3b) { throw 'Separador de nombre POL invalido.' }
            $type=$reader.ReadUInt32()
            if ($reader.ReadUInt16() -ne 0x3b) { throw 'Separador de tipo POL invalido.' }
            $size=$reader.ReadUInt32()
            if ($reader.ReadUInt16() -ne 0x3b) { throw 'Separador de tamano POL invalido.' }
            if ([long]$size -gt ($stream.Length-$stream.Position-2)) { throw 'Datos POL truncados.' }
            if (($type -eq 4 -and $size -ne 4) -or ($type -eq 11 -and $size -ne 8)) { throw 'Tamano numerico POL invalido.' }
            $data=$reader.ReadBytes([int]$size)
            if ($type -in @(1,2,7)) {
                if ($size -lt 2 -or $size%2 -ne 0 -or $data[$size-1] -ne 0 -or $data[$size-2] -ne 0) { throw 'Cadena de datos POL invalida.' }
            }
            if ($reader.ReadUInt16() -ne 0x5d) { throw 'Final de registro POL invalido.' }
        }
    } finally { $reader.Dispose(); $stream.Dispose() }
}
function Policy-Sources {
    $root=Join-Path $env:WINDIR 'System32\GroupPolicy'
    [pscustomobject]@{Path=(Join-Path $root 'Machine\Registry.pol'); Scope='Equipo'; Hive='HKLM'}
    [pscustomobject]@{Path=(Join-Path $root 'User\Registry.pol'); Scope='Todos los usuarios'; Hive='HKCU'}
    $users=Join-Path $env:WINDIR 'System32\GroupPolicyUsers'
    if (Test-Path -LiteralPath $users) {
        foreach ($folder in Get-ChildItem -LiteralPath $users -Directory) {
            if ($folder.Name -notmatch '^S-1-[0-9-]+$') { continue }
            $label=$folder.Name
            if ($label -eq 'S-1-5-32-544') { $label='Administradores' }
            elseif ($label -eq 'S-1-5-32-545') { $label='No administradores' }
            else {
                try {
                    $s=New-Object Security.Principal.SecurityIdentifier($folder.Name)
                    $label=$s.Translate([Security.Principal.NTAccount]).Value
                } catch { $label += ' (cuenta no identificada)' }
            }
            [pscustomobject]@{Path=(Join-Path $folder.FullName 'User\Registry.pol'); Scope=$label; Hive='HKCU'}
        }
    }
}
function Is-Restriction([string]$name,[string]$kind,$value) {
    if ($name -eq 'SettingsPageVisibility') { return $kind -eq 'String' -and ![string]::IsNullOrWhiteSpace([string]$value) }
    if ($kind -ne 'DWord') { return $false }
    if ($name -eq 'DownloadRestrictions') { return [long]$value -eq 3 }
    return [long]$value -eq 1 -or ($name -in @('DisableMSI','DisableCMD','DisableRegistryTools') -and [long]$value -eq 2)
}
function Scan-Policies {
    $script:policyIssues=@()
    $script:editorReady=$true
    try { Load-Editor } catch { $script:editorReady=$false; Log "Editor no disponible: $($_.Exception.Message)" }
    foreach ($source in @(Policy-Sources)) {
        try {
            if (!(Test-Path -LiteralPath $source.Path)) { continue }
            $copy=@($script:snapshot.Files | Where-Object { $_.Source -ieq $source.Path -and $_.Status -eq 'OK' })
            if ($copy.Count -ne 1) { throw 'No hay copia inicial verificada para este archivo.' }
            if (!$script:editorReady) { throw 'Componente editor no disponible; respaldo conservado.' }
            if ((Get-FileHash -LiteralPath $copy[0].Copy -Algorithm SHA256).Hash -ne $copy[0].Hash) { throw 'La copia inicial no coincide con su hash.' }
            Validate-PolicyFile $copy[0].Copy
            if ((Get-FileHash -LiteralPath $source.Path -Algorithm SHA256).Hash -ne $copy[0].Hash) { throw 'El origen cambio despues del respaldo inicial.' }
            $ini=Join-Path (Split-Path (Split-Path $source.Path -Parent) -Parent) 'gpt.ini'
            if (Test-Path -LiteralPath $ini) {
                $iniCopy=@($script:snapshot.Files | Where-Object { $_.Source -ieq $ini -and $_.Status -eq 'OK' })
                if ($iniCopy.Count -ne 1) { throw 'Falta respaldo de GPT.ini.' }
                $content=Get-Content -LiteralPath $iniCopy[0].Copy -Raw
                if ([regex]::Matches($content,'(?im)^\s*\[General\]\s*$').Count -ne 1 -or [regex]::Matches($content,'(?im)^\s*Version\s*=\s*\d+\s*$').Count -ne 1) { throw 'GPT.ini no reconocido; ambito conservado.' }
            }
            foreach ($entry in @(Get-PolicyFileEntry -Path $copy[0].Copy -All -ErrorAction Stop)) {
                if (!$allowed.ContainsKey(($source.Hive+':\'+$entry.Key+'|'+$entry.ValueName))) { continue }
                if (Is-Restriction $entry.ValueName $entry.Type.ToString() $entry.Data) {
                    [pscustomobject]@{Source=$source.Path; SourceHash=$copy[0].Hash; Scope=$source.Scope; Key=$entry.Key; Name=$entry.ValueName; Kind=$entry.Type.ToString(); Value=$entry.Data}
                }
            }
        } catch { Add-PolicyIssue $source $_.Exception.Message }
    }
    $script:policyIssues | Export-Csv -LiteralPath (Join-Path $run 'AMBITOS_PENDIENTES.csv') -NoTypeInformation -Encoding utf8
}
function Approved-PolicyPath([string]$path) {
    $full=[IO.Path]::GetFullPath($path)
    $root=[IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32\GroupPolicy'))
    if ($full -ieq (Join-Path $root 'gpt.ini') -or $full -ieq (Join-Path $root 'Machine\Registry.pol') -or $full -ieq (Join-Path $root 'User\Registry.pol')) { return $true }
    $userRoot=[regex]::Escape([IO.Path]::GetFullPath((Join-Path $env:WINDIR 'System32\GroupPolicyUsers')))
    return $full -match ('^' + $userRoot + '\\S-1-[0-9-]+\\(?:gpt\.ini|User\\Registry\.pol)$')
}
function Save-Manifest { Save-Json $script:manifest $script:manifestPath }
function Backup-PolicyFile([string]$target,[string]$staged) {
    if (!(Approved-PolicyPath $target)) { throw "Destino fuera de alcance: $target" }
    $exists=Test-Path -LiteralPath $target
    $backup=Join-Path $run ('Respaldo\' + [guid]::NewGuid().ToString('N') + '.bin')
    $hash=$null
    if ($exists) {
        Copy-Item -LiteralPath $target -Destination $backup
        $hash=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
        if ((Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash -ne $hash) { throw 'No coincide el respaldo.' }
    }
    [pscustomobject]@{Target=$target; Existed=$exists; Backup=$backup; BeforeHash=$hash; AfterHash=((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash); Staged=$staged}
}
function Atomic-File([string]$source,[string]$target) {
    $temp=$target + '.rtics-' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::Copy($source,$temp,$false)
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($temp,$target,[System.Management.Automation.Language.NullString]::Value) }
        else { [IO.File]::Move($temp,$target) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function Build-Backup($policyPlan,$registryPlan) {
    New-Item -ItemType Directory -Path (Join-Path $run 'Respaldo') -Force | Out-Null
    $script:manifestPath=Join-Path $run 'RESTAURAR.json'
    $script:manifest=[pscustomobject]@{Format=3; Computer=$env:COMPUTERNAME; UserSid=$sid; Date=(Get-Date -Format o); Files=@(); Registry=@($registryPlan); State='PREPARANDO'}
    $destinations=@{}
    $roots=@{}
    $originalHashes=@{}
    foreach ($group in @($policyPlan | Group-Object Source)) {
        $target=$group.Name
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $group.Group[0].SourceHash) { throw 'Politica modificada durante la revision. No se aplico nada.' }
        $relative=$target.Substring($env:WINDIR.Length).TrimStart('\')
        $stage=Join-Path (Join-Path $run 'Preparacion') $relative
        New-Item -ItemType Directory -Path (Split-Path $stage -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $target -Destination $stage
        if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $group.Group[0].SourceHash) { throw 'La politica cambio al copiarla. No se aplico nada.' }
        $originalHashes[$target]=$group.Group[0].SourceHash
        $gpoRoot=Split-Path (Split-Path $target -Parent) -Parent
        $stageRoot=Split-Path (Split-Path $stage -Parent) -Parent
        $ini=Join-Path $gpoRoot 'gpt.ini'; $stageIni=Join-Path $stageRoot 'gpt.ini'
        if (!$roots.ContainsKey($ini)) {
            $originalHashes[$ini]=$null
            if (Test-Path -LiteralPath $ini) {
                $originalHashes[$ini]=(Get-FileHash -LiteralPath $ini -Algorithm SHA256).Hash
                Copy-Item -LiteralPath $ini -Destination $stageIni
                if ((Get-FileHash -LiteralPath $stageIni -Algorithm SHA256).Hash -ne $originalHashes[$ini]) { throw 'GPT.ini cambio al copiarlo.' }
                $content=Get-Content -LiteralPath $stageIni -Raw
                if ([regex]::Matches($content,'(?im)^\s*\[General\]\s*$').Count -ne 1 -or [regex]::Matches($content,'(?im)^\s*Version\s*=\s*\d+\s*$').Count -ne 1) { throw 'GPT.ini no tiene una estructura reconocida. Revision manual.' }
            }
            $roots[$ini]=$stageIni
        }
        foreach ($item in $group.Group) {
            $newValue=0; if ($item.Kind -eq 'String') { $newValue='' }
            Set-PolicyFileEntry -Path $stage -Key $item.Key -ValueName $item.Name -Data $newValue -Type $item.Kind -ErrorAction Stop
            $check=Get-PolicyFileEntry -Path $stage -Key $item.Key -ValueName $item.Name
            if ($null -eq $check -or $check.Data -cne $newValue) { throw 'La politica preparada no paso la verificacion.' }
        }
        Validate-PolicyFile $stage
        # Comparacion semantica de las entradas ajenas a la lista seleccionada.
        $before=@(Get-PolicyFileEntry -Path $target -All)
        $after=@(Get-PolicyFileEntry -Path $stage -All)
        if ($before.Count -ne $after.Count) { throw 'Cambio inesperado en el numero de entradas.' }
        foreach ($entry in $before) {
            if (@($group.Group | Where-Object { $_.Key -ieq $entry.Key -and $_.Name -ieq $entry.ValueName }).Count) { continue }
            $other=@($after | Where-Object { $_.Key -ieq $entry.Key -and $_.ValueName -ieq $entry.ValueName })
            if ($other.Count -ne 1 -or $entry.Type -ne $other[0].Type -or (ConvertTo-Json -InputObject $entry.Data -Compress) -cne (ConvertTo-Json -InputObject $other[0].Data -Compress)) { throw 'La preparacion alteraria una entrada ajena al plan.' }
        }
        $destinations[$target]=$stage
    }
    foreach ($ini in $roots.Keys) { $destinations[$ini]=$roots[$ini] }
    foreach ($target in $destinations.Keys) {
        $record=Backup-PolicyFile $target $destinations[$target]
        if ($record.BeforeHash -ne $originalHashes[$target]) { throw 'Cambio concurrente durante el respaldo. No se aplico nada.' }
        $script:manifest.Files += $record
    }
    foreach ($item in $registryPlan) {
        $key=Get-Item -LiteralPath $item.Path
        if ($key.GetValueKind($item.Name).ToString() -ne $item.Kind -or $key.GetValue($item.Name) -cne $item.Value) { throw 'El registro cambio durante la revision. No se aplico nada.' }
    }
    $script:manifest.State='RESPALDO_COMPLETO'
    Save-Manifest
    $policyPlan | Export-Csv -LiteralPath (Join-Path $run 'PLAN_GPO.csv') -NoTypeInformation -Encoding utf8
    $registryPlan | Export-Csv -LiteralPath (Join-Path $run 'PLAN_REGISTRO.csv') -NoTypeInformation -Encoding utf8
}
function Apply-Plan($policyPlan) {
    if ($script:manifest.PSObject.Properties.Name -contains 'Extras') { Preflight-Extras $script:manifest.Extras }
    # Comprobar todos los archivos antes de la primera escritura en Windows.
    foreach ($file in $script:manifest.Files) {
        if ($file.Existed) {
            if ((Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash -ne $file.BeforeHash) { throw 'Cambio concurrente. No se inicia la reparacion.' }
        } elseif (Test-Path -LiteralPath $file.Target) { throw 'Aparecio una politica nueva. No se inicia la reparacion.' }
    }
    $script:manifest.State='APLICANDO'; Save-Manifest
    foreach ($file in @($script:manifest.Files | Sort-Object @{Expression={ if ($_.Target -like '*\gpt.ini') {1} else {0} }})) {
        if ((Get-FileHash -LiteralPath $file.Staged -Algorithm SHA256).Hash -ne $file.AfterHash) { throw 'La preparacion fue alterada antes de aplicar.' }
        if ($file.Existed) {
            if ((Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash -ne $file.BeforeHash) { throw 'Cambio concurrente antes de escribir un archivo.' }
        } elseif (Test-Path -LiteralPath $file.Target) { throw 'Aparecio un archivo antes de aplicar.' }
        $script:mutationStarted=$true
        Journal 'ESCRIBIR_ARCHIVO' $file.Target 'INICIO'
        Atomic-File $file.Staged $file.Target
        if ((Get-FileHash -LiteralPath $file.Target -Algorithm SHA256).Hash -ne $file.AfterHash) { throw 'No coincide un archivo aplicado.' }
        LP-Line "[ARCHIVO VERIFICADO] $($file.Target)" Green
        Journal 'ESCRIBIR_ARCHIVO' $file.Target 'VERIFICADO'
        Log "Archivo aplicado y verificado: $($file.Target)"
    }
    foreach ($item in $script:manifest.Registry) {
        $key=Get-Item -LiteralPath $item.Path
        if ($key.GetValueNames() -notcontains $item.Name) { Log "Valor ya retirado: $($item.Name)"; continue }
        if ($key.GetValueKind($item.Name).ToString() -ne $item.Kind -or $key.GetValue($item.Name) -cne $item.Value) { throw 'Cambio concurrente de registro. Consulta el respaldo.' }
        $script:mutationStarted=$true
        Journal 'RETIRAR_VALOR' ($item.Path+'|'+$item.Name) 'INICIO'
        Remove-ItemProperty -LiteralPath $item.Path -Name $item.Name
        if ((Get-Item -LiteralPath $item.Path).GetValueNames() -contains $item.Name) { throw 'El valor retirado sigue presente.' }
        LP-Line "[VALOR RETIRADO] $($item.Path) / $($item.Name)" Green
        Journal 'RETIRAR_VALOR' ($item.Path+'|'+$item.Name) 'VERIFICADO'
        Log "Valor residual retirado: $($item.Path) / $($item.Name)"
    }
    foreach ($item in $policyPlan) {
        $check=Get-PolicyFileEntry -Path $item.Source -Key $item.Key -ValueName $item.Name
        $goal=0
        if ($item.Kind -eq 'String') { $goal='' }
        if ($null -eq $check -or $null -eq $check.Data -or $check.Type.ToString() -ne $item.Kind -or $check.Data -cne $goal) { throw "Verificación fallida: $($item.Source) / $($item.Name)" }
    }
    if ($script:manifest.PSObject.Properties.Name -contains 'Extras') { Apply-Extras $script:manifest.Extras }
    $script:manifest.State='APLICADO'; Save-Manifest
}
function Restore-Session {
    if (!$admin) { throw 'Restaurar requiere elevacion. Usa utilidades\RESTAURAR.cmd como administrador.' }
    $path=(Read-Host 'Pega la ruta de RESTAURAR.json').Trim('"')
    $backup=Read-Recovery $path
    if ($backup.Format -notin @(3,4,5) -or $backup.Computer -ne $env:COMPUTERNAME) { throw 'Respaldo de otro equipo o formato no reconocido.' }
    Show "Se intentara reponer cada cambio de $($backup.Date). Los conflictos se conservan y se informan."
    if ((Read-Host 'Escribe RESTAURAR para continuar') -cne 'RESTAURAR') { Show 'Cancelado.'; return }
    $script:mutationStarted=$true
    if (Revert-Changes $backup $path) {
        Show 'Contenido anterior restaurado y verificado. Actualizando directivas...'
        Native 'gpupdate.exe' '/force /wait:15' 25
        Show 'Guardar trabajo y cerrar/abrir sesion en el usuario afectado para comprobar.'
    } else { Show 'Restauracion parcial: consulta INFORME.txt y conserva el respaldo.' }
}
function Wizard {
    if (Recovery-Pending) { return }
    Stage 2 'RESPALDO INICIAL Y DIAGNÓSTICO'
    Show 'Guardando las directivas locales y los valores conocidos antes de analizarlos...'
    Early-Backup
    $script:extraInventory=@(Find-Extras)
    Save-Json $script:extraInventory (Join-Path $run 'COMPLEMENTARIOS_INICIAL.json')
    Show 'Revisando permisos, grupos y configuración local...'
    Diagnose
    Stage 3 'PLAN DE CAMBIOS Y ALTERNATIVAS'
    $policyPlan=@(Scan-Policies)
    LP-Report $policyPlan
    $registryReadFailures=@($script:snapshot.Registry | Where-Object { $_.Status -ne 'OK' })
    $blockedHives=@($script:policyIssues | Select-Object -ExpandProperty Hive -Unique)
    $blockedHives+=@($registryReadFailures | ForEach-Object { $_.Path.Split(':')[0] } | Select-Object -Unique)
    if (!$script:snapshot.Complete) { $blockedHives=@('HKLM','HKCU') }
    $registryPlan=@($script:found | Where-Object {
        ($_.Path.Split(':')[0] -notin $blockedHives) -and (($_.Path -like 'HKLM:*' -and $admin) -or ($_.Path -like 'HKCU:*' -and $sameUser))
    })
    if ($script:policyIssues.Count) { LP-Line 'Los archivos sin verificar quedan fuera del plan.' Yellow }
    if (!$sameUser) { Show 'La elevacion cambio de cuenta. No se modifica el registro HKCU del usuario inicial.' }
    if ($registryReadFailures.Count) { Show "Lecturas de registro no disponibles: $($registryReadFailures.Count). Se omite su ambito y queda pendiente." }
    if ($script:managed -or $script:managementUnknown) { Show 'Hay indicios de administracion central o comprobacion incompleta; solo se aborda el origen LOCAL autorizado.' }
    if (!$script:managed -and !$script:managementUnknown -and $script:snapshot.Complete) {
        $script:extraInventory+=@(Direct-PolicyExtras $blockedHives)
    } elseif ($blockedHives.Count) {
        LP-Line '[OMITIDO] Se conservan los valores de origen incierto en ámbitos sin verificar.' Yellow
    }
    LP-Section 'SELECCIÓN | Ningún cambio está marcado de antemano'
    $list=@(LP-Plan $policyPlan $registryPlan $script:extraInventory)
    if (!$list.Count) { LP-Line 'No hay cambios disponibles con la información obtenida.' Yellow; Mirror-Session; return }
    LP-Line 'Archivo y Registro son destinos distintos. Una regla local puede volver a imponer un valor.'
    LP-Line 'Los complementos pueden afectar a otros usuarios, servicios o conexiones. Revise su alcance.' Yellow
    LP-Preview $list
    $selected=@(LP-Choose $list)
    if (!$selected.Count) { Show 'Cancelado. Se conserva el diagnóstico sin modificar Windows.'; Mirror-Session; return }
    $policyPlan=@($selected | Where-Object Type -eq 'Archivo' | ForEach-Object { $_.Data })
    $registryPlan=@($selected | Where-Object Type -eq 'Registro' | ForEach-Object { $_.Data })
    $selectedExtras=@($selected | Where-Object Type -eq 'Complemento' | ForEach-Object { $_.Data })
    LP-Section 'CONFIRMACIÓN | Solo se prepararán estos cambios'
    LP-Preview $selected
    LP-Line 'Se guardará RESTAURAR.json antes de escribir. Las reglas de grupo afectan a todos sus destinatarios.' Yellow
    LP-Line 'La actualización general puede procesar otras directivas pendientes.' Yellow
    $refresh=((Read-Host '  Escriba ACTUALIZAR para autorizar gpupdate después del cambio o Enter para omitir') -ceq 'ACTUALIZAR')
    if ($refresh) { LP-Line '[AUTORIZADA] Actualización general tras aplicar el plan.' Yellow }
    else { LP-Line '[OMITIDA] No se forzará la actualización general.' }
    if ((Read-Host 'Escriba REPARAR para aplicar la selección o Enter para cancelar') -cne 'REPARAR') { Show 'Cancelado. Respaldo inicial conservado; Windows no modificado.'; Mirror-Session; return }
    Stage 4 'PREPARACIÓN Y RESPALDO DE LA TRANSACCIÓN'
    Build-Backup $policyPlan $registryPlan
    $script:manifest.Format=5
    $script:manifest | Add-Member -NotePropertyName Extras -NotePropertyValue $selectedExtras -Force
    Preflight-Extras $selectedExtras
    Save-Manifest
    $savedHash=(Get-FileHash -LiteralPath $script:manifestPath -Algorithm SHA256).Hash
    $stored=Get-Content -LiteralPath $script:manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($stored.State -ne 'RESPALDO_COMPLETO' -or $stored.Format -ne 5 -or
        $stored.Registry.Count -ne $registryPlan.Count -or $stored.Extras.Count -ne $selectedExtras.Count -or
        $stored.Files.Count -ne $script:manifest.Files.Count) { throw 'Índice de recuperación incompleto. Se cancela antes de escribir.' }
    if ((Get-FileHash -LiteralPath $script:manifestPath -Algorithm SHA256).Hash -ne $savedHash) { throw 'El índice cambió durante la verificación.' }
    Show "Recuperación de esta transacción: $script:manifestPath"
    Mirror-Session
    Stage 5 'APLICACIÓN CON RECUPERACIÓN'
    try { Apply-Plan $policyPlan }
    catch {
        Show "Fallo al aplicar: $($_.Exception.Message)"
        if ($script:mutationStarted) {
            Show 'Se intentara revertir automaticamente cada cambio comprobable de esta transaccion...'
            try {
                if (Revert-Changes $script:manifest $script:manifestPath) { Show 'Reversion completada y verificada.' }
                else { Show 'Reversion parcial: conserva el respaldo y revisa los conflictos del informe.' }
            } catch { Show "No se pudo completar la reversion: $($_.Exception.Message). Usar utilidades\RESTAURAR.cmd." }
        } else {
            Show 'No se inicio la escritura de cambios en Windows.'
            $script:manifest.State='CANCELADO_SIN_CAMBIOS'; Save-Manifest
        }
        Mirror-Session
        return
    }
    $refreshExit=$null
    if ($refresh) {
        Native 'gpupdate.exe' '/force /wait:15' 25
        $refreshExit=$script:LastNativeExit
    }
    Stage 6 'VERIFICACIÓN Y RESULTADOS'
    $pending=@(LP-PostCheck $selected)
    $refreshPending=($refresh -and $refreshExit -ne 0) -or (!$refresh -and $policyPlan.Count)
    if ($pending.Count -or $refreshPending -or $script:policyIssues.Count -or !$script:snapshot.Complete -or $script:extraIssues.Count) {
        $script:manifest.State='APLICADO_CON_PENDIENTES'
        LP-Line '[PENDIENTE] Revise las diferencias, las consultas incompletas y la actualización de directivas.' Yellow
    } else {
        $script:manifest.State='VERIFICADO_ARCHIVOS'
        LP-Line '[VERIFICADO] Los destinos seleccionados coinciden con el plan.' Green
    }
    Save-Manifest
    Log "Verificación posterior: pendientes=$($pending -join ','); actualización autorizada=$refresh; código=$refreshExit"
    if ($refresh -and $refreshExit -ne 0) { LP-Line "[ERROR] Actualización de directivas incompleta. Código: $refreshExit" Red }
    LP-Line '[PRUEBA PENDIENTE] Compruebe la función en la cuenta afectada con [5]. Una directiva central puede reaplicarse.' Yellow
    LP-Line 'Vuelva a abrir la aplicación. Puede requerirse cerrar sesión o reiniciar; no se ha confirmado ni programado un reinicio.'
    Mirror-Session

}
try {
    . (Join-Path $PSScriptRoot 'Modules\Restrictions.ps1')
    . (Join-Path $PSScriptRoot 'Modules\AdvancedDiagnostics.ps1')
    if ($Mode -ne 'Restore') { . (Join-Path $PSScriptRoot 'Modules\PolicyView.ps1') }
    Banner
    if ($Mode -eq 'Diagnostic') { LP-Section '[1] Diagnóstico de restricciones y respaldo | Solo lectura de Windows' }
    if ($Mode -eq 'Wizard') { LP-Section '[2] Desbloqueo de restricciones | Requiere selección y confirmación' }
    Stage 1 'PERMISOS Y PREPARACION'
    Show "Cuenta: $($identity.Name) | Administrador efectivo: $admin"
    if ($InitialReportPath) { Show "Evidencia del usuario antes de elevar: $InitialReportPath" }
    if (!$admin -and $Mode -ne 'Diagnostic') {
        Show 'Se solicitara la elevacion habitual de Windows. No se guardan credenciales.'
        # Evidencia del usuario inicial, antes de una posible elevacion con otra cuenta.
        Log "Usuario inicial: $($identity.Name) | SID: $sid"
        Native 'whoami.exe' '/groups'
        Log (@(Candidates) | Format-Table -AutoSize | Out-String -Width 200)
        $argsText='-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Mode '+$Mode+' -ExpectedUserSid "'+$ExpectedUserSid+'" -InitialReportPath "'+$report+'"'
        try {
            $p=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsText -Verb RunAs -PassThru
            Show "Continúa en la nueva ventana de LabPolicy CLI. Evidencia inicial: $report"
            exit 0
        } catch {
            Show 'No se obtuvo elevacion. Se generara solo el diagnostico; no se intentara reparar.'
            Diagnose
        }
    } elseif ($Mode -eq 'Diagnostic') {
        Stage 2 'RESPALDO Y DIAGNÓSTICO SIN REPARACIONES'
        Early-Backup
        $script:extraInventory=@(Find-Extras)
        Save-Json $script:extraInventory (Join-Path $run 'COMPLEMENTARIOS_INICIAL.json')
        Diagnose
        $matchesLocal=@(Scan-Policies)
        LP-Report $matchesLocal
        $matchesLocal | Export-Csv -LiteralPath (Join-Path $run 'GPO_DETECTADAS.csv') -NoTypeInformation -Encoding utf8
        LP-Line "Consultas complementarias: $($script:extraInventory.Count) elementos para revisar." White
        foreach ($extra in $script:extraInventory) { LP-Line "[SOLO LECTURA] $($extra.Kind) | $($extra.Target) | Propuesta opcional: $($extra.Detail)" }
        Show 'Diagnóstico terminado. No se modificaron directivas. El inventario adicional se guardará por separado.'
        Mirror-Session
    } elseif ($Mode -eq 'Restore') { Restore-Session }
    else { Wizard }
} catch {
    Show "OPERACION DETENIDA: $($_.Exception.Message)"
    if ($script:mutationStarted) { Show 'Se inicio una transaccion: consulta su estado y el diario antes de repetir.' }
    else { Show 'No se inicio la aplicacion de cambios en Windows. Se conservan las copias disponibles.' }
    if ($script:manifestPath -and (Test-Path -LiteralPath $script:manifestPath)) { Show "Para revisar o restaurar: $script:manifestPath" }
}
Show "Resultados: $run"
[void](Read-Host 'Enter para cerrar')
