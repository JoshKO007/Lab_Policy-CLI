# Catálogo cerrado. El ámbito se presenta antes de escribir. No modifica cuentas.
function Policy-Catalog {
    @(
        [pscustomobject]@{Id=1;Title='Configuración y Panel de control';Scope='User';Sub='Software\Microsoft\Windows\CurrentVersion\Policies\Explorer';Name='NoControlPanel';Block=1;Note='Usuario elegido. Cerrar y volver a abrir Configuración.'},
        [pscustomobject]@{Id=2;Title='Administrador de tareas';Scope='User';Sub='Software\Microsoft\Windows\CurrentVersion\Policies\System';Name='DisableTaskMgr';Block=1;Note='No cambia cuentas ni privilegios de administrador.'},
        [pscustomobject]@{Id=3;Title='Descargas desde Edge';Scope='User';Sub='Software\Policies\Microsoft\Edge';Name='DownloadRestrictions';Block=3;Note='No cubre otros programas, guardar página ni imprimir PDF. Confirmar en edge://policy.'},
        [pscustomobject]@{Id=4;Title='Descargas desde Chrome';Scope='User';Sub='Software\Policies\Google\Chrome';Name='DownloadRestrictions';Block=3;Note='No cubre otros programas, guardar página ni imprimir PDF. Confirmar en chrome://policy.'},
        [pscustomobject]@{Id=5;Title='Instalación Windows Installer (MSI)';Scope='Machine';Sub='Software\Policies\Microsoft\Windows\Installer';Name='DisableMSI';Block=2;Note='TODO EL EQUIPO, también reparaciones MSI. No bloquea todos los EXE, portables ni Store.'},
        [pscustomobject]@{Id=6;Title='Menú Ejecutar (Win+R)';Scope='User';Sub='Software\Microsoft\Windows\CurrentVersion\Policies\Explorer';Name='NoRun';Block=1;Note='No es una lista de aplicaciones permitidas.'},
        [pscustomobject]@{Id=7;Title='Editor del Registro';Scope='User';Sub='Software\Microsoft\Windows\CurrentVersion\Policies\System';Name='DisableRegistryTools';Block=1;Note='Bloquea regedit para el usuario; recuperación por PowerShell permanece disponible.'},
        [pscustomobject]@{Id=8;Title='Acceso a almacenamiento extraíble';Scope='Machine';Sub='Software\Policies\Microsoft\Windows\RemovableStorageDevices';Name='Deny_All';Block=1;Note='TODO EL EQUIPO. Puede cortar acceso al USB de LabPolicy CLI. Copiar paquete y respaldos al disco local antes.'},
        [pscustomobject]@{Id=9;Title='Escritura en discos extraíbles';Scope='User';Sub='Software\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}';Name='Deny_Write';Block=1;Note='Clase de discos extraíbles. Puede requerir reconectar el dispositivo.'}
    )
}
function Policy-Target($item,[string]$targetSid) {
    if ($item.Scope -eq 'Machine') { return 'Registry::HKEY_LOCAL_MACHINE\'+$item.Sub }
    if ($targetSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw 'SID de usuario local/dominio no admitido.' }
    return 'Registry::HKEY_USERS\'+$targetSid+'\'+$item.Sub
}
function Read-PolicyValue([string]$path,[string]$name) {
    if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) { return [pscustomobject]@{Present=$false;Kind='DWord';Value=$null} }
    $key=Get-Item -LiteralPath $path -ErrorAction Stop
    if ($key.GetValueNames() -notcontains $name) { return [pscustomobject]@{Present=$false;Kind='DWord';Value=$null} }
    $kind=$key.GetValueKind($name).ToString()
    if ($kind -ne 'DWord') { throw "Tipo inesperado $kind. Se conserva para revisión." }
    $value=[long]$key.GetValue($name)
    # Catálogo de políticas usa valores pequeños. No reinterpretar un DWORD arbitrario.
    if ($value -lt 0 -or $value -gt 2147483647) { throw 'Valor DWORD fuera del rango admitido.' }
    return [pscustomobject]@{Present=$true;Kind='DWord';Value=$value}
}
function Same-PolicyValue($a,$b) {
    return ([bool]$a.Present -eq [bool]$b.Present -and (!$a.Present -or ($a.Kind -eq $b.Kind -and [long]$a.Value -eq [long]$b.Value)))
}
function Validate-PolicyOperation($op) {
    if ($op.State -notin @('PLANIFICADO','INICIADO','APLICADO','RESTAURADO')) { throw 'Estado de operación no reconocido.' }
    $item=@(Policy-Catalog | Where-Object { $_.Id -eq $op.Id })
    if ($item.Count -ne 1 -or $op.Name -cne $item[0].Name -or $op.Path -ine (Policy-Target $item[0] $op.UserSid)) { throw 'Destino fuera del catálogo.' }
    foreach ($state in @($op.Before,$op.After)) {
        if ($state.Present -isnot [bool] -or $state.Kind -ne 'DWord') { throw 'Estado de registro no válido.' }
        if ($state.Present -and ($null -eq $state.Value -or [long]$state.Value -lt 0 -or [long]$state.Value -gt 2147483647)) { throw 'Dato de respaldo no válido.' }
    }
    if ($op.After.Present -and [long]$op.After.Value -ne [long]$item[0].Block) { throw 'Valor de bloqueo fuera del catálogo.' }
    if ($item[0].Scope -eq 'User' -and !(Test-Path -LiteralPath ('Registry::HKEY_USERS\'+$op.UserSid) -ErrorAction Stop)) { throw 'Perfil no cargado. Inicia sesión con el usuario objetivo antes de aplicar/restaurar.' }
}
function Set-PolicyValue($op,$state) {
    Validate-PolicyOperation $op
    if ($state.Present) {
        if (!(Test-Path -LiteralPath $op.Path)) { [void](New-Item -Path $op.Path -Force) }
        [void](New-ItemProperty -LiteralPath $op.Path -Name $op.Name -PropertyType DWord -Value ([int]$state.Value) -Force)
    } elseif (Test-Path -LiteralPath $op.Path) {
        $key=Get-Item -LiteralPath $op.Path
        if ($key.GetValueNames() -contains $op.Name) { Remove-ItemProperty -LiteralPath $op.Path -Name $op.Name -ErrorAction Stop }
    }
}
function Restore-PolicyTransaction($tx,[string]$path) {
    if ($tx.Format -ne 'RTICS-POLICY-1' -or $tx.Computer -ine $env:COMPUTERNAME) { throw 'Respaldo incompatible o de otro equipo.' }
    # Validar TODOS los destinos antes de realizar cualquier restauración.
    foreach ($op in @($tx.Operations)) { Validate-PolicyOperation $op }
    $conflicts=@();$ops=@($tx.Operations);[array]::Reverse($ops)
    foreach ($op in $ops) {
        if ($op.State -eq 'PLANIFICADO') { continue }
        try {
            $now=Read-PolicyValue $op.Path $op.Name
            if (Same-PolicyValue $now $op.Before) { continue }
            if (!(Same-PolicyValue $now $op.After)) { throw 'Cambio posterior detectado: se conserva.' }
            Set-PolicyValue $op $op.Before
            if (!(Same-PolicyValue (Read-PolicyValue $op.Path $op.Name) $op.Before)) { throw 'Restauración no coincide.' }
            $op.State='RESTAURADO';Write-AtomicJson $tx $path
        } catch { $conflicts+=($op.Title+': '+$_.Exception.Message) }
    }
    $tx.State=if ($conflicts.Count) { 'REVERSION_PARCIAL' } else { 'RESTAURADO' }
    $tx.Errors=@($conflicts);Write-AtomicJson $tx $path
    return $conflicts
}
function Apply-PolicyTransaction($tx,[string]$path) {
    if ($tx.Format -ne 'RTICS-POLICY-1' -or $tx.Computer -ine $env:COMPUTERNAME) { throw 'Transacción incompatible.' }
    foreach ($op in @($tx.Operations)) {
        Validate-PolicyOperation $op
        if (!(Same-PolicyValue (Read-PolicyValue $op.Path $op.Name) $op.Before)) { throw 'El estado cambió desde el plan. Vuelve a diagnosticar.' }
    }
    Write-AtomicJson $tx $path # respaldo persistido antes de tocar Windows
    $saved=Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($saved.Format -ne $tx.Format -or $saved.Operations.Count -ne $tx.Operations.Count) { throw 'Respaldo incompleto. Operación cancelada.' }
    for ($index=0; $index -lt $tx.Operations.Count; $index++) {
        $copy=$saved.Operations[$index]
        $original=$tx.Operations[$index]
        if ($copy.Path -ne $original.Path -or $copy.Name -ne $original.Name -or !(Same-PolicyValue $copy.Before $original.Before)) { throw 'Respaldo distinto del plan. Sin cambios.' }
    }
    LP-Line "[RESPALDO VERIFICADO] $path" Green
    Backup-Mirror (Split-Path $path -Parent)
    try {
        $tx.State='APLICANDO';Write-AtomicJson $tx $path
        foreach ($op in @($tx.Operations)) {
            if (!(Same-PolicyValue (Read-PolicyValue $op.Path $op.Name) $op.Before)) { throw 'Cambio concurrente; operación detenida.' }
            $op.State='INICIADO';Write-AtomicJson $tx $path
            Set-PolicyValue $op $op.After
            $actual=Read-PolicyValue $op.Path $op.Name
            if (!(Same-PolicyValue $actual $op.After)) { throw "La escritura no coincide con el plan: $($op.Title)." }
            LP-Line "[REGISTRO VERIFICADO] $($op.Title)" Green
            LP-Display $op.Name $actual 'Final'
            $op.State='APLICADO';Write-AtomicJson $tx $path
        }
        $tx.State='APLICADO_PENDIENTE_PRUEBA_FUNCIONAL';Write-AtomicJson $tx $path
    } catch {
        $failure=$_.Exception.Message
        $problems=@(Restore-PolicyTransaction $tx $path)
        throw ("Falló la aplicación de $($op.Title): $failure. $($problems -join ' | '). Restauración: $($tx.State). Revisar $path")
    } finally { Backup-Mirror (Split-Path $path -Parent) }
}
function Select-PolicyIds([string]$inputText,$catalog) {
    if ($inputText -notmatch '^\s*\d+(\s*,\s*\d+)*\s*$') { throw 'Usa IDs separados por coma; Enter cancela.' }
    $ids=@($inputText.Split(',') | ForEach-Object { [int]$_.Trim() } | Select-Object -Unique)
    foreach ($id in $ids) { if ($id -notin @($catalog.Id)) { throw "ID desconocido: $id" } }
    return @($catalog | Where-Object { $_.Id -in $ids })
}
function Policy-Menu {
    . (Join-Path $PSScriptRoot 'PolicyView.ps1')
    LP-Section '[3] Administrar directivas locales'
    LP-Line 'Consulte el resultado en el perfil afectado. La presencia de un valor no identifica a quien lo impuso.'
    LP-Line '[V] Consultar valores sin escribir' Cyan
    LP-Line '[B] Activar el bloqueo seleccionado' Yellow
    LP-Line '[Q] Quitar el valor local y dejarlo sin configurar' Yellow
    LP-Line 'Activar una prohibición restringe la función. Desactivarla explícitamente usa un valor permisivo.'
    LP-Line 'Q no escribe un permiso. Windows podrá aplicar su configuración predeterminada u otra directiva.'
    do {
        $action=(Read-Host '  Seleccione V, B o Q. Enter para volver').Trim().ToUpperInvariant()
        if (!$action) { LP-Line '[CANCELADO] Sin cambios.'; return }
        if ($action -in @('V','B','Q')) { break }
        LP-Line '[ENTRADA NO VÁLIDA] Seleccione una letra del menú.' Yellow
    } while ($true)
    if ($action -ne 'V') { Assert-Admin; Assert-NoPendingPolicies }
    $catalog=@(Policy-Catalog)
    LP-Section 'CATÁLOGO | El estado se consulta para el destino elegido'
    foreach ($item in $catalog) {
        $scope=if ($item.Scope -eq 'User') { 'Perfil elegido' } else { 'Todo el equipo' }
        LP-Line "[$($item.Id)] $($item.Title) | $scope" White
        LP-Line ("  Al activar: "+(LP-State $item.Name ([pscustomobject]@{Kind='DWord';Value=$item.Block})))
        LP-Line ('  '+$item.Note)
    }
    while ($true) {
        $selection=(Read-Host '  Números separados por coma o Enter para cancelar').Trim()
        if (!$selection) { LP-Line '[CANCELADO] Sin cambios.'; return }
        try { $chosen=@(Select-PolicyIds $selection $catalog); break }
        catch { LP-Line "[ENTRADA NO VÁLIDA] $($_.Exception.Message)" Yellow }
    }
    $targetSid=''
    if (@($chosen | Where-Object Scope -eq 'User').Count) {
        $profiles=@(Get-CimInstance Win32_UserProfile -OperationTimeoutSec 10 | Where-Object { !$_.Special -and $_.Loaded -and $_.SID -match '^S-1-5-21-\d+-\d+-\d+-\d+$' })
        if (!$profiles.Count) { throw 'No hay perfiles de usuario cargados admitidos. Inicia sesión con el usuario objetivo.' }
        for ($i=0;$i -lt $profiles.Count;$i++) { UI-Line ("[$($i+1)] $($profiles[$i].LocalPath) | $($profiles[$i].SID)") }
        do {
            $inputProfile=(Read-Host '  Perfil objetivo por número o Enter para cancelar').Trim()
            if (!$inputProfile) { LP-Line '[CANCELADO] No se modificó Windows.'; return }
            $pick=0
            $valid=[int]::TryParse($inputProfile,[ref]$pick) -and $pick -ge 1 -and $pick -le $profiles.Count
            if (!$valid) { LP-Line '[ENTRADA NO VÁLIDA] Elija uno de los perfiles de la lista.' Yellow }
        } until ($valid)
        $targetSid=$profiles[$pick-1].SID
        UI-Line ("Usuario objetivo: $($profiles[$pick-1].LocalPath). Se usará el perfil seleccionado.") Yellow
    }
    if ($action -eq 'B' -and 8 -in $chosen.Id) {
        $drive=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+[IO.Path]::GetPathRoot($script:packageRoot).TrimEnd('\')+"'") -OperationTimeoutSec 8
        if (!$drive -or $drive.DriveType -ne 3) { throw 'Para bloquear almacenamiento extraíble, ejecuta una copia completa de LabPolicy CLI desde un disco local fijo.' }
    }
    $ops=@(foreach ($item in $chosen) {
        $path=Policy-Target $item $targetSid
        try { $before=Read-PolicyValue $path $item.Name }
        catch { throw "No se pudo consultar $($item.Title) en $path. No se inició la escritura. $($_.Exception.Message)" }
        LP-Line "$($item.Title) | $path" White
        LP-Display $item.Name $before
        $after=[pscustomobject]@{Present=($action -eq 'B');Kind='DWord';Value=$null}
        if ($after.Present) { $after.Value=$item.Block }
        if ($action -eq 'V') { continue }
        LP-Display $item.Name $after 'Propuesto'
        LP-Line $item.Note
        if (Same-PolicyValue $before $after) { UI-Line ("Sin cambio: $($item.Title)") Gray;continue }
        [pscustomobject]@{Id=$item.Id;Title=$item.Title;Path=$path;Name=$item.Name;UserSid=$targetSid;Before=$before;After=$after;State='PLANIFICADO'}
    })
    if ($action -eq 'V') { LP-Line '[CONSULTA TERMINADA] Sin cambios en Windows.' Cyan; return }
    if (!$ops.Count) { LP-Line 'Los valores ya coinciden con la selección.' Green; return }
    LP-Section "CONFIRMACIÓN | Cambios en el Registro: $($ops.Count)"
    foreach ($planned in $ops) {
        LP-Line "$($planned.Title) | $($planned.Path) / $($planned.Name)" White
        LP-Display $planned.Name $planned.After 'Destino'
    }
    UI-Line 'Los cambios son valores locales del Registro. Las directivas de grupo, la administración móvil o el modo quiosco pueden volver a imponerlos.' Yellow
    UI-Line 'Quitar elimina el valor seleccionado. La directiva de origen se conserva si existe.' Yellow
    if ((Read-Host '  Escribe APLICAR para confirmar estos destinos') -cne 'APLICAR') { LP-Line '[CANCELADO] Sin cambios en Windows.'; return }
    $folder=New-Session 'politicas';$path=Join-Path $folder 'POLITICAS.json'
    $tx=[pscustomobject]@{Format='RTICS-POLICY-1';Computer=$env:COMPUTERNAME;Created=(Get-Date -Format o);Operator=$script:currentSid;State='PREPARADO';Operations=$ops;Errors=@()}
    Apply-PolicyTransaction $tx $path
    UI-Line "Registro aplicado y verificado. Respaldo: $path" Green
    UI-Line 'Falta comprobar la función con el usuario objetivo y su persistencia al iniciar sesión. No se reinicia automáticamente.' Yellow
}
function Restore-PolicyMenu {
    Assert-Admin
    $path=(Read-Host '  Ruta completa de POLITICAS.json').Trim('"')
    if (!$path) { return }
    $tx=$null
    foreach ($candidate in @($path,($path+'.anterior'))) {
        try { $tx=Get-Content -LiteralPath $candidate -Raw | ConvertFrom-Json;if ($tx.Format -ne 'RTICS-POLICY-1') { throw 'Formato no admitido.' };break } catch { $tx=$null }
    }
    if (!$tx) { throw 'No se pudo leer el respaldo ni su copia anterior.' }
    Write-Host ($tx.Operations | Select-Object Title,Path,Name | Format-List | Out-String)
    if ((Read-Host '  Escribe RESTAURAR para reponer los valores anteriores') -cne 'RESTAURAR') { return }
    $issues=@(Restore-PolicyTransaction $tx $path)
    UI-Line $tx.State Cyan;foreach ($issue in $issues) { UI-Line $issue Yellow }
    Backup-Mirror (Split-Path $path -Parent)
}

function Assert-NoPendingPolicies {
    foreach ($folder in Get-ChildItem -LiteralPath $script:sessionBase -Directory -ErrorAction Stop) {
        $path=Join-Path $folder.FullName 'POLITICAS.json'
        if (!(Test-Path -LiteralPath $path)) { continue }
        try { $tx=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json; if ($tx.Format -ne 'RTICS-POLICY-1' -or !$tx.Computer -or !$tx.State) { throw 'Índice incompleto.' } }
        catch { throw "Índice no legible: $path. Revisar/restaurar antes de aplicar otra transacción." }
        if ($tx.Computer -ieq $env:COMPUTERNAME -and $tx.State -in @('APLICANDO','REVERSION_PARCIAL')) {
            throw "Transacción pendiente: $path. Usa Restaurar antes de aplicar más cambios."
        }
    }
}
