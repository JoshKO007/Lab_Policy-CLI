# Presentación compartida por diagnóstico, asistente y catálogo local.
function LP-Line([string]$Text,[string]$Color='Gray') {
    Write-Host ('  '+$Text) -ForegroundColor $Color
}
function LP-Section([string]$Text) {
    Write-Host ''
    LP-Line ('=== '+$Text+' ===') Cyan
}
function LP-Title($name,$path) {
    if ($name -eq 'DownloadRestrictions') {
        if ($path -match 'Chrome') { return 'Descargas de Chrome' }
        return 'Descargas de Edge'
    }
    $titles=@{
        NoControlPanel='Configuración y Panel de control'
        SettingsPageVisibility='Páginas de Configuración'
        DisallowCpl='Panel de control: elementos ocultos'
        RestrictCpl='Panel de control: lista permitida'
        NoRun='Ejecutar (Win+R)'
        DisallowRun='Aplicaciones excluidas por el Explorador'
        RestrictRun='Aplicaciones permitidas por el Explorador'
        DisableTaskMgr='Administrador de tareas'
        DisableRegistryTools='Editor del Registro'
        DisableCMD='Símbolo del sistema'
        Deny_All='Acceso a almacenamiento extraíble'
        Deny_Read='Lectura en discos extraíbles'
        Deny_Write='Escritura en discos extraíbles'
        Deny_Execute='Ejecución desde discos extraíbles'
        WriteProtect='Protección de escritura en almacenamiento'
        DisableMSI='Windows Installer (MSI)'
        DisableUserInstalls='Instalaciones MSI por usuario'
    }
    if ($titles.ContainsKey($name)) { return $titles[$name] }
    return $name
}
function LP-State($name,$state) {
    if ($state.Status -eq 'ERROR') { return '[ERROR DE CONSULTA] '+$state.Error }
    if ($state.PSObject.Properties['Present'] -and !$state.Present) { return '[SIN CONFIGURAR] Valor ausente en esta ubicación.' }
    $v=$state.Value
    if ($name -eq 'SettingsPageVisibility' -and $state.Kind -eq 'String') {
        if ($v -match '^hide:.+') { return '[RESTRICCIÓN] Se ocultan las páginas indicadas.' }
        if ($v -match '^showonly:.+') { return '[RESTRICCIÓN] Solo se muestran las páginas indicadas.' }
        if ($v -ceq '') { return '[SIN FILTRO] Cadena vacía.' }
    }
    if ($state.Kind -ne 'DWord' -or $null -eq $v) { return '[INDETERMINADO] Tipo o formato no reconocido.' }
    if ($v -eq 0) {
        if ($name -eq 'DownloadRestrictions') { return '[SIN BLOQUEO ADICIONAL] Se mantienen los controles normales del navegador.' }
        return '[PERMISO EXPLÍCITO] El valor 0 desactiva esta restricción local.'
    }
    if ($name -eq 'DownloadRestrictions') {
        switch ($v) {
            1 { return '[RESTRICCIÓN] Filtra descargas peligrosas.' }
            2 { return '[RESTRICCIÓN] Aplica un filtro más estricto a descargas de riesgo.' }
            3 { return '[RESTRICCIÓN] Bloquea todas las descargas del navegador.' }
            4 { return '[RESTRICCIÓN] Filtra descargas maliciosas si la versión admite este modo.' }
        }
    } elseif ($name -eq 'DisableMSI') {
        if ($v -eq 1) { return '[RESTRICCIÓN] Impide instalaciones MSI no administradas.' }
        if ($v -eq 2) { return '[RESTRICCIÓN] Desactiva Windows Installer, incluidas reparaciones MSI.' }
    } elseif ($name -eq 'DisableCMD' -and $v -eq 2) {
        return '[RESTRICCIÓN] Impide la consola interactiva, pero admite archivos por lotes.'
    } elseif ($name -eq 'DisableRegistryTools' -and $v -eq 2) {
        return '[RESTRICCIÓN] Impide usar el editor interactivo del Registro.'
    } elseif ($v -eq 1) {
        switch ($name) {
            'RestrictCpl' { return '[RESTRICCIÓN] Solo muestra los elementos de la lista permitida.' }
            'DisallowCpl' { return '[RESTRICCIÓN] Oculta los elementos de la lista de exclusión.' }
            'RestrictRun' { return '[RESTRICCIÓN] El Explorador limita el inicio a la lista permitida.' }
            'DisallowRun' { return '[RESTRICCIÓN] El Explorador impide iniciar las aplicaciones enumeradas.' }
            'WriteProtect' { return '[RESTRICCIÓN] Solicita impedir la escritura en medios compatibles.' }
            'DisableCMD' { return '[RESTRICCIÓN] Limita la consola y los archivos por lotes.' }
            default { return '[RESTRICCIÓN] Esta regla bloquea la función indicada.' }
        }
    }
    return '[INDETERMINADO] Valor fuera de los modos interpretados.'
}
function LP-Display($name,$state,[string]$label='Actual') {
    $text=LP-State $name $state
    $color='Gray'
    if ($text -match '^\[ERROR') { $color='Red' }
    elseif ($text -match '^\[(RESTRICCIÓN|INDETERMINADO)') { $color='Yellow' }
    elseif ($text -match '^\[(PERMISO|SIN BLOQUEO|SIN FILTRO)') { $color='Green' }
    LP-Line "$label · $text" $color
    if ($state.Kind -and $null -ne $state.Value) {
        LP-Line ("  $name | $($state.Kind) = "+(([string]$state.Value) -replace '[\x00-\x1f]',' '))
    }
}
function LP-Scope($path) {
    if ($path -match '^HKLM:|HKEY_LOCAL_MACHINE') { return 'Equipo completo' }
    return "Usuario de la consulta: $sid"
}
function LP-Report($policies) {
    LP-Section 'REGISTRO | Lectura inicial'
    LP-Line 'El Registro muestra valores, no quién los impuso. Una regla ausente no garantiza acceso.'
    LP-Line 'El efecto descrito depende de la versión de Windows y de otras políticas aplicables.'
    $counts=@{}
    foreach ($group in @($script:snapshot.Registry | Group-Object Path)) {
        LP-Line ((LP-Scope $group.Name)+' | '+$group.Name) Cyan
        $absent=@()
        foreach ($r in $group.Group) {
            $title=LP-Title $r.Name $r.Path
            $status=(LP-State $r.Name $r).Split(']')[0].TrimStart('[')
            $counts[$status]++
            if ($status -eq 'SIN CONFIGURAR') { $absent+=$title; continue }
            LP-Line $title White
            LP-Display $r.Name $r
        }
        if ($absent.Count) { LP-Line ('[SIN CONFIGURAR] '+($absent -join ', ')) }
    }
    LP-Section 'DIRECTIVAS LOCALES | Archivos Registry.pol'
    foreach ($p in $policies) {
        LP-Line ("$($p.Scope) | "+(LP-Title $p.Name $p.Key)) White
        LP-Display $p.Name $p
        LP-Line $p.Source
    }
    if (!$policies.Count) { LP-Line 'Sin coincidencias en las entradas interpretadas. Revise los ámbitos pendientes.' }
    foreach ($issue in $script:policyIssues) { LP-Line "[NO VERIFICADO] $($issue.Source) | $($issue.Reason)" Yellow }
    foreach ($issue in $script:extraIssues) { LP-Line "[CONSULTA PENDIENTE] $issue" Yellow }
    foreach ($obs in $script:observations) {
        if ($obs.Estado -match 'ERROR|NO_DISPONIBLE') { LP-Line "[NO DISPONIBLE] $($obs.Area) | $($obs.Detalle)" Yellow }
    }
    if ($script:managed) { LP-Line '[ATENCIÓN] Hay indicios de dominio o Microsoft Entra. Las reglas pueden volver a aplicarse.' Yellow }
    if ($script:managementUnknown) { LP-Line '[INDETERMINADO] La consulta de administración central quedó incompleta.' Yellow }
    LP-Line 'La inscripción activa en administración móvil (MDM) no está confirmada.'
    LP-Section 'RESUMEN | Valores del Registro por estado'
    foreach ($k in @($counts.Keys | Sort-Object)) { LP-Line ('{0,-26} {1,3}' -f $k,$counts[$k]) White }
    LP-Line "Entradas locales detectadas: $($policies.Count) | Archivos pendientes: $($script:policyIssues.Count)" White
    LP-Line "Detalles: $report | DIAGNOSTICO_AMPLIADO.csv"
}
function LP-Backup {
    $snap=$script:snapshot
    $errors=@($snap.Registry | Where-Object Status -ne 'OK')
    $bad=@($snap.Files | Where-Object Status -ne 'OK')
    LP-Section 'RESPALDO INICIAL | Evidencia de la sesión'
    LP-Line "Archivos locales verificados: $($snap.Files.Count-$bad.Count) de $($snap.Files.Count)" White
    LP-Line "Valores consultados, incluidas ausencias: $($snap.Registry.Count-$errors.Count) de $($snap.Registry.Count)" White
    foreach ($entry in $bad) { LP-Line "[ERROR] $($entry.Source) | $($entry.Error)" Red }
    foreach ($entry in $errors) { LP-Line "[ERROR] $($entry.Path) / $($entry.Name) | $($entry.Error)" Red }
    foreach ($issue in $snap.Issues) { LP-Line "[INCOMPLETO] $issue" Yellow }
    if ($snap.Complete -and !$errors.Count -and !$bad.Count) { LP-Line '[COMPLETO] Se guardó el inventario previsto.' Green }
    else { LP-Line '[PARCIAL] Revise permisos y espacio en disco antes de continuar.' Yellow }
    LP-Line "Carpeta: $run" White
    LP-Line 'RespaldoInicial contiene las copias. RESPALDO_INICIAL.json es el índice, no un archivo de restauración.'
}
function LP-Choose($list) {
    while ($true) {
        $answer=(Read-Host '  Números separados por coma, TODOS o Enter para cancelar').Trim()
        if (!$answer) { return }
        if ($answer -ceq 'TODOS') { return $list }
        if ($answer -match '^[1-9][0-9]{0,7}(\s*,\s*[1-9][0-9]{0,7})*$') {
            $ids=@($answer.Split(',') | ForEach-Object { [int]$_.Trim() } | Select-Object -Unique)
            if (!@($ids | Where-Object { $_ -gt $list.Count }).Count) {
                return @($list | Where-Object { $_.Id -in $ids })
            }
        }
        LP-Line "[ENTRADA NO VÁLIDA] Use números del 1 al $($list.Count)." Yellow
    }
}
function LP-Plan($policies,$values,$additional) {
    $list=@()
    foreach ($kind in @('Archivo','Registro','Complemento')) {
        $rows=switch ($kind) {
            'Archivo' { $policies }
            'Registro' { $values }
            'Complemento' { $additional }
        }
        foreach ($row in $rows) {
            if ($kind -eq 'Complemento') {
                $summary="$($row.Detail) | Destino: $($row.Target)"
                if ($row.ProfileSid) { $summary+=" | Perfil: $($row.ProfileSid)" }
                else { $summary+=' | Equipo' }
            } else {
                $summary="$($row.Source)$($row.Path) / $($row.Key) / $($row.Name)"
            }
            $list+=[pscustomobject]@{Id=($list.Count+1);Type=$kind;Data=$row;Summary=($summary -replace '[\x00-\x1f]',' ')}
        }
    }
    return $list
}
function LP-Preview($items) {
    foreach ($entry in $items) {
        $row=$entry.Data
        if ($entry.Type -eq 'Complemento') {
            LP-Line "[$($entry.Id)] Complemento | $($row.Kind)" Cyan
            LP-Line $entry.Summary White
            continue
        }
        $target=$row.Path
        $scope=LP-Scope $target
        $expected='Retirar el valor local. La regla quedará sin configurar en este destino.'
        if ($entry.Type -eq 'Archivo') {
            $target="$($row.Source) / $($row.Key)"
            $scope=$row.Scope
            $expected='Escribir 0 para desactivar el bloqueo y actualizar la versión de la directiva.'
            if ($row.Kind -eq 'String') { $expected='Vaciar el filtro de páginas y actualizar la versión de la directiva.' }
        }
        LP-Line "[$($entry.Id)] $($entry.Type) | $(LP-Title $row.Name $target)" Cyan
        LP-Line "  Alcance   $scope" White
        LP-Display $row.Name $row
        LP-Line "  Propuesta $expected" White
        LP-Line "  Destino   $target"
    }
}
function LP-PostCheck($selected) {
    foreach ($entry in $selected) {
        $r=$entry.Data
        $ok=$false
        try {
            switch ($entry.Type) {
                'Archivo' {
                    $read=Get-PolicyFileEntry -Path $r.Source -Key $r.Key -ValueName $r.Name -ErrorAction Stop
                    $expected=0
                    if ($r.Kind -eq 'String') { $expected='' }
                    $ok=($null -ne $read -and $read.Type.ToString() -eq $r.Kind -and $null -ne $read.Data -and $read.Data -ceq $expected)
                    $result="Antes: $($r.Value) | Ahora: '$($read.Data)' | $($r.Name)"
                }
                'Registro' {
                    $key=Get-Item -LiteralPath $r.Path -ErrorAction Stop
                    $ok=($key.GetValueNames() -notcontains $r.Name)
                    $result="Antes: $($r.Value) | Ahora: ausente | $($r.Name)"
                    if (!$ok) { $result="Antes: $($r.Value) | Ahora: $($key.GetValue($r.Name)) | $($r.Name)" }
                }
                'Complemento' {
                    $ok=((Extra-Hash (Read-Extra $r)) -eq $r.AfterHash)
                    $result="Comparación con el cambio previsto: $($r.Detail)"
                }
            }
            if ($ok) { LP-Line "[$($entry.Id)] [VERIFICADO] $result" Green }
            else { LP-Line "[$($entry.Id)] [PENDIENTE] $result" Yellow; $entry.Id }
        } catch {
            LP-Line "[$($entry.Id)] [ERROR DE CONSULTA] $($entry.Summary) | $($_.Exception.Message)" Red
            $entry.Id
        }
    }
}
