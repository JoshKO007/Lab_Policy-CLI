. (Join-Path $PSScriptRoot 'Virtualization.Core.ps1')
. (Join-Path $PSScriptRoot 'Virtualization.Repair.ps1')
function V-Rows($d) {
    $rows=@()
    foreach($name in @('Microsoft-Hyper-V-All','Microsoft-Hyper-V-Hypervisor','VirtualMachinePlatform','HypervisorPlatform','Containers-DisposableClientVM','Microsoft-Windows-Subsystem-Linux','Windows-Defender-ApplicationGuard')){
        $f=@($d.Sections.Features.Data | Where-Object {$_.FeatureName -eq $name})
        $state='No verificable';$detail=$d.Sections.Features.Error
        if($d.Sections.Features.Ok){if($f.Count){$state=V-State $f[0].State;$detail=$f[0].State}else{$state='No instalado';$detail='No disponible en el inventario de esta edición.'}}
        $rows+=[pscustomobject]@{Component=$name;Status=$state;Detail=$detail}
    }
    $state='No verificable';if($d.Sections.System.Ok -and $null -ne $d.Sections.System.Data.Computer.HypervisorPresent){if($d.Sections.System.Data.Computer.HypervisorPresent){$state='Activo'}else{$state='Desactivado'}}
    $rows+=[pscustomobject]@{Component='Hipervisor en ejecución';Status=$state;Detail='La presencia del hipervisor no implica que Windows sea un huésped virtual.'}
    $b=$d.Sections.BCD.Data;$state='No verificable';$detail='No consultado'
    if($d.Sections.BCD.Ok){$detail='Valor explícito ausente; puede haber herencia/default. No se infiere ejecución.';if($b.Present){$detail=$b.Value;if($b.Value -eq 'off'){$state='Desactivado'}else{$state='Activo'}}}
    $rows+=[pscustomobject]@{Component='BCD HypervisorLaunchType (configurado)';Status=$state;Detail=$detail}
    $dg=$d.Sections.Security.Data.DeviceGuard
    foreach($item in @(@('VBS',0),@('Credential Guard',1),@('Memory Integrity / HVCI',2))){
        $state='No verificable';$detail=$d.Sections.Security.Error
        if($d.Sections.Security.Ok){
            if($item[1] -eq 0){$running=$dg.VirtualizationBasedSecurityStatus -eq 2;$configured=$dg.VirtualizationBasedSecurityStatus -eq 1}
            else{$running=@($dg.SecurityServicesRunning) -contains $item[1];$configured=@($dg.SecurityServicesConfigured) -contains $item[1]}
            if($running){$state='Activo';$detail='En ejecución; no se desactiva.'}elseif($configured){$state='No verificable';$detail='Configurado pero no ejecutándose; no se presupone que baste reiniciar.'}else{$state='Desactivado';$detail='Proveedor DeviceGuard no lo declara configurado/en ejecución; consultar también políticas.'}
        }
        $rows+=[pscustomobject]@{Component=$item[0];Status=$state;Detail=$detail}
    }
    if($d.Sections.Security.Data.ManagementHints -or $d.Sections.System.Data.Computer.PartOfDomain){$rows+=[pscustomobject]@{Component='Administración de seguridad';Status='Administrado por una organización';Detail='Indicios de dominio/políticas/inscripción; requiere confirmación administrativa.'}}
    $state='No verificable';if($d.Sections.Reboot.Ok){$state='Desactivado';if($d.Sections.Reboot.Data.Pending){$state='Requiere reinicio'}}
    $rows+=[pscustomobject]@{Component='Reinicio pendiente';Status=$state;Detail=($d.Sections.Reboot.Data.Reasons -join '; ')}
    foreach($category in @('Services','Drivers')){foreach($x in $d.Sections.Dependencies.Data.$category){$state='No verificable';if($x.State -eq 'Running'){$state='Activo'}elseif($x.State -eq 'Stopped'){$state='Desactivado'};$rows+=[pscustomobject]@{Component=($category+': '+$x.Name);Status=$state;Detail=('Arranque: '+$x.StartMode)}}}
    foreach($x in $d.Sections.Dependencies.Data.Adapters){$state='No verificable';if($null -ne $x.NetEnabled){if($x.NetEnabled){$state='Activo'}else{$state='Desactivado'}};$rows+=[pscustomobject]@{Component=('Adaptador: '+$x.Name);Status=$state;Detail='Un adaptador virtual no prueba una máquina virtual.'}}
    foreach($x in $d.Sections.Dependencies.Data.Software){$rows+=[pscustomobject]@{Component=('Software: '+$x.Name);Status='No verificable';Detail=('Instalado: '+$x.Version+'. No demuestra ejecución de una VM.')}}
    foreach($x in $d.Sections.Dependencies.Data.WSLDistributions){$rows+=[pscustomobject]@{Component=('WSL: '+$x.Name);Status='No verificable';Detail=('Versión de distribución: '+$x.Version+'. No se inicia WSL para consultar si está ejecutándose.')}}
    foreach($x in $d.Sections.System.Data.Processor){$state='No verificable';if($null -ne $x.VirtualizationFirmwareEnabled){if($x.VirtualizationFirmwareEnabled){$state='Activo'}else{$state='Desactivado'}};$rows+=[pscustomobject]@{Component='VT-x/AMD-V en firmware';Status=$state;Detail=($x.Name+'; el hipervisor puede afectar lo que Windows expone.')}}
    return ,$rows
}
function V-Diagnose {
    $folder=New-Session 'virtualizacion'
    $script:vOriginSid=$OriginSid;$script:vLogRoot=$null
    try{$profile=(Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$OriginSid) -ErrorAction Stop).ProfileImagePath;$script:vLogRoot=Join-Path ([Environment]::ExpandEnvironmentVariables($profile)) 'AppData\Local\SafeExamBrowser\Logs'}catch{}
    $d=[pscustomobject]@{Schema='RTICS-VIRT-DIAG-1';Computer=$env:COMPUTERNAME;TimeUtc=(Get-Date).ToUniversalTime().ToString('o');Admin=$script:isAdmin;OriginSid=$OriginSid;Folder=$folder;Sections=[pscustomobject]@{};Physical=$null;Rows=@();SEBTest='No probado';OperatorTest=$null}
    foreach($task in @('System','Features','BCD','Security','BitLocker','Reboot','Dependencies','SEB','Events','Health')){
        UI-Line ('Consultando '+$task+'...') DarkCyan
        $out=Join-Path $folder ($task+'.json')
        $worker=Join-Path $script:appRoot 'Virtualization.Probe.ps1'
        $args='-NoProfile -ExecutionPolicy Bypass -File "'+$worker+'" -Task '+$task+' -OutputFile "'+$out+'" -OriginSid "'+$OriginSid+'"'
        if($script:vLogRoot){$args+=' -LogRoot "'+$script:vLogRoot+'"'}
        $result=Invoke-Process (Join-Path $PSHOME 'powershell.exe') $args 60
        $section=[pscustomobject]@{Ok=$false;Data=$null;Error=('Consulta incompleta: '+$result.Error+' '+$result.Out)}
        if($result.Code -eq 0 -and (Test-Path -LiteralPath $out)){try{$section=Get-Content -LiteralPath $out -Raw | ConvertFrom-Json}catch{$section.Error=$_.Exception.Message}}
        $d.Sections | Add-Member -NotePropertyName $task -NotePropertyValue $section
        Write-AtomicJson $d (Join-Path $folder 'DIAGNOSTICO_VIRTUALIZACION.json')
        if(!$section.Ok){UI-Line ($task+': No verificable. '+$section.Error) Yellow}
    }
    $d | Add-Member -NotePropertyName Findings -NotePropertyValue (V-CauseFindings $d)
    $d.Physical=V-PhysicalAssessment $d.Sections.System.Data;$d.Rows=V-Rows $d
    V-SaveDiagnostic $d
    $script:vLastDiagnostic=$d
    foreach($finding in $d.Findings){UI-Line $finding Yellow}
    UI-Line ('Identidad: '+$d.Physical.Kind) Cyan
    UI-Line $d.Physical.Evidence DarkGray
    $d.Rows | Format-Table Component,Status,Detail -Wrap | Out-Host
    UI-Line ('Resultados: '+$folder) Green
    return $d
}
function V-SaveDiagnostic($d) {
    Write-AtomicJson $d (Join-Path $d.Folder 'DIAGNOSTICO_VIRTUALIZACION.json')
    $d.Rows | Export-Csv -LiteralPath (Join-Path $d.Folder 'COMPONENTES.csv') -Encoding UTF8 -NoTypeInformation
}
function V-ShowDependencies($d) {
    UI-Section 'COMPONENTES Y DEPENDENCIAS'
    $d.Rows | Format-Table -Wrap | Out-Host
    $d.Sections.Dependencies.Data | Format-List | Out-Host
    UI-Line 'WSL2, Docker, Sandbox y máquinas virtuales pueden dejar de arrancar. No se borran sus datos.' Yellow
    UI-Line 'No se detienen servicios, procesos ni máquinas automáticamente. No se modifica el firmware.' Yellow
}
function V-AnalyzeSEB($d) {
    UI-Section 'COMPATIBILIDAD SEB: NO ES UNA VALIDACIÓN DEL EXAMEN'
    $s=$d.Sections.SEB.Data;$os=$d.Sections.System.Data.OS
    UI-Line ('Instalaciones: '+(($s.Installed | ForEach-Object {$_.Name+' '+$_.Version}) -join '; ')) Cyan
    $s.Executables | Format-Table Path,FileVersion -Wrap | Out-Host
    $baseline='No verificable'
    if($d.Sections.System.Ok){if($os.ProductType -eq 1 -and $os.Version -like '10.*' -and [int]$os.BuildNumber -ge 17134){$baseline='Cumple el mínimo de SO publicado para SEB 3.10.2'}else{$baseline='No cumple el mínimo de SO del alcance evaluado'}}
    UI-Line $baseline Cyan
    $net=@($s.NetFramework.Values | Where-Object {$_.Name -eq 'Release'})
    if($net.Count -and [int]$net[0].Value -ge 528040){UI-Line '.NET Framework 4.8 o posterior registrado.' Green}else{UI-Line '.NET Framework 4.8 no confirmado.' Yellow}
    UI-Line 'VC++ 2022: revisar arquitectura y versión registrada; presencia de VC14 sola no garantiza compatibilidad.' Yellow
    $s.VCRuntime | ConvertTo-Json -Depth 6 | Out-Host
    UI-Line ('Identidad: '+$d.Physical.Kind) Cyan
    $s.Matches | Format-Table TimeUtc,HostArtifact,Text -Wrap | Out-Host
    foreach($issue in $s.Issues){UI-Line $issue Yellow}
    if(!$s.Matches.Count){UI-Line 'Sin mensajes coincidentes en los registros disponibles; no demuestra ausencia de error.' Yellow}
    $gate=V-RepairGate $d
    foreach($why in $gate.Reasons){UI-Line $why Yellow}
    UI-Line 'Prueba real: abre SEB tú mismo con la configuración autorizada. LabPolicy CLI no inicia ni cambia el examen.' White
    $answer=(Read-Host 'Resultado observado ahora: F=funcionó, B=rechazado, N=no probado').Trim().ToUpperInvariant()
    if($answer -in @('F','B')){
        $d.SEBTest=if($answer -eq 'F'){'Funcionó según prueba manual declarada por operador'}else{'Rechazado según prueba manual declarada por operador'}
        $d.OperatorTest=[pscustomobject]@{TimeUtc=(Get-Date).ToUniversalTime().ToString('o');Result=$d.SEBTest;Note=(Read-Host 'Detalle breve (sin claves ni datos del examen)');Evidence='Declaración humana; no validación automática';Versions=$s.Installed}
        V-SaveDiagnostic $d
    }
    UI-Line ('Resultado: '+$d.SEBTest) Cyan
}
function V-AutoPlan($d) {
    $gate=V-RepairGate $d
    if(!$gate.Allowed){return ,@()}
    # One minimal reversible change; never cascade to disabling optional features.
    V-BuildPlan $d @(1)
}
function V-ComboPlan($d) {
    $gate=V-RepairGate $d;$ops=@();$notes=@()
    if(!$gate.Allowed){return [pscustomobject]@{Operations=@();Notes=$gate.Reasons}}
    if(!$d.Sections.Health.Ok -or !@($d.Sections.Health.Data.Wmi | Where-Object {$_}).Count){return [pscustomobject]@{Operations=@();Notes=@('Diagnóstico WMI/compatibilidad no verificable; no se ejecuta el combo.')}}
    if(@($d.Sections.Health.Data.Wmi | Where-Object {!$_.Ok}).Count){return [pscustomobject]@{Operations=@();Notes=@('Hay errores de proveedores WMI; revisar su origen antes de modificar virtualización.')}}
    # The combo is an explicit, wider experiment on the documented Hyper-V host path.
    # Do not disable WSL1/2 optional package: VMP covers WSL2 infrastructure without removing WSL1.
    foreach($id in @(1,2,3,4,5)){
        try{$part=V-BuildPlan $d @($id);foreach($op in $part){$ops+=$op}}catch{$notes+=('Omitido componente '+$id+': '+$_.Exception.Message)}
    }
    [pscustomobject]@{Operations=$ops;Notes=$notes}
}
function V-CauseFindings($d) {
    $findings=@()
    $text=($d.Sections.SEB.Data.Matches | ForEach-Object {$_.Text}) -join "`n"
    if($text -match '(?i)Unknown,?\s*100'){$findings+='SEB registra Unknown/100: posible falso positivo del detector. No existe una reparación de Windows demostrada por ese texto.'}
    if($text -match '(?i)Failed to query system hardware'){$findings+='SEB no pudo consultar hardware por WMI. Revisar errores y permisos; no resetear WMI ni inventar hardware.'}
    if(@($d.Sections.Health.Data.Wmi | Where-Object {!$_.Ok}).Count){$findings+='Hay consultas WMI fallidas. Sus errores están en Health.json; ausencia de sensores no prueba corrupción.'}
    if(@($d.Sections.Health.Data.CompatibilityLayers | Where-Object {$_}).Count){$findings+='Se encontraron capas de compatibilidad de SEB. Revisarlas con el administrador; no usar compatibilidad XP para intentar superar la detección.'}
    if((($d.Sections.System.Data.Processor | ForEach-Object {$_.Name}) -join ' ') -match '(?i)Core.*Ultra'){$findings+='CPU Core Ultra: existen reportes de falso positivo de SEB; coincidencia de modelo no demuestra que esta sea la causa.'}
    if(@($d.Sections.SEB.Data.Installed | Where-Object {$_.Version -like '3.10.2*'}).Count){$findings+='SEB 3.10.2 tuvo una publicación retirada y otra posterior. Verificar compilación completa y arquitectura aprobados; LabPolicy CLI no instala otra versión ni cambia la clave del examen.'}
    if(!$findings.Count){$findings+='No se identificó una causa adicional específica en las consultas disponibles. Esto no demuestra compatibilidad con SEB.'}
    return ,$findings
}
function V-StartRepair {
    param([switch]$Automatic,[switch]$Combo)

    Assert-Admin
    $lock=V-Lock
    try {
        $root=V-TransactionRoot
        foreach($file in Get-ChildItem -LiteralPath $root -Filter VIRTUALIZACION.json -Recurse -File -ErrorAction Stop){
            try{$existing=Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json}catch{throw ('Diario ilegible; revisar antes de nuevas operaciones: '+$file.FullName)}
            if($existing.Status -ne 'Restored'){throw ('Existe una intervención no restaurada. Usa opción 5: '+$file.FullName)}
        }
        $d=V-Diagnose;$gate=V-RepairGate $d
        if(!$gate.Allowed){foreach($why in $gate.Reasons){UI-Line $why Yellow};V-ExportReport $d;throw 'Reparación no habilitada; exporta el reporte y solicita revisión administrativa.'}
        V-ShowDependencies $d
        if($Automatic -or $Combo){
            $asset='Modo automático; corroboración física e impacto aceptados en confirmación única'
            if($Combo){$comboPlan=V-ComboPlan $d;$ops=$comboPlan.Operations;foreach($note in $comboPlan.Notes){UI-Line $note Yellow};$asset='Combo ampliado; PC física e impacto confirmados'}else{$ops=V-AutoPlan $d}
            if(!$ops.Count){UI-Line 'No hay cambios elegibles pendientes. Se exporta reporte; no se amplía el alcance automáticamente.' Yellow;V-ExportReport $d;return}
            if(@($d.Sections.Dependencies.Data.VMs | Where-Object {[string]$_.State -notin @('Off','3')}).Count){V-ExportReport $d;throw 'Hay máquinas virtuales sin apagar; ciérralas antes de continuar.'}
            $ops | Format-Table Kind,Name,Before -Wrap | Out-Host
            if($Combo){UI-Line 'PLAN AMPLIADO: BCD + características habilitadas y elegibles de Hyper-V, VMP, WHP y Sandbox. Plan exacto arriba.' Cyan;UI-Line 'Es un ensayo amplio: no demuestra que cada componente sea la causa. Puede afectar WSL2, Docker y las VM.' Yellow}else{UI-Line 'Plan automático: únicamente arranque del hipervisor BCD.' Cyan}
            UI-Line 'CONFIRMA: verificaste físicamente el equipo, guardaste el trabajo y cerraste WSL/Docker/VMs.' Yellow
            UI-Line 'AUTORIZACIÓN: aceptas que WSL2, Docker, Sandbox y VM pueden dejar de iniciar hasta restaurar. No garantiza que SEB funcione.' Yellow
            if((Read-Host 'Una sola confirmación: escribe AUTORIZO PC FISICA E IMPACTO WSL2') -cne 'AUTORIZO PC FISICA E IMPACTO WSL2'){return}
        }else{
        if((Read-Host 'Corrobora físicamente equipo y etiqueta. Escribe FISICA para continuar') -cne 'FISICA'){return}
        $asset=Read-Host 'Referencia de inventario o expediente (sin datos personales)'
        V-Catalog | Format-Table Id,Label | Out-Host
        $selection=Read-Host 'Selecciona números separados por comas; Enter cancela'
        if(!$selection){return};if($selection -notmatch '^\s*[1-6](\s*,\s*[1-6])*\s*$'){throw 'Selección inválida.'}
        $ids=@($selection.Split(',') | ForEach-Object {[int]$_.Trim()} | Select-Object -Unique)
        $ops=V-BuildPlan $d $ids
        if(!$ops.Count){UI-Line 'Los componentes seleccionados ya están desactivados o no están instalados; no se escribe nada.' Green;return}
        if(@($ids | Where-Object {$_ -in @(1,2,3,6)}).Count){
            UI-Line 'Impacto: WSL2/Docker/VMs pueden dejar de iniciar. Opción 6 también afecta WSL1. No se desinstalan distribuciones.' Yellow
            if((Read-Host 'Autorización expresa: escribe AUTORIZO IMPACTO WSL2') -cne 'AUTORIZO IMPACTO WSL2'){return}
        }
        if(@($d.Sections.Dependencies.Data.VMs | Where-Object {[string]$_.State -notin @('Off','3')}).Count){throw 'Hay VM en estado distinto de apagado. Apágalas desde su administrador antes de continuar.'}
        UI-Line 'Cierra Docker, WSL y cualquier máquina virtual antes de aplicar; el inventario puede ser incompleto.' Yellow
        if((Read-Host 'Confirma cargas cerradas: escribe CARGAS DETENIDAS') -cne 'CARGAS DETENIDAS'){return}
        $ops | Format-Table Kind,Name,Before -Wrap | Out-Host
        UI-Line 'Es un ensayo reversible relacionado con el registro del equipo anfitrión, no una garantía de corregir SEB. Requiere reinicio manual.' Yellow
        if((Read-Host 'Aplicar exactamente este plan: escribe APLICAR') -cne 'APLICAR'){return}
        }
        V-GuardLive
        if((V-GetReboot).Pending){throw 'Apareció un reinicio pendiente. No se inicia el plan.'}
        $folder=Join-Path $root ((Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $folder)
        Copy-Item -LiteralPath (Join-Path $d.Folder 'DIAGNOSTICO_VIRTUALIZACION.json') -Destination (Join-Path $folder 'DIAGNOSTICO_INICIAL.json')
        $backup=V-BackupBcd $folder
        $tx=[pscustomobject]@{Schema='RTICS-VIRT-TX-1';Computer=$env:COMPUTERNAME;UUID=$d.Sections.System.Data.Product.UUID;AssetReference=$asset;CreatedUtc=(Get-Date).ToUniversalTime().ToString('o');UpdatedUtc=$null;Status='Prepared';OriginalFeatures=$d.Sections.Features.Data;OriginalServices=$d.Sections.Dependencies.Data.Services;ModifiedServices=@();BootBefore=$d.Sections.System.Data.OS.LastBootUpTime;Operations=$ops;Backups=@($backup);History=@();Unexpected=@();RestoreProblems=@();RebootRequired=$false}
        $path=Join-Path $folder 'VIRTUALIZACION.json'
        V-SaveTx $tx $path 'Respaldo inicial verificado; plan confirmado por operador.'
        UI-Line ('Respaldo y restauración: '+$path) Cyan
        V-ApplyTx $tx $path
        if($tx.Status -eq 'Partial'){
            UI-Line 'Aplicación parcial. Se intenta restaurar lo comprobado; un reinicio o estado incierto puede requerir continuar después.' Yellow
            V-RestoreTx $tx $path | Format-List | Out-Host
        }else{UI-Line 'Plan aplicado. Guarda el trabajo, reinicia manualmente y usa Comparar diagnósticos.' Green}
        Backup-Mirror $folder
        if($Automatic -or $Combo){
            UI-Line 'Verificación inmediata y reporte final; la validación efectiva requiere reiniciar.' Cyan
            $final=V-Diagnose
            $comparison=V-Compare $d $final
            Write-AtomicJson $comparison (Join-Path $folder 'COMPARACION_INMEDIATA.json')
            V-ExportReport $final
            UI-Line 'Al reiniciar, usa 17 → 6 con DIAGNOSTICO_INICIAL.json del respaldo. Prueba SEB realmente.' Yellow
        }
    }finally{if($lock){$lock.ReleaseMutex();$lock.Dispose()}}
}
function V-RestoreMenu {
    Assert-Admin;$lock=V-Lock
    try {
        $root=V-TransactionRoot
        Get-ChildItem -LiteralPath $root -Filter VIRTUALIZACION.json -Recurse -File | Select-Object FullName | Format-Table -Wrap | Out-Host
        $path=(Read-Host 'Ruta completa de VIRTUALIZACION.json (Enter cancela)').Trim('"')
        if(!$path){return}
        $tx=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        V-ValidateTx $tx (V-GetSystem) (Split-Path $path -Parent)
        $tx.Operations | Format-Table Kind,Name,State -Wrap | Out-Host
        if((Read-Host 'Restaurar solo cambios de este módulo: escribe RESTAURAR') -cne 'RESTAURAR'){return}
        V-RestoreTx $tx $path | Format-List | Out-Host
        Backup-Mirror (Split-Path $path -Parent)
    }finally{if($lock){$lock.ReleaseMutex();$lock.Dispose()}}
}
function V-Compare($before,$after) {
    if($before.Schema -ne 'RTICS-VIRT-DIAG-1' -or $after.Schema -ne 'RTICS-VIRT-DIAG-1' -or !$before.Sections.System.Data.Product.UUID -or $before.Sections.System.Data.Product.UUID -ne $after.Sections.System.Data.Product.UUID -or $before.Computer -ne $after.Computer){throw 'Los diagnósticos no identifican el mismo equipo.'}
    $rows=@();$old=@{};foreach($r in $before.Rows){$old[$r.Component]=$r}
    foreach($r in $after.Rows){$prior=$old[$r.Component];$rows+=[pscustomobject]@{Component=$r.Component;Before=$prior.Status;After=$r.Status;Changed=($r.Status -ne $prior.Status -or $r.Detail -ne $prior.Detail);Detail=$r.Detail}}
    [pscustomobject]@{BeforeTime=$before.TimeUtc;AfterTime=$after.TimeUtc;RestartObserved=($before.Sections.System.Data.OS.LastBootUpTime -ne $after.Sections.System.Data.OS.LastBootUpTime);Rows=$rows;SEBTest=$after.SEBTest;Note='Diferencias observadas, no prueba de causalidad. Probar SEB con configuración autorizada.'}
}
function V-CompareMenu {
    $path=(Read-Host 'Ruta del diagnóstico inicial JSON (DIAGNOSTICO_INICIAL o DIAGNOSTICO_VIRTUALIZACION)').Trim('"')
    if(!$path){return};$before=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    $after=V-Diagnose;$comparison=V-Compare $before $after
    Write-AtomicJson $comparison (Join-Path $after.Folder 'COMPARACION.json')
    $comparison.Rows | Export-Csv -LiteralPath (Join-Path $after.Folder 'COMPARACION.csv') -Encoding UTF8 -NoTypeInformation
    UI-Line ('Reinicio observado entre capturas: '+$comparison.RestartObserved) Cyan
    $comparison.Rows | Format-Table -Wrap | Out-Host
    UI-Line 'Componentes que siguen activos:' Yellow
    $after.Rows | Where-Object {$_.Status -eq 'Activo'} | Format-Table -Wrap | Out-Host
    V-AnalyzeSEB $after
}
function V-ExportReport($d) {
    $file=Join-Path $d.Folder 'REPORTE_SEB.txt';$gate=V-RepairGate $d
    $text=@(
        'LabPolicy CLI | Diagnóstico de compatibilidad',
        'Creado por Joshtin Yael Cortes López',
        'REPORTE TÉCNICO DE COMPATIBILIDAD Y VIRTUALIZACIÓN',
        ('Fecha de captura UTC: '+$d.TimeUtc),('Equipo: '+$d.Computer),
        ('Identidad: '+$d.Physical.Kind),$d.Physical.Evidence,
        'No se alteran SEB, la configuración del examen ni los identificadores del hardware.',
        ('Resultado SEB: '+$d.SEBTest),
        ($d.OperatorTest | Format-List | Out-String),
        'SISTEMA / SMBIOS',($d.Sections.System.Data | ConvertTo-Json -Depth 8),
        'COMPONENTES',($d.Rows | Format-Table -Wrap | Out-String -Width 180),
        'SEB Y MENSAJES DISPONIBLES',($d.Sections.SEB.Data | ConvertTo-Json -Depth 8),
        'SEGURIDAD (NO MODIFICADA)',($d.Sections.Security | ConvertTo-Json -Depth 8),
        'DEPENDENCIAS',($d.Sections.Dependencies | ConvertTo-Json -Depth 8),
        'EVENTOS (últimos 7 días; hasta 12 por canal)',($d.Sections.Events | ConvertTo-Json -Depth 8),
        'CAUSAS ADICIONALES',($d.Findings -join [Environment]::NewLine),
        'WMI Y COMPATIBILIDAD (SOLO LECTURA)',($d.Sections.Health | ConvertTo-Json -Depth 8),
        'LIMITACIONES / MOTIVOS PARA NO REPARAR',($gate.Reasons -join [Environment]::NewLine),
        'El diagnóstico de equipo físico es heurístico y requiere corroboración presencial.',
        'Si continúa el rechazo: enviar este informe al administrador del examen. Solicitar revisión de logs, build/arquitectura aprobada y falso positivo por soporte SEB.',
        'No cambiar la configuración del examen, no degradar SEB ni desactivar más protecciones para forzar compatibilidad.',
        'Los registros pueden contener nombres de usuario, rutas, UUID y números de serie. Revisar antes de compartir. No hay envío automático.'
    )
    $text -join [Environment]::NewLine | Out-File -LiteralPath $file -Encoding UTF8
    UI-Line ('Reporte exportado: '+$file) Green
}
function Virtualization-Menu {
    while($true){
        UI-Title
        UI-Line 'Administración autorizada de equipos locales' DarkCyan
        UI-Section 'COMPATIBILIDAD Y VIRTUALIZACIÓN | SIN CONEXIÓN'
        UI-Line '[1] Diagnóstico completo de virtualización' Cyan
        UI-Line '[2] Analizar compatibilidad con SEB' Cyan
        UI-Line '[3] Reparar detección en PC física' Yellow
        UI-Line '[4] Ver componentes y dependencias' White
        UI-Line '[5] Restaurar configuración anterior' Magenta
        UI-Line '[6] Comparar diagnósticos (después del reinicio)' Cyan
        UI-Line '[7] Exportar reporte técnico' White
        UI-Line '[C] Plan ampliado: diagnosticar, aplicar y verificar' Magenta
        UI-Line '[A] Diagnosticar y reparar automáticamente (una confirmación)' Green
        UI-Line '[8] Volver al menú principal' DarkGray
        $choice=(Read-Host '  Elige una opción').Trim().ToUpperInvariant()
        if($choice -eq '8'){return}
        try{
            switch($choice){
                '1'{$null=V-Diagnose}
                '2'{$d=V-Diagnose;V-AnalyzeSEB $d;V-ExportReport $d}
                '3'{V-StartRepair}
                'A'{V-StartRepair -Automatic}
                'C'{V-StartRepair -Combo}
                '4'{if(!$script:vLastDiagnostic){$null=V-Diagnose};V-ShowDependencies $script:vLastDiagnostic}
                '5'{V-RestoreMenu}
                '6'{V-CompareMenu}
                '7'{if(!$script:vLastDiagnostic){$null=V-Diagnose};V-ExportReport $script:vLastDiagnostic}
                default{UI-Line 'Opción no válida.' Yellow}
            }
        }catch{UI-Line ('No se completó: '+$_.Exception.Message) Red}
        UI-Pause
    }
}
