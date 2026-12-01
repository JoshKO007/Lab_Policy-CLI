# Only this module writes virtualization settings. No services or security policies are changed.
function V-RunMutation([string]$exe,[string]$arguments) {
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=Join-Path $env:WINDIR ('System32\'+$exe);$info.Arguments=$arguments
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $p=New-Object Diagnostics.Process;$p.StartInfo=$info
    try {
        [void]$p.Start();$out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
        while(!$p.WaitForExit(1000)){Write-Progress -Activity 'Windows aplica el cambio; no cierres esta ventana' -Status $exe}
        $p.WaitForExit();[pscustomobject]@{Code=$p.ExitCode;Out=$out.GetAwaiter().GetResult();Error=$err.GetAwaiter().GetResult()}
    } finally { Write-Progress -Activity 'Windows aplica el cambio; no cierres esta ventana' -Completed;$p.Dispose() }
}
function V-TransactionRoot {
    $path=Join-Path $env:ProgramData 'RTICS\Virtualizacion'
    [void](New-Item -ItemType Directory -Path $path -Force)
    # Machine-wide journal survives changing the elevated account. Only administrators/SYSTEM can write.
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @('S-1-5-32-544','S-1-5-18')){
        $identity=New-Object Security.Principal.SecurityIdentifier($sid)
        $rule=New-Object Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
    $path
}
function V-Lock {
    $mutex=New-Object Threading.Mutex($false,'Global\RTICS-Virtualization-v1')
    try { $held=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held=$true }
    if(!$held){$mutex.Dispose();throw 'Otra operación de virtualización de LabPolicy CLI está activa.'}
    $mutex
}
function V-SaveTx($tx,[string]$path,[string]$message) {
    $tx.UpdatedUtc=(Get-Date).ToUniversalTime().ToString('o')
    $tx.History=@($tx.History)+@([pscustomobject]@{TimeUtc=$tx.UpdatedUtc;Message=$message})
    Write-AtomicJson $tx $path
}
function V-BackupBcd([string]$folder) {
    $file=Join-Path $folder ('BCD-'+[guid]::NewGuid().ToString('N')+'.bak')
    $r=V-RunMutation 'bcdedit.exe' ('/export "'+$file+'"')
    if($r.Code -ne 0 -or !(Test-Path -LiteralPath $file) -or (Get-Item -LiteralPath $file).Length -eq 0){throw "No se pudo respaldar BCD (código $($r.Code)): $($r.Error) $($r.Out)"}
    [pscustomobject]@{File=(Split-Path $file -Leaf);SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash}
}
function V-BcdEqual($a,$b) { ($a.Entry -eq $b.Entry -and $a.Present -eq $b.Present -and (!$a.Present -or $a.Value -eq $b.Value)) }
function V-FeatureMap($features) { $map=@{};foreach($f in $features){$map[$f.FeatureName]=[string]$f.State};return $map }
function V-AllowedFeature([string]$name) {
    $name -in @('Microsoft-Hyper-V-All','Microsoft-Hyper-V','Microsoft-Hyper-V-Hypervisor','Microsoft-Hyper-V-Services','Microsoft-Hyper-V-Tools-All','Microsoft-Hyper-V-Management-Clients','Microsoft-Hyper-V-Management-PowerShell','VirtualMachinePlatform','HypervisorPlatform','Containers-DisposableClientVM','Microsoft-Windows-Subsystem-Linux')
}
function V-BuildPlan($d,[int[]]$ids) {
    $ops=@();$map=V-FeatureMap $d.Sections.Features.Data
    foreach($c in V-Catalog | Where-Object {$ids -contains $_.Id}){
        if($c.Kind -eq 'BCD'){
            $b=$d.Sections.BCD.Data
            if(!$b.Present -or $b.Value -ne 'off'){$ops+=[pscustomobject]@{Kind='BCD';Name=$c.Name;Before=$b;After=$null;State='Planned';Affected=@();Error=$null;ReturnCode=$null}}
        } elseif($map[$c.Name] -eq 'Enabled') {
            # Group disabling is allowed only if every installed member has a known stable state.
            if($c.Id -eq 2 -and @($d.Sections.Features.Data | Where-Object {$_.FeatureName -like 'Microsoft-Hyper-V*' -and (!(V-AllowedFeature $_.FeatureName) -or $_.State -ne 'Enabled')}).Count){throw 'Hyper-V parcial o no reconocido: no se desactiva el grupo para evitar habilitar subcomponentes ajenos al restaurarlo. Evalúa solo BCD si es elegible.'}
            $ops+=[pscustomobject]@{Kind='Feature';Name=$c.Name;Before='Enabled';After=$null;State='Planned';Affected=@();Error=$null;ReturnCode=$null}
        }
    }
    return ,$ops
}
function V-GuardLive {
    Assert-Admin
    $s=V-GetSecurity;$b=V-GetBitLocker;$sys=V-GetSystem
    if($s.Protected -or $s.ManagementHints -or $sys.Computer.PartOfDomain -or $b.ProtectionStatus -ne 0){throw 'Cambió el estado de protección/administración. No se modifica el equipo.'}
    if((V-PhysicalAssessment $sys).Kind -ne 'Compatible con equipo físico'){throw 'Identidad física no verificable.'}
}
function V-ApplyTx($tx,[string]$path) {
    $folder=Split-Path $path -Parent
    foreach($op in $tx.Operations){
        if($op.State -ne 'Planned'){continue}
        try {
            V-GuardLive
            $before=@(V-ReadFeatures);$map=V-FeatureMap $before
            if($map.ContainsKey('Windows-Defender-ApplicationGuard') -and $map['Windows-Defender-ApplicationGuard'] -notin @('Disabled','DisabledWithPayloadRemoved')){throw 'Application Guard activo o pendiente; no se modifica su infraestructura.'}
            if($op.Kind -eq 'Feature' -and $map[$op.Name] -ne $op.Before){throw 'Estado de componente cambió desde el diagnóstico.'}
            if($op.Kind -eq 'BCD' -and !(V-BcdEqual (V-ReadBcd) $op.Before)){throw 'BCD cambió desde el diagnóstico.'}
            $snap=Join-Path $folder ('Antes-'+[guid]::NewGuid().ToString('N')+'.json')
            Write-AtomicJson ([pscustomobject]@{Features=$before;BCD=(V-ReadBcd);TimeUtc=(Get-Date).ToUniversalTime().ToString('o')}) $snap
            $backup=V-BackupBcd $folder;$tx.Backups=@($tx.Backups)+@($backup)
            $tx | Add-Member -NotePropertyName LastMutationBoot -NotePropertyValue (V-GetSystem).OS.LastBootUpTime -Force
            $tx.RebootRequired=$true
            $op.State='Started';V-SaveTx $tx $path ('Antes de modificar '+$op.Name)
            if($op.Kind -eq 'BCD'){$r=V-RunMutation 'bcdedit.exe' ('/set '+$op.Before.Entry+' hypervisorlaunchtype off')}
            else{$r=V-RunMutation 'dism.exe' ('/Online /Disable-Feature /FeatureName:'+$op.Name+' /NoRestart')}
            $op.ReturnCode=$r.Code
            $r | ConvertTo-Json | Out-File -LiteralPath (Join-Path $folder ($op.Name+'-salida.txt')) -Encoding UTF8
            if($op.Kind -eq 'BCD'){
                $op.After=V-ReadBcd
                if(!$op.After.Present -or $op.After.Value -ne 'off' -or $op.After.Entry -ne $op.Before.Entry){throw 'No se verificó el cambio solicitado en BCD.'}
            } else {
                $after=V-FeatureMap @(V-ReadFeatures);$affected=@();$unexpected=@()
                foreach($name in $map.Keys){if($after[$name] -ne $map[$name]){
                    if(($name -eq $op.Name -or ($op.Name -eq 'Microsoft-Hyper-V-All' -and $name -like 'Microsoft-Hyper-V*')) -and (V-AllowedFeature $name) -and $map[$name] -eq 'Enabled' -and $after[$name] -in @('Disabled','DisablePending')){
                        $affected+=[pscustomobject]@{Name=$name;Before=$map[$name];After=$after[$name];Restored=$false}
                    }else{$unexpected+=$name}
                }}
                $op.Affected=$affected;$op.After=$after[$op.Name]
                if($unexpected.Count){$tx.Unexpected=@($tx.Unexpected)+$unexpected;throw ('DISM cambió componentes fuera del plan: '+($unexpected -join ', ')+'. Revisión manual; no se sobrescriben.')}
                if($op.After -notin @('Disabled','DisablePending')){throw 'No se verificó la desactivación.'}
            }
            $op.State='Applied';V-SaveTx $tx $path ('Verificado '+$op.Name+'; código '+$r.Code)
            if($r.Code -notin @(0,3010)){throw "Windows devolvió código $($r.Code) aunque se observaron cambios."}
        } catch {
            $op.Error=$_.Exception.Message
            if($op.State -eq 'Started'){$op.State='Uncertain'}elseif($op.State -eq 'Planned'){$op.State='NotApplied'}
            $tx.Status='Partial';V-SaveTx $tx $path ('Detenido: '+$op.Error)
            return
        }
    }
    $tx.Status='Applied';V-SaveTx $tx $path 'Aplicación terminada. Reiniciar manualmente y comparar; SEB NO está validado.'
}
function V-ValidateTx($tx,$system,[string]$folder) {
    if($tx.Schema -ne 'RTICS-VIRT-TX-1' -or $tx.Computer -ne $env:COMPUTERNAME -or !$tx.UUID -or $tx.UUID -ne $system.Product.UUID){throw 'Respaldo no corresponde a este equipo o formato.'}
    if(!$tx.Backups.Count){throw 'Falta respaldo BCD inicial.'}
    foreach($b in $tx.Backups){
        if($b.File -notmatch '^BCD-[0-9a-f]{32}\.bak$'){throw 'Ruta de respaldo inválida.'}
        $file=Join-Path $folder $b.File
        if(!(Test-Path -LiteralPath $file) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $b.SHA256){throw 'Respaldo BCD ausente o con hash diferente.'}
    }
    foreach($op in $tx.Operations){
        if($op.Kind -eq 'BCD'){
            if($op.Name -ne 'HypervisorLaunchType' -or $op.Before.Entry -notmatch '^\{[0-9a-f-]{36}\}$' -or ($op.Before.Present -and $op.Before.Value -notin @('auto','off'))){throw 'Operación BCD inválida.'}
        }elseif($op.Kind -eq 'Feature'){
            if(!(V-AllowedFeature $op.Name) -or $op.Before -ne 'Enabled'){throw 'Componente fuera del catálogo.'}
            foreach($a in $op.Affected){if(!(V-AllowedFeature $a.Name) -or $a.Before -ne 'Enabled' -or $a.After -notin @('Disabled','DisablePending') -or !($a.Name -eq $op.Name -or ($op.Name -eq 'Microsoft-Hyper-V-All' -and $a.Name -like 'Microsoft-Hyper-V*'))){throw 'Cambio dependiente no autorizado.'}}
        }else{throw 'Tipo de operación no admitido.'}
    }
}
function V-RestoreTx($tx,[string]$path) {
    Assert-Admin;$folder=Split-Path $path -Parent
    V-ValidateTx $tx (V-GetSystem) $folder
    $problems=@();$restart=$false
    foreach($op in $tx.Operations){
        if($op.State -in @('Planned','NotApplied','Restored')){continue}
        if($op.State -in @('Started','Uncertain')){$problems+=($op.Name+': operación interrumpida/no verificable; revisar sus snapshots antes de recuperación manual.');continue}
        try {
            if($op.Kind -eq 'BCD'){
                $now=V-ReadBcd
                if(!(V-BcdEqual $now $op.Before)){
                    if(!$op.After -or !(V-BcdEqual $now $op.After)){throw 'BCD difiere del estado aplicado; no sobrescribir cambios externos.'}
                    if((V-GetBitLocker).ProtectionStatus -ne 0){throw 'BitLocker activo: revisión administrativa antes de cambiar arranque.'}
                    $tx.Backups=@($tx.Backups)+@(V-BackupBcd $folder)
                    $tx | Add-Member -NotePropertyName LastMutationBoot -NotePropertyValue (V-GetSystem).OS.LastBootUpTime -Force
                    $tx.RebootRequired=$true
                    V-SaveTx $tx $path 'Respaldo antes de restaurar BCD'
                    $args='/deletevalue '+$op.Before.Entry+' hypervisorlaunchtype'
                    if($op.Before.Present){$args='/set '+$op.Before.Entry+' hypervisorlaunchtype '+$op.Before.Value}
                    $r=V-RunMutation 'bcdedit.exe' $args
                    if($r.Code -ne 0 -or !(V-BcdEqual (V-ReadBcd) $op.Before)){throw "Restauración BCD no verificada, código $($r.Code)."}
                    $restart=$true
                }
                $op.State='Restored'
            }else{
                # Parent features before children. No /All: never enable unrelated parents implicitly.
                $ordered=@($op.Affected | Sort-Object @{E={switch($_.Name){'Microsoft-Hyper-V-All'{0};'Microsoft-Hyper-V'{1};'Microsoft-Hyper-V-Tools-All'{1};default{2}}}},Name)
                foreach($a in $ordered){
                    $features=@(V-ReadFeatures);$map=V-FeatureMap $features;$state=$map[$a.Name]
                    if($state -eq 'Enabled'){$a.Restored=$true;continue}
                    if($state -eq 'EnablePending'){$restart=$true;continue}
                    if($state -eq 'DisablePending'){$restart=$true;throw 'Finaliza el reinicio pendiente antes de restaurar características.'}
                    if($state -ne 'Disabled'){throw ('Estado externo/no reconocido en '+$a.Name+': '+$state)}
                    $snapshot=Join-Path $folder ('Antes-Restaurar-'+[guid]::NewGuid().ToString('N')+'.json')
                    Write-AtomicJson $features $snapshot
                    $tx | Add-Member -NotePropertyName LastMutationBoot -NotePropertyValue (V-GetSystem).OS.LastBootUpTime -Force
                    $tx.RebootRequired=$true
                    V-SaveTx $tx $path ('Antes de restaurar '+$a.Name)
                    $r=V-RunMutation 'dism.exe' ('/Online /Enable-Feature /FeatureName:'+$a.Name+' /LimitAccess /NoRestart')
                    $after=V-FeatureMap @(V-ReadFeatures)
                    $r | ConvertTo-Json | Out-File -LiteralPath (Join-Path $folder ($a.Name+'-restaurar-salida.txt')) -Encoding UTF8
                    # Windows can cascade dependency changes. Record all unexpected differences for review.
                    $authorized=@($op.Affected | ForEach-Object {$_.Name})
                    foreach($n in $map.Keys){if($map[$n] -ne $after[$n] -and $authorized -notcontains $n){$tx.Unexpected=@($tx.Unexpected)+@($n);$problems+=('Cambio de dependencia no planificado durante restauración: '+$n)}}
                    if($after[$a.Name] -eq 'Enabled'){$a.Restored=$true}
                    elseif($after[$a.Name] -eq 'EnablePending'){$restart=$true}
                    else{throw ('No se restauró '+$a.Name+'; código '+$r.Code+'. Puede requerir medios locales de Windows; no se descarga contenido.')}
                    V-SaveTx $tx $path ('Restauración comprobada '+$a.Name+'; código '+$r.Code)
                    if($r.Code -notin @(0,3010)){throw ('Error de DISM '+$r.Code)}
                }
                if(!@($op.Affected | Where-Object {!$_.Restored}).Count){$op.State='Restored'}
            }
            V-SaveTx $tx $path ('Revisión de restauración: '+$op.Name)
        }catch{$problems+=($op.Name+': '+$_.Exception.Message)}
    }
    try{$restart=$restart -or (V-GetReboot).Pending}catch{$problems+='Estado de reinicio no verificable.'}
    $tx.RestoreProblems=$problems;$tx.RebootRequired=$restart
    $remaining=@($tx.Operations | Where-Object {$_.State -notin @('Planned','NotApplied','Restored')})
    if(!$remaining.Count -and !$tx.Unexpected.Count){$tx.Status='Restored'}else{$tx.Status='RestorePending'}
    V-SaveTx $tx $path 'Restauración terminada o pendiente; consultar RestoreProblems y RebootRequired.'
    [pscustomobject]@{Status=$tx.Status;Problems=$problems;RebootRequired=$restart;Unrestored=@($remaining | ForEach-Object {$_.Name});Unexpected=$tx.Unexpected}
}
