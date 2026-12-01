# RTICS 5.0 - Cambios complementarios, seleccionados individualmente.
function Extra-Hash($data) {
    $json=ConvertTo-Json -InputObject $data -Depth 15 -Compress
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))) }
    finally { $sha.Dispose() }
}
function Office-Paths {
    foreach ($root in @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object { $_ } | Select-Object -Unique) {
        foreach ($exe in @('WINWORD.EXE','EXCEL.EXE','POWERPNT.EXE')) { Join-Path $root ('Microsoft Office\root\Office16\'+$exe) }
    }
}
function Read-Srp([string]$path) {
    if (!(Test-Path -LiteralPath $path)) { return [pscustomobject]@{Present=$false;Values=@()} }
    $key=Get-Item -LiteralPath $path
    if (@(Get-ChildItem -LiteralPath $path).Count) { throw 'Regla SRP con subclaves: requiere revision.' }
    $values=@(foreach ($name in @($key.GetValueNames() | Sort-Object)) {
        [pscustomobject]@{Name=$name;Kind=$key.GetValueKind($name).ToString();Value=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
    })
    return [pscustomobject]@{Present=$true;Values=$values}
}
function Extra-Adapter([string]$guid) {
    $matches=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { [string]$_.InterfaceGuid -ieq $guid })
    if ($matches.Count -ne 1) { throw 'Adaptador ausente o identidad no unica.' }
    return $matches[0]
}
function Extra-Rule([string]$name) {
    # Comparar Name literalmente evita comodines en consultas y modificaciones.
    $matches=@(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object { $_.Name -ceq $name })
    if ($matches.Count -ne 1) { throw 'Regla local ausente o identidad no unica.' }
    return $matches[0]
}
function Local-OutboundBlocks {
    $rules=@(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop)
    # Filtrar en memoria: una consulta CIM filtrada puede emitir NotFound
    # cuando sencillamente no existen reglas de bloqueo coincidentes.
    return @($rules | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Direction -eq 'Outbound' -and [string]$_.Action -eq 'Block' })
}
function Firewall-State($rule) {
    $address=@($rule | Get-NetFirewallAddressFilter -ErrorAction Stop)
    $app=@($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop)
    $port=@($rule | Get-NetFirewallPortFilter -ErrorAction Stop)
    return [pscustomobject]@{Enabled=[string]$rule.Enabled;Definition=[pscustomobject]@{Direction=[string]$rule.Direction;Action=[string]$rule.Action;Profile=[string]$rule.Profile;Program=@($app.Program);Package=@($app.Package);LocalAddress=@($address.LocalAddress);RemoteAddress=@($address.RemoteAddress);Protocol=@($port.Protocol);LocalPort=@($port.LocalPort);RemotePort=@($port.RemotePort)}}
}
function Service-Targets {
    return @{'USBSTOR'=3;'UASPStor'=3;'msiserver'=3;'WlanSvc'=2;'bthserv'=3}
}
function Read-Extra($op) {
    switch ($op.Kind) {
        'ServiceStart' {
            $key=Get-Item -LiteralPath $op.Target
            return [pscustomobject]@{Value=[int]$key.GetValue('Start');Kind=$key.GetValueKind('Start').ToString()}
        }
        'Adapter' { $a=Extra-Adapter $op.Target; return [pscustomobject]@{Down=([string]$a.AdminStatus -in @('Down','2'))} }
        'Firewall' { return Firewall-State (Extra-Rule $op.Target) }
        'SrpDefault' { $key=Get-Item -LiteralPath $op.Target; return [pscustomobject]@{Value=[int]$key.GetValue('DefaultLevel');Kind=$key.GetValueKind('DefaultLevel').ToString()} }
        'KnownPolicy' {
            if (Test-Path -LiteralPath $op.Target) {
                $key=Get-Item -LiteralPath $op.Target
                if ($key.GetValueNames() -contains $op.ValueName) { return [pscustomobject]@{Present=$true;Kind=$key.GetValueKind($op.ValueName).ToString();Value=$key.GetValue($op.ValueName)} }
            }
            return [pscustomobject]@{Present=$false;Kind=$null;Value=$null}
        }
        'Acl' { return [pscustomobject]@{Sddl=(Get-Acl -LiteralPath $op.Target).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)} }
        'Srp' { return Read-Srp $op.Target }
        default { throw 'Tipo de cambio complementario no permitido.' }
    }
}
function Validate-Extra($op) {
    if ($op.Kind -notin @('ServiceStart','Adapter','Firewall','Acl','Srp','SrpDefault','KnownPolicy')) { throw 'Tipo de operacion fuera de alcance.' }
    switch ($op.Kind) {
        'ServiceStart' {
            $prefix='HKLM:\SYSTEM\CurrentControlSet\Services\'
            $name=Split-Path $op.Target -Leaf
            $map=Service-Targets
            if (!$map.ContainsKey($name) -or $op.Target -ine ($prefix+$name) -or $op.Before.Kind -ne 'DWord' -or $op.Before.Value -ne 4 -or $op.After.Value -ne $map[$name] -or $op.After.Kind -ne 'DWord') { throw 'Operacion de servicio fuera de alcance.' }
        }
        'SrpDefault' {
            if ($op.Target -ine 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers' -or $op.Before.Kind -ne 'DWord' -or $op.Before.Value -ne 0 -or $op.After.Value -ne 262144 -or $op.After.Kind -ne 'DWord') { throw 'Cambio de nivel SRP fuera de alcance.' }
        }
        'KnownPolicy' {
            if (!$allowed.ContainsKey(($op.Target+'|'+$op.ValueName)) -or !$op.Before.Present -or $op.After.Present -or !(Is-Restriction $op.ValueName $op.Before.Kind $op.Before.Value)) { throw 'Valor de politica fuera de la lista permitida.' }
            if ($op.Target -like 'HKCU:*' -and $op.ProfileSid -ne $sid) { throw 'La politica personal requiere la cuenta original.' }
        }
        'Adapter' {
            [void][guid]::Parse($op.Target)
            $a=Extra-Adapter $op.Target
            if (!$a.HardwareInterface -and $a.InterfaceDescription -notmatch 'Wireless|Wi-Fi|Bluetooth') { throw 'Adaptador virtual fuera del alcance.' }
            if (!$op.Before.Down -or $op.After.Down) { throw 'Plan de adaptador no valido.' }
        }
        'Firewall' {
            $r=Extra-Rule $op.Target
            if ([string]$r.Direction -ne 'Outbound' -or [string]$r.Action -ne 'Block' -or $op.Before.Enabled -ne 'True' -or $op.After.Enabled -ne 'False') { throw 'Regla de firewall fuera del alcance.' }
        }
        'Acl' {
            if ($op.ProfileSid -notmatch '^S-1-5-21-[0-9-]+$') { throw 'Identidad de perfil fuera del alcance.' }
            $profile=Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\'+$op.ProfileSid) -Name ProfileImagePath
            $parent=[IO.Path]::GetFullPath([Environment]::ExpandEnvironmentVariables($profile.ProfileImagePath)).TrimEnd('\')
            $leaf=Split-Path $op.Target -Leaf
            if ($leaf -notin @('Downloads','Pictures','Videos','Desktop','Documents') -or [IO.Path]::GetFullPath($op.Target).TrimEnd('\') -ine (Join-Path $parent $leaf)) { throw 'Carpeta fuera del perfil registrado.' }
            if ((Get-Item -LiteralPath $op.Target).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Se omiten enlaces y carpetas redirigidas.' }
        }
        'Srp' {
            if ($op.Target -notmatch '^HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers\\0\\Paths\\\{[0-9a-fA-F-]+\}$' -or !$op.Before.Present -or $op.After.Present) { throw 'Ruta SRP fuera del alcance.' }
            $item=@($op.Before.Values | Where-Object { $_.Name -eq 'ItemData' -and $_.Kind -eq 'String' })
            if ($item.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$item[0].Value)) { throw 'Regla SRP sin ruta identificable.' }
            foreach ($v in $op.Before.Values) { if ($v.Kind -notin @('String','ExpandString','DWord','QWord','MultiString','Binary')) { throw 'Tipo de registro no recuperable automaticamente.' } }
        }
    }
}
function Write-Extra($op,$state) {
    Validate-Extra $op
    switch ($op.Kind) {
        'ServiceStart' { Set-ItemProperty -LiteralPath $op.Target -Name Start -Value ([int]$state.Value) }
        'SrpDefault' { Set-ItemProperty -LiteralPath $op.Target -Name DefaultLevel -Value ([int]$state.Value) }
        'KnownPolicy' {
            if (!$state.Present) { Remove-ItemProperty -LiteralPath $op.Target -Name $op.ValueName -ErrorAction Stop }
            else {
                if (!(Test-Path -LiteralPath $op.Target)) { New-Item -Path $op.Target -Force | Out-Null }
                $value=$state.Value; if ($state.Kind -eq 'DWord') { $value=[int]$value }
                New-ItemProperty -LiteralPath $op.Target -Name $op.ValueName -PropertyType $state.Kind -Value $value -Force | Out-Null
            }
        }
        'Adapter' {
            $a=Extra-Adapter $op.Target
            if ($state.Down) { $a | Disable-NetAdapter -Confirm:$false -ErrorAction Stop }
            else { $a | Enable-NetAdapter -Confirm:$false -ErrorAction Stop }
        }
        'Firewall' {
            Extra-Rule $op.Target | Set-NetFirewallRule -Enabled $state.Enabled -ErrorAction Stop
        }
        'Acl' {
            $acl=Get-Acl -LiteralPath $op.Target
            $acl.SetSecurityDescriptorSddlForm([string]$state.Sddl,[Security.AccessControl.AccessControlSections]::Access)
            Set-Acl -LiteralPath $op.Target -AclObject $acl -ErrorAction Stop
        }
        'Srp' {
            if (!$state.Present) {
                # DeleteSubKey rechaza subclaves nuevas; nunca borra un arbol.
                $relative=$op.Target.Substring('HKLM:\'.Length)
                $leaf=Split-Path $relative -Leaf
                $parentName=Split-Path $relative -Parent
                $parent=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($parentName,$true)
                if ($null -eq $parent) { throw 'No se pudo abrir el contenedor SRP.' }
                try { $parent.DeleteSubKey($leaf,$false) } finally { $parent.Dispose() }
            }
            else {
                if (!(Test-Path -LiteralPath $op.Target)) { New-Item -Path $op.Target -Force | Out-Null }
                $key=Get-Item -LiteralPath $op.Target
                foreach ($v in $state.Values) {
                    $value=$v.Value
                    switch ($v.Kind) {
                        'DWord' { $value=[int]$value }
                        'QWord' { $value=[long]$value }
                        'Binary' { $value=[byte[]]$value }
                        'MultiString' { $value=[string[]]$value }
                        default { $value=[string]$value }
                    }
                    $key.SetValue([string]$v.Name,$value,[Microsoft.Win32.RegistryValueKind]$v.Kind)
                }
            }
        }
    }
}
function New-Extra([string]$kind,[string]$target,[string]$detail,$before,$after,[string]$profileSid='') {
    [pscustomobject]@{Id=0;Kind=$kind;Target=$target;Detail=$detail;Before=$before;After=$after;ProfileSid=$profileSid;BeforeHash=(Extra-Hash $before);AfterHash=(Extra-Hash $after);State='PLANIFICADO'}
}
function Extra-Issue([string]$text) { $script:extraIssues+=$text; Log $text }
function Find-Extras {
    $script:extraIssues=@()
    $ops=@()
    foreach ($service in @((Service-Targets).Keys | Sort-Object)) { try {
        $path='HKLM:\SYSTEM\CurrentControlSet\Services\'+$service
        if (Test-Path -LiteralPath $path) {
            $key=Get-Item -LiteralPath $path
            if ($key.GetValueKind('Start').ToString() -eq 'DWord' -and $key.GetValue('Start') -eq 4) {
                $desired=(Service-Targets)[$service]
                $ops+=New-Extra ServiceStart $path ("Permitir iniciar $service (Start 4 -> $desired). No se inicia ahora; puede requerir reinicio.") ([pscustomobject]@{Value=4;Kind='DWord'}) ([pscustomobject]@{Value=$desired;Kind='DWord'})
            }
        }
    } catch { Extra-Issue "Servicio $service pendiente: $($_.Exception.Message)" } }
    try {
        foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)) {
            if ([string]$a.AdminStatus -notin @('Down','2')) { continue }
            if (!$a.HardwareInterface -and $a.InterfaceDescription -notmatch 'Wireless|Wi-Fi|Bluetooth') { continue }
            $ops+=New-Extra Adapter ([string]$a.InterfaceGuid) ("Habilitar adaptador: $($a.Name) / $($a.InterfaceDescription). Puede cambiar la conectividad.") ([pscustomobject]@{Down=$true}) ([pscustomobject]@{Down=$false})
        }
    } catch { Extra-Issue "Adaptadores pendientes: $($_.Exception.Message)" }
    try {
        $localBlocks=@(Local-OutboundBlocks)
        if (!$localBlocks.Count) { Log 'Firewall local: sin reglas habilitadas de bloqueo saliente en la consulta. No demuestra ausencia de otros filtros.' }
        foreach ($r in $localBlocks) {
            try {
                $address=@($r | Get-NetFirewallAddressFilter -ErrorAction Stop)
                $app=@($r | Get-NetFirewallApplicationFilter -ErrorAction Stop)
                $ports=@($r | Get-NetFirewallPortFilter -ErrorAction Stop)
                $remote=@($address.RemoteAddress)
                $broad=$app.Count -eq 1 -and [string]$app[0].Program -eq 'Any' -and $ports.Count -eq 1 -and [string]$ports[0].Protocol -eq 'Any' -and $remote.Count -eq 1 -and $remote[0] -in @('Any','Internet')
                if ($r.DisplayName -ne 'Rms_Bloqueo_Internet' -and !$broad) { continue }
                $before=Firewall-State $r
                $after=[pscustomobject]@{Enabled='False';Definition=$before.Definition}
                $ops+=New-Extra Firewall ([string]$r.Name) ("Desactivar SOLO la regla local '$($r.DisplayName)' (destino: $($remote -join ',')). No desactiva el firewall.") $before $after
            } catch { Extra-Issue "Regla de firewall no evaluable: $($r.Name) : $($_.Exception.Message)" }
        }
    } catch { Extra-Issue "Firewall pendiente: $($_.Exception.Message)" }
    try {
        $rootSrp='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
        if (Test-Path -LiteralPath $rootSrp) {
            $key=Get-Item -LiteralPath $rootSrp
            if ($key.GetValueNames() -contains 'DefaultLevel' -and $key.GetValueKind('DefaultLevel').ToString() -eq 'DWord' -and $key.GetValue('DefaultLevel') -eq 0) {
                $ops+=New-Extra SrpDefault $rootSrp 'Permitir ejecucion por defecto en SRP (0 -> 262144). Amplia las aplicaciones permitidas; conserva las reglas explicitas.' ([pscustomobject]@{Value=0;Kind='DWord'}) ([pscustomobject]@{Value=262144;Kind='DWord'})
            }
        }
        $baseSrp='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers\0\Paths'
        if (Test-Path -LiteralPath $baseSrp) { foreach ($key in Get-ChildItem -LiteralPath $baseSrp) {
            try {
                $path='HKLM:\'+$key.Name.Substring('HKEY_LOCAL_MACHINE\'.Length)
                $state=Read-Srp $path
                $item=@($state.Values | Where-Object { $_.Name -eq 'ItemData' -and $_.Kind -eq 'String' })
                if ($item.Count -eq 1 -and ![string]::IsNullOrWhiteSpace([string]$item[0].Value)) {
                    $op=New-Extra Srp $path ("Retirar SOLO la regla SRP de $($item[0].Value). Si una GPO la impone, puede regresar.") $state ([pscustomobject]@{Present=$false;Values=@()})
                    Validate-Extra $op
                    $ops+=$op
                }
            } catch { Extra-Issue "Regla SRP pendiente: $($key.Name) : $($_.Exception.Message)" }
        } }
    } catch { Extra-Issue "SRP pendiente: $($_.Exception.Message)" }
    try {
        $profiles='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        foreach ($p in Get-ChildItem -LiteralPath $profiles) {
            if ($p.PSChildName -notmatch '^S-1-5-21-[0-9-]+$') { continue }
            try {
                $root=[Environment]::ExpandEnvironmentVariables([string]$p.GetValue('ProfileImagePath'))
                foreach ($leaf in @('Downloads','Pictures','Videos','Desktop','Documents')) {
                    $folder=Join-Path $root $leaf
                    if (!(Test-Path -LiteralPath $folder -PathType Container)) { continue }
                    if ((Get-Item -LiteralPath $folder).Attributes -band [IO.FileAttributes]::ReparsePoint) { Extra-Issue "Carpeta redirigida pendiente: $folder"; continue }
                    $acl=Get-Acl -LiteralPath $folder
                    $before=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
                    $deniedSids=@($p.PSChildName,'S-1-1-0','S-1-5-11','S-1-5-32-545')
                    $denies=@($acl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference.Value -in $deniedSids })
                    if (!$denies.Count) { continue }
                    foreach ($deny in $denies) { $acl.RemoveAccessRuleSpecific($deny) }
                    $after=$acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
                    $identities=@($denies | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique) -join ', '
                    $ops+=New-Extra Acl $folder ("Retirar $($denies.Count) denegaciones explicitas en $folder para SID: $identities. Puede ampliar acceso; conserva otras entradas y herencia.") ([pscustomobject]@{Sddl=$before}) ([pscustomobject]@{Sddl=$after}) $p.PSChildName
                }
            } catch { Extra-Issue "Permisos del perfil pendientes: $($p.PSChildName) : $($_.Exception.Message)" }
        }
    } catch { Extra-Issue "Inventario de carpetas pendiente: $($_.Exception.Message)" }
    Save-Json $script:extraIssues (Join-Path $run 'COMPLEMENTARIOS_PENDIENTES.json')
    $i=0
    foreach ($op in $ops) { $i++; $op.Id=$i; $op }
}
function Select-Extras {
    $all=@($script:extraInventory)
    if (!$all.Count) { return @() }
    Show 'CAMBIOS COMPLEMENTARIOS OPCIONALES. Un adaptador deshabilitado o una denegacion puede ser intencional.'
    foreach ($op in $all) { Show ("[{0}] {1}: {2}" -f $op.Id,$op.Kind,$op.Detail) }
    $answer=(Read-Host 'Selecciona IDs separados por coma, TODOS, o Enter para omitir').Trim()
    if (!$answer) { return @() }
    if ($answer -ceq 'TODOS') { return $all }
    if ($answer -notmatch '^\d+(\s*,\s*\d+)*$') { throw 'Seleccion no valida. No se modifico Windows.' }
    $ids=@($answer.Split(',') | ForEach-Object { [int]$_.Trim() } | Select-Object -Unique)
    foreach ($id in $ids) { if ($id -notin @($all.Id)) { throw 'ID no disponible. No se modifico Windows.' } }
    return @($all | Where-Object { $_.Id -in $ids })
}
function Direct-PolicyExtras($blockedHives) {
    foreach ($item in @(Candidates)) {
        if ($item.Path.Split(':')[0] -notin $blockedHives) { continue }
        if ($item.Path -like 'HKCU:*' -and !$sameUser) { continue }
        $before=[pscustomobject]@{Present=$true;Kind=$item.Kind;Value=$item.Value}
        $after=[pscustomobject]@{Present=$false;Kind=$null;Value=$null}
        $op=New-Extra KnownPolicy $item.Path ("Retirar SOLO $($item.Name)=$($item.Value) del registro respaldado. El origen GPO no se comprobo; podria reaparecer.") $before $after $sid
        $op | Add-Member -NotePropertyName ValueName -NotePropertyValue $item.Name
        $op
    }
}
function Preflight-Extras($ops) {
    foreach ($op in @($ops)) {
        Validate-Extra $op
        if ((Extra-Hash (Read-Extra $op)) -ne $op.BeforeHash) { throw "Cambio concurrente: $($op.Detail)" }
    }
}
function Apply-Extras($ops) {
    foreach ($op in @($ops)) {
        Preflight-Extras @($op)
        $script:mutationStarted=$true
        $op.State='INICIADO'; Save-Manifest
        Journal 'EXTRA' ($op.Kind+':'+$op.Target) 'INICIO'
        Write-Extra $op $op.After
        if ((Extra-Hash (Read-Extra $op)) -ne $op.AfterHash) { throw "Cambio complementario no verificado: $($op.Detail)" }
        $op.State='APLICADO'; Save-Manifest
        Journal 'EXTRA' ($op.Kind+':'+$op.Target) 'VERIFICADO'
    }
}
function Restore-Extras($ops) {
    $failures=@()
    $list=@($ops); [array]::Reverse($list)
    foreach ($op in $list) {
        try {
            if ($op.State -eq 'PLANIFICADO') { continue }
            Validate-Extra $op
            $hash=Extra-Hash (Read-Extra $op)
            if ($hash -eq $op.BeforeHash) { continue }
            if ($hash -ne $op.AfterHash) { throw 'Hay un estado posterior diferente; se conserva el conflicto.' }
            Write-Extra $op $op.Before
            if ((Extra-Hash (Read-Extra $op)) -ne $op.BeforeHash) { throw 'Restauracion no verificada.' }
            $op.State='RESTAURADO'
            Journal 'REVERTIR_EXTRA' ($op.Kind+':'+$op.Target) 'VERIFICADO'
        } catch { $failures+="$($op.Kind) $($op.Target): $($_.Exception.Message)" }
    }
    return $failures
}
