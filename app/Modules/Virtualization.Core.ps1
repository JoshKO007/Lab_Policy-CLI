# RTICS 8.0: consultas de virtualización y reglas puras de decisión.
function V-Catalog {
    @(
        [pscustomobject]@{Id=1;Name='HypervisorLaunchType';Label='Arranque del hipervisor (BCD)';Kind='BCD'},
        [pscustomobject]@{Id=2;Name='Microsoft-Hyper-V-All';Label='Microsoft Hyper-V y sus subcomponentes';Kind='Feature'},
        [pscustomobject]@{Id=3;Name='VirtualMachinePlatform';Label='Virtual Machine Platform (afecta WSL2/Docker)';Kind='Feature'},
        [pscustomobject]@{Id=4;Name='HypervisorPlatform';Label='Windows Hypervisor Platform';Kind='Feature'},
        [pscustomobject]@{Id=5;Name='Containers-DisposableClientVM';Label='Windows Sandbox';Kind='Feature'},
        [pscustomobject]@{Id=6;Name='Microsoft-Windows-Subsystem-Linux';Label='Componente WSL (puede afectar WSL1 y WSL2)';Kind='Feature'}
    )
}
function V-Native([string]$name,[string]$arguments,[int]$timeout=20) {
    Invoke-Process (Join-Path $env:WINDIR ('System32\'+$name)) $arguments $timeout
}
function V-ReadBcd {
    $r=V-Native 'bcdedit.exe' '/enum {current} /v'
    if ($r.Code -ne 0) { throw "BCD no disponible: código $($r.Code). $($r.Error) $($r.Out)" }
    V-ParseBcd $r.Out
}
function V-ParseBcd([string]$text) {
    $ids=[regex]::Matches($text,'\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}')
    if (!$ids.Count -or $text -notmatch '(?i)winload\.(efi|exe)') { throw 'Entrada BCD no reconocida; no se infiere un valor predeterminado.' }
    $m=[regex]::Matches($text,'(?im)^\s*hypervisorlaunchtype\s+(\S+)\s*$')
    if ($m.Count -gt 1 -or ($m.Count -eq 1 -and $m[0].Groups[1].Value -notmatch '^(?i:Auto|Off)$')) { throw 'HypervisorLaunchType no interpretable.' }
    $value=$null;if($m.Count){$value=$m[0].Groups[1].Value.ToLowerInvariant()}
    [pscustomobject]@{Entry=$ids[0].Value.ToLowerInvariant();Present=($m.Count -eq 1);Value=$value;Raw=$text}
}
function V-ReadFeatures {
    $features=@(Get-WindowsOptionalFeature -Online -ErrorAction Stop | Select-Object FeatureName,@{N='State';E={$_.State.ToString()}})
    if(!$features.Count){throw 'Inventario de características vacío: no verificable.'}
    $features
}
function V-State([string]$state) {
    switch ($state) {
        Enabled { 'Activo' }; Disabled { 'Desactivado' }; DisabledWithPayloadRemoved { 'No instalado' }
        EnablePending { 'Requiere reinicio' }; DisablePending { 'Requiere reinicio' }
        default { 'No verificable' }
    }
}
function V-Registry([string]$path,[string[]]$names) {
    if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) { return [pscustomobject]@{Path=$path;Present=$false;Values=@()} }
    $k=Get-Item -LiteralPath $path -ErrorAction Stop
    $values=@(foreach($n in $names){if($k.GetValueNames() -contains $n){[pscustomobject]@{Name=$n;Value=$k.GetValue($n);Kind=$k.GetValueKind($n).ToString()}}})
    [pscustomobject]@{Path=$path;Present=$true;Values=$values}
}
function V-PhysicalAssessment($system) {
    if (!$system -or !$system.Computer -or !$system.Bios -or !$system.Product) { return [pscustomobject]@{Kind='No verificable';Evidence='Faltan fabricante, modelo, BIOS o UUID.'} }
    $text=@($system.Computer.Manufacturer,$system.Computer.Model,$system.Bios.Manufacturer,$system.Bios.SMBIOSBIOSVersion,$system.Product.Vendor,$system.Product.Name) -join ' | '
    if ($text -match '(?i)VMware|VirtualBox|innotek|QEMU|KVM|Xen|Bochs|Parallels|Virtual Machine|HVM domU|Amazon EC2|Google Compute Engine|OpenStack|Nutanix') {
        return [pscustomobject]@{Kind='Indicios de máquina virtual';Evidence=$text}
    }
    if ($system.Product.UUID -notmatch '^[0-9a-fA-F-]{36}$' -or $system.Product.UUID -match '^(0|-)+$|^(F|f|-)+$' -or [string]::IsNullOrWhiteSpace($system.Computer.Model) -or $text -match '(?i)To be filled|Default string|System Product Name') {
        return [pscustomobject]@{Kind='No verificable';Evidence='Identidad incompleta o genérica; requiere comprobación física.'}
    }
    [pscustomobject]@{Kind='Compatible con equipo físico';Evidence=($text+'. Heurística, no prueba criptográfica. Requiere corroboración del operador; HypervisorPresent no identifica un huésped.')}
}
function V-GetSystem {
    $cs=Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 8 -ErrorAction Stop
    $os=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 8 -ErrorAction Stop
    [pscustomobject]@{
        Computer=($cs | Select-Object Manufacturer,Model,HypervisorPresent,PartOfDomain,Domain)
        OS=($os | Select-Object Caption,Version,BuildNumber,ProductType,OSArchitecture,LastBootUpTime)
        Bios=(Get-CimInstance Win32_BIOS -OperationTimeoutSec 8 | Select-Object Manufacturer,SerialNumber,SMBIOSBIOSVersion,SMBIOSMajorVersion,SMBIOSMinorVersion)
        Product=(Get-CimInstance Win32_ComputerSystemProduct -OperationTimeoutSec 8 | Select-Object Vendor,Name,UUID,IdentifyingNumber)
        Processor=@(Get-CimInstance Win32_Processor -OperationTimeoutSec 8 | Select-Object Name,Manufacturer,VMMonitorModeExtensions,VirtualizationFirmwareEnabled,SecondLevelAddressTranslationExtensions)
        Chassis=@(Get-CimInstance Win32_SystemEnclosure -OperationTimeoutSec 8 | Select-Object Manufacturer,ChassisTypes,SerialNumber)
        Board=@(Get-CimInstance Win32_BaseBoard -OperationTimeoutSec 8 | Select-Object Manufacturer,Product,SerialNumber)
    }
}
function V-GetReboot {
    $reasons=@()
    foreach($p in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')){
        if(Test-Path -LiteralPath $p -ErrorAction Stop){$reasons+=$p}
    }
    $reg=V-Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' @('PendingFileRenameOperations')
    if(@($reg.Values | Where-Object {$_.Value}).Count){$reasons+='Operaciones pendientes de archivos'}
    $journalRoot=Join-Path $env:ProgramData 'RTICS\Virtualizacion'
    if(Test-Path -LiteralPath $journalRoot -ErrorAction Stop){
        $boot=(Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 8 -ErrorAction Stop).LastBootUpTime
        foreach($f in Get-ChildItem -LiteralPath $journalRoot -Filter VIRTUALIZACION.json -Recurse -File -ErrorAction Stop){
            $tx=Get-Content -LiteralPath $f.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
            if($tx.RebootRequired -and $tx.LastMutationBoot -and [datetime]$tx.LastMutationBoot -eq [datetime]$boot){$reasons+=('Cambio de LabPolicy CLI pendiente de reinicio: '+$f.FullName)}
        }
    }
    [pscustomobject]@{Pending=($reasons.Count -gt 0);Reasons=$reasons}
}
function V-GetSecurity {
    # No inferir desactivación cuando falla el proveedor DeviceGuard.
    $dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -OperationTimeoutSec 8 -ErrorAction Stop
    if (!$dg -or $null -eq $dg.VirtualizationBasedSecurityStatus) { throw 'Win32_DeviceGuard no proporcionó estado.' }
    $regs=@(
        (V-Registry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' @('EnableVirtualizationBasedSecurity','RequirePlatformSecurityFeatures','LsaCfgFlags','HypervisorEnforcedCodeIntegrity')),
        (V-Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' @('EnableVirtualizationBasedSecurity','RequirePlatformSecurityFeatures')),
        (V-Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' @('Enabled','Locked','Mandatory')),
        (V-Registry 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' @('LsaCfgFlags')),
        (V-Registry 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\DeviceGuard' @('EnableVirtualizationBasedSecurity','LsaCfgFlags','HypervisorEnforcedCodeIntegrity'))
    )
    $vbsRequested=@($regs | ForEach-Object {$_.Values} | Where-Object { $_.Name -in @('EnableVirtualizationBasedSecurity','LsaCfgFlags','HypervisorEnforcedCodeIntegrity','Enabled','Locked','Mandatory') -and [int]$_.Value -ne 0 }).Count -gt 0
    $vbsProtected=([int]$dg.VirtualizationBasedSecurityStatus -ne 0 -or @($dg.SecurityServicesConfigured | Where-Object {$_ -ne 0}).Count -gt 0 -or @($dg.SecurityServicesRunning | Where-Object {$_ -ne 0}).Count -gt 0 -or $vbsRequested)
    $cloud=Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction Stop
    $mdmHints=@()
    $enroll='HKLM:\SOFTWARE\Microsoft\Enrollments'
    if(Test-Path $enroll){foreach($k in Get-ChildItem $enroll -ErrorAction Stop){if($k.GetValue('DiscoveryServiceFullURL') -or $k.GetValue('EnrollmentServiceFullURL')){$mdmHints+=$k.PSChildName}}}
    $policyHints=@($regs | Where-Object {$_.Path -match 'Policies|PolicyManager' -and $_.Values.Count -gt 0})
    [pscustomobject]@{
        DeviceGuard=($dg | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesConfigured,SecurityServicesRunning,AvailableSecurityProperties,RequiredSecurityProperties)
        Registry=$regs;Protected=$vbsProtected;ManagementHints=($cloud -or $mdmHints.Count -gt 0 -or $policyHints.Count -gt 0)
        CloudJoinKey=$cloud;MdmEnrollmentHints=$mdmHints;Note='Indicios de administración requieren revisión; no prueban MDM activo por sí solos.'
    }
}
function V-GetBitLocker {
    $v=Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='"+$env:SystemDrive+"'") -OperationTimeoutSec 8 -ErrorAction Stop
    if (!$v -or $null -eq $v.ProtectionStatus) { throw 'Protección del volumen del sistema no verificable.' }
    $v | Select-Object DriveLetter,ProtectionStatus
}
function V-GetDependencies {
    $software=@()
    foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',('Registry::HKEY_USERS\'+$script:vOriginSid+'\Software\Microsoft\Windows\CurrentVersion\Uninstall'))){
        if(!(Test-Path $root)){continue}
        foreach($k in Get-ChildItem $root -ErrorAction Stop){$n=$k.GetValue('DisplayName');if($n -match '(?i)VMware|VirtualBox|QEMU|Docker|Podman|Hyper-V|WSL|Windows Subsystem for Linux|BlueStacks|Nox|LDPlayer|Parallels'){
            $software+=[pscustomobject]@{Name=$n;Version=$k.GetValue('DisplayVersion');Publisher=$k.GetValue('Publisher')}
        }}
    }
    $distros=@();$lxss='Registry::HKEY_USERS\'+$script:vOriginSid+'\Software\Microsoft\Windows\CurrentVersion\Lxss'
    if(Test-Path -LiteralPath $lxss){foreach($k in Get-ChildItem -LiteralPath $lxss -ErrorAction Stop){$distros+=[pscustomobject]@{Name=$k.GetValue('DistributionName');Version=$k.GetValue('Version')}}}
    $vmList=@();$vmState='No verificable'
    if(Get-Command Get-VM -ErrorAction SilentlyContinue){try{$vmList=@(Get-VM -ErrorAction Stop | Select-Object Name,State,Id);$vmState='Consultado'}catch{$vmState=$_.Exception.Message}}
    $services=@(Get-CimInstance Win32_Service -OperationTimeoutSec 8 | Where-Object {$_.Name -match '^(vmms|vmcompute|hns|HvHost|LxssManager|WslService|vmic.+|com.docker.service)$' -or $_.Name -match '(?i)VMware|VBox'} | Select-Object Name,State,StartMode)
    $drivers=@(Get-CimInstance Win32_SystemDriver -OperationTimeoutSec 8 | Where-Object {$_.Name -match '(?i)VBox|VMware|vmx|vmm|vmbus|vid|hvservice|vmswitch|qemu|virtio'} | Select-Object Name,State,StartMode)
    $adapters=@(Get-CimInstance Win32_NetworkAdapter -OperationTimeoutSec 8 | Where-Object {$_.Name -match '(?i)Hyper-V|Virtual|VMware|VBox|QEMU|TAP|WSL'} | Select-Object Name,Manufacturer,NetEnabled,PNPDeviceID)
    [pscustomobject]@{Software=$software;WSLDistributions=$distros;WSLUserSid=$script:vOriginSid;VMs=$vmList;VMInventory=$vmState;Services=$services;Drivers=$drivers;Adapters=$adapters;Scope='Distribuciones WSL solo del SID original cargado; no se enumeran discos ni máquinas de todos los perfiles. Inventario puede ser incompleto.'}
}
function V-ParseLogLine([string]$line,[string]$file) {
    if($line -notmatch '(?i)VirtualMachineDetector|appears to be a virtual machine|virtual machine.*(detect|allow|reject)|Hyper-V artifact'){return}
    $stamp=$null;$date=[datetime]::MinValue
    $m=[regex]::Match($line,'^\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)')
    if($m.Success -and [datetime]::TryParse($m.Groups[1].Value,[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeLocal,[ref]$date)){$stamp=$date.ToUniversalTime().ToString('o')}
    # No se reproducen ni alteran las heurísticas de SEB. Solo se leen sus mensajes.
    $hostArtifact=($line -match '(?i)Hyper-V artifact.*(host running Hyper-V|not an actual VM)')
    [pscustomobject]@{File=$file;TimeUtc=$stamp;HostArtifact=$hostArtifact;Text=$line}
}
function V-GetSEB {
    $installed=@()
    foreach($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',('Registry::HKEY_USERS\'+$script:vOriginSid+'\Software\Microsoft\Windows\CurrentVersion\Uninstall'))){
        if(!(Test-Path $root)){continue};foreach($k in Get-ChildItem $root -ErrorAction Stop){if($k.GetValue('DisplayName') -match '^Safe Exam Browser'){$installed+=[pscustomobject]@{Name=$k.GetValue('DisplayName');Version=$k.GetValue('DisplayVersion');Location=$k.GetValue('InstallLocation')}}}
    }
    $executables=@();foreach($p in @($env:ProgramFiles,${env:ProgramFiles(x86)}) | Where-Object {$_} | Select-Object -Unique){
        foreach($rel in @('SafeExamBrowser\Application\SafeExamBrowser.exe','SafeExamBrowser\SafeExamBrowser.exe')){
            $path=Join-Path $p $rel;if(Test-Path -LiteralPath $path){$f=Get-Item -LiteralPath $path;$executables+=[pscustomobject]@{Path=$path;FileVersion=$f.VersionInfo.FileVersion;ProductVersion=$f.VersionInfo.ProductVersion;SHA256=(Get-FileHash $path -Algorithm SHA256).Hash}}
        }
    }
    $files=@();$matches=@();$issues=@();$logRoots=@($script:vLogRoot,(Join-Path $env:ProgramData 'SafeExamBrowser\Logs')) | Where-Object {$_} | Select-Object -Unique
    foreach($root in $logRoots){
        try{
            if(!(Test-Path -LiteralPath $root -ErrorAction Stop)){continue}
            foreach($f in Get-ChildItem -LiteralPath $root -File -Filter '*.log' -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 12){
                if($f.Length -gt 8388608){$issues+="Omitido por tamaño (>8 MiB): $($f.FullName)";continue}
                $beforeLength=$f.Length;$beforeTime=$f.LastWriteTimeUtc
                $lines=@(Get-Content -LiteralPath $f.FullName -Tail 2500 -Encoding UTF8 -ErrorAction Stop)
                $f.Refresh();$stable=($f.Length -eq $beforeLength -and $f.LastWriteTimeUtc -eq $beforeTime)
                $files+=[pscustomobject]@{Path=$f.FullName;Length=$f.Length;LastWriteTime=$f.LastWriteTimeUtc.ToString('o');Stable=$stable;TailLines=$lines.Count}
                if(!$stable){$issues+="Log cambió durante lectura: $($f.FullName)";continue}
                foreach($line in $lines){$row=V-ParseLogLine $line $f.FullName;if($row){$matches+=$row}}
            }
        }catch{$issues+=$_.Exception.Message}
    }
    $release=V-Registry 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' @('Release')
    $vc=@(foreach($view in @('HKLM:\SOFTWARE\Microsoft','HKLM:\SOFTWARE\WOW6432Node\Microsoft')){foreach($arch in @('x64','x86')){V-Registry ($view+'\VisualStudio\14.0\VC\Runtimes\'+$arch) @('Installed','Version')}})
    [pscustomobject]@{Installed=$installed;Executables=$executables;LogRoots=$logRoots;LogFiles=$files;Matches=@($matches | Sort-Object TimeUtc -Descending | Select-Object -First 100);Issues=$issues;NetFramework=$release;VCRuntime=$vc;TestResult='No probado: LabPolicy CLI no inicia el examen ni valida su configuración.'}
}
function V-GetEvents {
    $events=@();$errors=@()
    foreach($channel in @('Microsoft-Windows-Hyper-V-Hypervisor-Admin','Microsoft-Windows-Hyper-V-VMMS-Admin','Microsoft-Windows-DeviceGuard/Operational','Microsoft-Windows-CodeIntegrity/Operational')){
        try{
            $items=@(Get-WinEvent -FilterHashtable @{LogName=$channel;StartTime=(Get-Date).AddDays(-7)} -MaxEvents 12 -ErrorAction Stop)
            $events+=@($items | Select-Object TimeCreated,Id,LevelDisplayName,ProviderName,Message)
        }catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$errors+="$channel : sin eventos en la ventana consultada"}else{$errors+="$channel : NO VERIFICABLE: $($_.Exception.Message)"}}
    }
    [pscustomobject]@{Events=$events;Notes=$errors}
}
function V-RepairGate($d) {
    $why=@()
    if(!$d.Sections.System.Ok){$why+='Identidad y sistema no verificables.'}
    if($d.Physical.Kind -ne 'Compatible con equipo físico'){$why+='Equipo virtual, genérico o identidad no verificable: solo diagnóstico.'}
    if(!$d.Admin){$why+='Faltan permisos de administrador.'}
    if(!$d.Sections.Security.Ok -or $d.Sections.Security.Data.Protected){$why+='VBS/HVCI/Credential Guard configurado, activo o no verificable. Revisión administrativa; no se desactiva el hipervisor.'}
    if($d.Sections.System.Data.Computer.PartOfDomain -or $d.Sections.Security.Data.ManagementHints){$why+='Indicios de administración institucional: revisión de políticas por su administrador.'}
    if(!$d.Sections.BitLocker.Ok -or $d.Sections.BitLocker.Data.ProtectionStatus -ne 0){$why+='BitLocker protegido o estado no verificable. El módulo no lo suspende ni cambia el arranque en ese estado.'}
    if(!$d.Sections.Features.Ok -or !$d.Sections.BCD.Ok -or !$d.Sections.Reboot.Ok -or !$d.Sections.Dependencies.Ok){$why+='Falta inventario de componentes, BCD, reinicio o dependencias.'}
    if($d.Sections.Reboot.Data.Pending -or @($d.Sections.Features.Data | Where-Object {$_.State -match 'Pending'}).Count){$why+='Hay un reinicio pendiente; finalizarlo antes de cambiar componentes.'}
    if(@($d.Sections.Features.Data | Where-Object {$_.FeatureName -eq 'Windows-Defender-ApplicationGuard' -and $_.State -notin @('Disabled','DisabledWithPayloadRemoved')}).Count){$why+='Application Guard activo o pendiente: no se desactiva su hipervisor.'}
    $os=$d.Sections.System.Data.OS
    if(!$os -or $os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 17134 -or $os.Version -notlike '10.*'){$why+='Sistema fuera del alcance Windows 10 (1803+) / 11 cliente.'}
    if(!$d.Sections.System.Data.Computer.HypervisorPresent){$why+='No se comprueba hipervisor activo: desactivar componentes no tiene una causa relacionada demostrada.'}
    $recent=@();if($d.Sections.SEB.Ok){$recent=@($d.Sections.SEB.Data.Matches | Where-Object {$_.TimeUtc -and [datetime]$_.TimeUtc -gt (Get-Date).ToUniversalTime().AddHours(-24) -and [datetime]$_.TimeUtc -gt [datetime]$os.LastBootUpTime -and [datetime]$_.TimeUtc -le (Get-Date).ToUniversalTime().AddMinutes(5)} | Sort-Object TimeUtc -Descending)}
    if(!$recent.Count -or !$recent[0].HostArtifact){$why+='El mensaje reciente de SEB no identifica un artefacto de Hyper-V en host. No se propone desactivar componentes por un aviso genérico/Unknown.'}
    [pscustomobject]@{Allowed=($why.Count -eq 0);Reasons=$why;Meaning='Elegibilidad para ensayo controlado; no confirma causalidad ni compatibilidad SEB.'}
}

function V-GetHealth {
    # Read-only provider checks; empty sensor classes are normal on many physical PCs.
    $wmi=@()
    foreach($name in @('Win32_ComputerSystem','Win32_BIOS','Win32_Processor','Win32_CacheMemory','Win32_Fan','Win32_VoltageProbe','CIM_Memory','CIM_NumericSensor','CIM_Sensor','CIM_TemperatureSensor','CIM_VoltageSensor')){
        try{$items=@(Get-CimInstance -ClassName $name -OperationTimeoutSec 3 -ErrorAction Stop);$wmi+=[pscustomobject]@{Class=$name;Ok=$true;Count=$items.Count;Error=$null}}
        catch{$wmi+=[pscustomobject]@{Class=$name;Ok=$false;Count=$null;Error=$_.Exception.Message}}
    }
    $layers=@();$issues=@()
    foreach($path in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers',('Registry::HKEY_USERS\'+$script:vOriginSid+'\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers'))){
        try{if(Test-Path -LiteralPath $path -ErrorAction Stop){$key=Get-Item -LiteralPath $path -ErrorAction Stop;foreach($name in $key.GetValueNames()){if($name -match '(?i)SafeExamBrowser[^\\]*\.exe$'){$layers+=[pscustomobject]@{Key=$path;Executable=$name;Flags=$key.GetValue($name)}}}}}catch{$issues+=$_.Exception.Message}
    }
    [pscustomobject]@{Wmi=$wmi;CompatibilityLayers=$layers;Issues=$issues;Note='Consultas solo de lectura. Clases vacías no equivalen a WMI dañado; capas de compatibilidad no prueban la causa del aviso VM.'}
}
