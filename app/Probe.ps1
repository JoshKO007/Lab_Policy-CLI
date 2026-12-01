#requires -Version 5.1
[CmdletBinding()]
param([ValidateSet('Machine','Network','Storage','Devices','Users','Software','Startup','Security','Restrictions','Functionality')][string]$Task,[Parameter(Mandatory=$true)][string]$OutputFile)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Modules\ConsoleCore.ps1')
$rows=New-Object Collections.Generic.List[object]
function Capture([string]$area,[scriptblock]$code) {
    try {
        $data=@(& $code)
        $state=if ($data.Count) { 'CONSULTADO' } else { 'SIN_RESULTADOS' }
        $rows.Add([pscustomobject]@{Area=$area;Estado=$state;Datos=$data;Error=$null})
    } catch { $rows.Add([pscustomobject]@{Area=$area;Estado='NO_DISPONIBLE';Datos=$null;Error=$_.Exception.Message}) }
    Write-AtomicJson $rows.ToArray() $OutputFile
}
function Cim([string]$class) { Get-CimInstance -ClassName $class -OperationTimeoutSec 8 -ErrorAction Stop }
function Registry-Inventory([string]$path) {
    if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) { return [pscustomobject]@{Ruta=$path;Estado='CLAVE_AUSENTE'} }
    $key=Get-Item -LiteralPath $path -ErrorAction Stop
    foreach ($name in $key.GetValueNames()) {
        [pscustomobject]@{Ruta=$path;Nombre=$name;Tipo=$key.GetValueKind($name).ToString();Valor=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)}
    }
}
switch ($Task) {
    Machine {
        Capture 'Marca, modelo, memoria y dominio' { Cim Win32_ComputerSystem | Select-Object Manufacturer,Model,TotalPhysicalMemory,Domain,PartOfDomain,UserName }
        Capture 'Número de serie BIOS' { Cim Win32_BIOS | Select-Object SerialNumber,Manufacturer,SMBIOSBIOSVersion,ReleaseDate }
        Capture 'UUID e identificador del fabricante' { Cim Win32_ComputerSystemProduct | Select-Object UUID,IdentifyingNumber,Vendor,Name }
        Capture 'Placa base' { Cim Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber }
        Capture 'Windows y último inicio' { Cim Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime,InstallDate }
        Capture 'CPU' { Cim Win32_Processor | Select-Object Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,CurrentClockSpeed }
        Capture 'Módulos RAM' { Cim Win32_PhysicalMemory | Select-Object DeviceLocator,Capacity,Speed,Manufacturer,PartNumber }
        Capture 'Activación Windows (sin clave de producto)' { Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -OperationTimeoutSec 8 | Select-Object Name,Description,LicenseStatus }
    }
    Network {
        Capture 'IP, máscara, puerta de enlace, DNS, DHCP y MAC' { Cim Win32_NetworkAdapterConfiguration | Where-Object IPEnabled | Select-Object Description,MACAddress,DHCPEnabled,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPServer }
        Capture 'Adaptadores y enlace' { Get-NetAdapter -ErrorAction Stop | Select-Object Name,InterfaceDescription,Status,LinkSpeed,MacAddress,InterfaceGuid }
        Capture 'Rutas predeterminadas' { Get-NetRoute -ErrorAction Stop | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | Select-Object InterfaceAlias,DestinationPrefix,NextHop,RouteMetric }
        Capture 'Proxy del usuario actual' { $k=Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings';foreach($n in @('ProxyEnable','ProxyServer','ProxyOverride','AutoConfigURL')){[pscustomobject]@{Nombre=$n;Valor=$k.GetValue($n)}} }
        Capture 'Hosts' { Get-Content -LiteralPath (Join-Path $env:WINDIR 'System32\drivers\etc\hosts') | Where-Object { $_ -match '^\s*[^#\s]' } }
    }
    Storage {
        Capture 'Discos físicos' { Cim Win32_DiskDrive | Select-Object Model,SerialNumber,InterfaceType,Size,Status }
        Capture 'Volúmenes y espacio disponible' { Cim Win32_LogicalDisk | Select-Object DeviceID,VolumeName,FileSystem,DriveType,Size,FreeSpace }
        Capture 'Salud reportada por Storage' { Get-PhysicalDisk -ErrorAction Stop | Select-Object FriendlyName,MediaType,HealthStatus,OperationalStatus,Size }
        Capture 'BitLocker (sin claves de recuperación)' { Get-BitLockerVolume -ErrorAction Stop | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,LockStatus }
        Capture 'Batería' { Cim Win32_Battery | Select-Object Name,BatteryStatus,EstimatedChargeRemaining,EstimatedRunTime }
    }
    Devices {
        Capture 'Dispositivos con código de problema' { Cim Win32_PnPEntity | Where-Object { $null -ne $_.ConfigManagerErrorCode -and $_.ConfigManagerErrorCode -ne 0 } | Select-Object Name,PNPDeviceID,ConfigManagerErrorCode,Status }
        Capture 'Controladores de vídeo' { Cim Win32_VideoController | Select-Object Name,DriverVersion,VideoModeDescription,Status }
        Capture 'Audio' { Cim Win32_SoundDevice | Select-Object Name,Manufacturer,Status }
        Capture 'Impresoras' { Cim Win32_Printer | Select-Object Name,DriverName,PortName,Default,WorkOffline,PrinterStatus }
        Capture 'USB' { Cim Win32_USBController | Select-Object Name,Status,PNPDeviceID }
    }
    Users {
        Capture 'Identidad y elevación actuales' { $id=[Security.Principal.WindowsIdentity]::GetCurrent();$p=New-Object Security.Principal.WindowsPrincipal($id);[pscustomobject]@{Cuenta=$id.Name;SID=$id.User.Value;Elevado=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} }
        Capture 'Cuentas locales' { Get-LocalUser -ErrorAction Stop | Select-Object Name,Enabled,LastLogon,SID,PasswordRequired }
        Capture 'Administradores locales' { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource,SID }
        Capture 'Perfiles cargados y rutas' { Cim Win32_UserProfile | Where-Object { !$_.Special } | Select-Object LocalPath,SID,Loaded,LastUseTime }
        Capture 'Grupos del token actual' { [Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $sid=$_.Value;$label=$sid;try{$label=$_.Translate([Security.Principal.NTAccount]).Value}catch{};[pscustomobject]@{Grupo=$label;SID=$sid} } }
    }
    Software {
        Capture 'Programas registrados (no usa Win32_Product)' {
            foreach($root in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')) {
                if (!(Test-Path $root)) { continue }
                foreach ($key in Get-ChildItem $root -ErrorAction Stop) {
                    $name=$key.GetValue('DisplayName');if(!$name){continue}
                    [pscustomobject]@{Programa=$name;Version=$key.GetValue('DisplayVersion');Editor=$key.GetValue('Publisher');Fecha=$key.GetValue('InstallDate')}
                }
            }
        }
        Capture 'Actualizaciones registradas (inventario parcial)' { Get-HotFix -ErrorAction Stop | Select-Object HotFixID,Description,InstalledOn }
    }
    Startup {
        Capture 'Servicios y modo de inicio' { Cim Win32_Service | Select-Object Name,DisplayName,State,StartMode }
        Capture 'Tareas programadas (sin argumentos)' { Get-ScheduledTask -ErrorAction Stop | Select-Object TaskPath,TaskName,State }
        Capture 'Inicio automático (sin comandos)' { Cim Win32_StartupCommand | Select-Object Name,Location,User }
    }
    Security {
        Capture 'Defender: estado reportado' { Get-MpComputerStatus -ErrorAction Stop | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureLastUpdated }
        Capture 'Defender: ASR y protección de carpetas/red' { Get-MpPreference -ErrorAction Stop | Select-Object EnableControlledFolderAccess,EnableNetworkProtection,AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions }
        Capture 'Perfiles de firewall efectivos' { Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction }
        Capture 'Reglas de bloqueo efectivas' { Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' } | Select-Object Name,DisplayName,Direction,PolicyStoreSourceType,PolicyStoreSource }
        Capture 'TPM' { Get-Tpm -ErrorAction Stop | Select-Object TpmPresent,TpmReady,TpmEnabled,TpmActivated }
        Capture 'Secure Boot' { [pscustomobject]@{Habilitado=(Confirm-SecureBootUEFI -ErrorAction Stop)} }
        Capture 'Certificados raíz del equipo (solo metadatos públicos)' { Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop | Select-Object Subject,Issuer,Thumbprint,NotAfter }
    }
    Restrictions {
        foreach ($path in @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System',
            'HKCU:\Software\Policies\Microsoft\Windows\System',
            'HKLM:\Software\Policies\Microsoft\Windows\System',
            'HKLM:\Software\Policies\Microsoft\Windows\Installer',
            'HKLM:\Software\Policies\Microsoft\WindowsStore',
            'HKLM:\Software\Policies\Microsoft\Windows\Appx',
            'HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate',
            'HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate\AU',
            'HKLM:\Software\Policies\Microsoft\Windows\PowerShell',
            'HKCU:\Software\Policies\Microsoft\Windows\PowerShell',
            'HKLM:\Software\Policies\Microsoft\Edge',
            'HKCU:\Software\Policies\Microsoft\Edge',
            'HKLM:\Software\Policies\Google\Chrome',
            'HKCU:\Software\Policies\Google\Chrome',
            'HKLM:\Software\Policies\Mozilla\Firefox',
            'HKLM:\Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions',
            'HKLM:\Software\Policies\Microsoft\Windows\RemovableStorageDevices',
            'HKCU:\Software\Policies\Microsoft\Windows\RemovableStorageDevices',
            'HKLM:\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers',
            'HKCU:\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers',
            'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
        )) { Capture $path { Registry-Inventory $path } }
        Capture 'Política de ejecución PowerShell' { Get-ExecutionPolicy -List | Select-Object Scope,ExecutionPolicy }
        Capture 'Política AppLocker efectiva' { $p=Get-AppLockerPolicy -Effective -ErrorAction Stop;$p.RuleCollections | Select-Object CollectionType,EnforcementMode,@{N='Reglas';E={$_.Count}} }
    }
    Functionality {
        Capture 'Contexto de estas pruebas' { $id=[Security.Principal.WindowsIdentity]::GetCurrent();[pscustomobject]@{Usuario=$id.Name;SID=$id.User.Value;Lenguaje=$ExecutionContext.SessionState.LanguageMode;PowerShell=$PSVersionTable.PSVersion.ToString();Proceso64Bits=[Environment]::Is64BitProcess;Alcance='Solo esta cuenta/proceso. No demuestra acceso del alumno ni de otro usuario.'} }
        Capture 'Lectura CIM/WMI' { Cim Win32_OperatingSystem | Select-Object Caption,Version }
        Capture 'Escritura y lectura temporal' {
            $file=Join-Path ([IO.Path]::GetTempPath()) ('RTICS-TEST-'+[guid]::NewGuid().ToString('N')+'.tmp')
            try { [IO.File]::WriteAllText($file,'RTICS-OK');if([IO.File]::ReadAllText($file) -cne 'RTICS-OK'){throw 'Contenido diferente'};[pscustomobject]@{Resultado='CORRECTO';Carpeta=[IO.Path]::GetDirectoryName($file)} }finally{if([IO.File]::Exists($file)){[IO.File]::Delete($file)}}
        }
        Capture 'Herramientas nativas presentes (no prueba su ejecución)' { foreach($exe in @('control.exe','taskmgr.exe','msiexec.exe','reg.exe','gpresult.exe','wevtutil.exe','netsh.exe')){[pscustomobject]@{Herramienta=$exe;Presente=[bool](Get-Command $exe -ErrorAction SilentlyContinue)}} }
        Capture 'Servicios relacionados' { Cim Win32_Service | Where-Object Name -in @('msiserver','Winmgmt','EventLog','Dhcp','Dnscache','WlanSvc','Spooler','AppIDSvc') | Select-Object Name,State,StartMode }
        Capture 'Volumen del sistema' { Cim Win32_LogicalDisk | Where-Object DeviceID -eq $env:SystemDrive | Select-Object DeviceID,FileSystem,Size,FreeSpace }
    }
}
Write-AtomicJson $rows.ToArray() $OutputFile
