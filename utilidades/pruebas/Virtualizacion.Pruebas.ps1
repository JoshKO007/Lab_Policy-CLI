$ErrorActionPreference='Stop'
$app=Join-Path $PSScriptRoot '../../app'
. "$app/Modules/ConsoleCore.ps1"
. "$app/Modules/Virtualization.ps1"
$work=Join-Path ([IO.Path]::GetTempPath()) ('RTICS-virt-test-'+[guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory $work)
$script:isAdmin=$true;$env:COMPUTERNAME='RTICS-TEST'
function Check($condition,[string]$name){if(!$condition){throw "FAIL: $name"};"PASS: $name"}
function Throws($block,[string]$name){$caught=$false;try{& $block}catch{$caught=$true};Check $caught $name}
function Fixture {
    $sections=[pscustomobject]@{}
    foreach($k in @('System','Features','BCD','Security','BitLocker','Reboot','Dependencies','SEB','Events','Health')){$sections|Add-Member -NotePropertyName $k -NotePropertyValue ([pscustomobject]@{Ok=$true;Error=$null;Data=$null})}
    $sections.System.Data=[pscustomobject]@{Computer=[pscustomobject]@{Manufacturer='Dell';Model='Latitude 3420';HypervisorPresent=$true;PartOfDomain=$false};Bios=[pscustomobject]@{Manufacturer='Dell';SMBIOSBIOSVersion='1.2'};Product=[pscustomobject]@{Vendor='Dell';Name='Latitude';UUID='12345678-1234-1234-1234-123456789abc'};OS=[pscustomobject]@{ProductType=1;Version='10.0';BuildNumber=22631;LastBootUpTime=(Get-Date).AddHours(-4).ToString('o')}}
    $sections.Security.Data=[pscustomobject]@{Protected=$false;ManagementHints=$false;DeviceGuard=[pscustomobject]@{VirtualizationBasedSecurityStatus=0;SecurityServicesConfigured=@(0);SecurityServicesRunning=@(0)}}
    $sections.BitLocker.Data=[pscustomobject]@{ProtectionStatus=0}
    $sections.Features.Data=@([pscustomobject]@{FeatureName='VirtualMachinePlatform';State='Enabled'},[pscustomobject]@{FeatureName='HypervisorPlatform';State='Enabled'})
    $sections.BCD.Data=V-ParseBcd "Windows Boot Loader`nidentifier {12345678-1234-1234-1234-123456789abc}`npath \Windows\system32\winload.efi`nhypervisorlaunchtype Auto"
    $sections.Reboot.Data=[pscustomobject]@{Pending=$false;Reasons=@()}
    $sections.SEB.Data=[pscustomobject]@{Matches=@([pscustomobject]@{TimeUtc=(Get-Date).ToUniversalTime().AddMinutes(-1).ToString('o');HostArtifact=$true});Installed=@()}
    $sections.Health.Data=[pscustomobject]@{Wmi=@([pscustomobject]@{Ok=$true;Count=0});CompatibilityLayers=@();Issues=@()}
    $sections.Dependencies.Data=[pscustomobject]@{Services=@();VMs=@()}
    [pscustomobject]@{Schema='RTICS-VIRT-DIAG-1';Computer=$env:COMPUTERNAME;Admin=$true;Sections=$sections;Physical=(V-PhysicalAssessment $sections.System.Data);TimeUtc=(Get-Date).ToString('o');Rows=@();SEBTest='No probado'}
}
$d=Fixture;Check (V-RepairGate $d).Allowed 'Física con hipervisor y log específico: ensayo elegible'
$d=Fixture;$d.Sections.System.Data.Computer.HypervisorPresent=$false;Check (!(V-RepairGate $d).Allowed) 'Física sin hipervisor: no cambios innecesarios'
$d=Fixture;$d.Sections.Security.Data.Protected=$true;Check (!(V-RepairGate $d).Allowed) 'VBS/HVCI/CG protegido: bloquea cambios indirectos'
$d=Fixture;$d.Sections.System.Data.Computer.Model='Virtual Machine';$d.Physical=V-PhysicalAssessment $d.Sections.System.Data;Check (!(V-RepairGate $d).Allowed) 'VM real por indicios: solo diagnóstico'
$d=Fixture;$d.Sections.Features.Data=@();Check ((V-BuildPlan $d @(2,3,4,5,6)).Count -eq 0) 'Características ausentes: plan vacío'
$d=Fixture;$d.Admin=$false;Check (!(V-RepairGate $d).Allowed) 'Permisos insuficientes'
$d=Fixture;$d.Sections.Reboot.Data.Pending=$true;Check (!(V-RepairGate $d).Allowed) 'Reinicio pendiente'
$d=Fixture;$d.Sections.Security.Ok=$false;Check (!(V-RepairGate $d).Allowed) 'Proveedor de seguridad ausente no se interpreta como seguro'
$d=Fixture;$d.Sections.SEB.Data.Matches=@();Check (!(V-RepairGate $d).Allowed) 'Aviso genérico o sin logs: no se atribuye a Hyper-V'
$d=Fixture;$d.Sections.Security.Data.ManagementHints=$true;Check (!(V-RepairGate $d).Allowed) 'Administración institucional detectada'
$d=Fixture;$d.Sections.BitLocker.Data.ProtectionStatus=1;Check (!(V-RepairGate $d).Allowed) 'BitLocker protegido no se suspende'
$d=Fixture;$d.Sections.Features.Data+=@([pscustomobject]@{FeatureName='Windows-Defender-ApplicationGuard';State='Enabled'});Check (!(V-RepairGate $d).Allowed) 'Application Guard protegido'
$d=Fixture;$d.Sections.Features.Data[0].State='DisablePending';Check (!(V-RepairGate $d).Allowed) 'DISM pendiente incluso sin indicador CBS'
Throws {V-ParseBcd 'garbage'} 'BCD ilegible no se infiere'
$b=V-ParseBcd "identificador {12345678-1234-1234-1234-123456789abc}`nruta \Windows\system32\winload.efi"
Check (!$b.Present) 'BCD localizado y valor originalmente ausente'
$line=V-ParseLogLine '2026-01-01 10:00:00.123 [VirtualMachineDetector] Hyper-V artifact: host running Hyper-V' 'test.log'
Check ($line.HostArtifact -and $line.TimeUtc) 'Log específico con timestamp'
$line=V-ParseLogLine '2026-01-01 10:00:00 [VirtualMachineDetector] Unknown = 100' 'test.log'
Check (!$line.HostArtifact) 'Unknown no atribuido a Hyper-V'
# Automatic planner must stay minimal and preserve all qualification gates.
$d=Fixture;$plan=V-AutoPlan $d
Check ($plan.Count -eq 1 -and $plan[0].Kind -eq 'BCD') 'Automático: exactamente un cambio BCD; sin desactivar características'
$d.Sections.Security.Data.Protected=$true
Check ((V-AutoPlan $d).Count -eq 0) 'Automático: protección activa impide el plan'
$d=Fixture;$d.Sections.BCD.Data.Value='off'
Check ((V-AutoPlan $d).Count -eq 0) 'Automático: BCD ya desactivado, no agrega cambios'
$d=Fixture;$d.Sections.SEB.Data.Matches=@()
Check ((V-AutoPlan $d).Count -eq 0) 'Automático: no actúa sin evidencia SEB'
$d=Fixture;$combo=V-ComboPlan $d
Check ($combo.Operations.Count -eq 3 -and @($combo.Operations | Where-Object {$_.Kind -eq 'Feature'}).Count -eq 2) 'Combo: BCD y características habilitadas en una lista plana'
$d.Sections.Features.Data+=@([pscustomobject]@{FeatureName='Microsoft-Windows-Subsystem-Linux';State='Enabled'},[pscustomobject]@{FeatureName='Containers-DisposableClientVM';State='Enabled'},[pscustomobject]@{FeatureName='Microsoft-Hyper-V-All';State='Enabled'},[pscustomobject]@{FeatureName='Microsoft-Hyper-V';State='Enabled'})
$combo=V-ComboPlan $d
Check ($combo.Operations.Count -eq 5 -and @($combo.Operations | Where-Object Name -eq 'Microsoft-Windows-Subsystem-Linux').Count -eq 0) 'Combo completo: cinco acciones; conserva componente WSL1'
$d.Sections.Features.Data[-1].State='Disabled';$combo=V-ComboPlan $d
Check ($combo.Operations.Count -eq 4 -and $combo.Notes.Count -eq 1) 'Combo omite Hyper-V parcial y explica el motivo'
$d.Sections.Health.Data.Wmi[0].Ok=$false
Check ((V-ComboPlan $d).Operations.Count -eq 0) 'Combo se detiene ante fallo WMI'
$d=Fixture;$d.Sections.Security.Data.Protected=$true
Check ((V-ComboPlan $d).Operations.Count -eq 0) 'Combo conserva la barrera VBS/HVCI/Credential Guard'
$d=Fixture;$d.Sections.SEB.Data.Matches[0] | Add-Member -NotePropertyName Text -NotePropertyValue 'Unknown, 100%'
Check ((V-CauseFindings $d) -join ' ' -match 'falso positivo') 'Unknown se documenta sin inventar reparación Windows'
# Fake providers preserve real journal code and before/after verification.
$script:fixture=Fixture
function V-GetSystem {$script:fixture.Sections.System.Data}
function V-GetSecurity {$script:fixture.Sections.Security.Data}
function V-GetBitLocker {$script:fixture.Sections.BitLocker.Data}
function V-GetReboot {[pscustomobject]@{Pending=$false}}
function V-ReadFeatures {foreach($n in $script:features.Keys){[pscustomobject]@{FeatureName=$n;State=$script:features[$n]}}}
function V-ReadBcd {$script:bcd | ConvertTo-Json | ConvertFrom-Json}
function V-RunMutation([string]$exe,[string]$arguments){
    $script:commands.Add($exe+' '+$arguments)
    if($arguments -match '^/export "(.+)"$'){[IO.File]::WriteAllText($Matches[1],'mock BCD backup')}
    elseif($exe -eq 'bcdedit.exe'){
        if($script:failBCD){return [pscustomobject]@{Code=5;Out='';Error='access denied'}}
        if($arguments -match '/deletevalue'){$script:bcd.Present=$false;$script:bcd.Value=$null}else{$script:bcd.Present=$true;$script:bcd.Value=($arguments -split ' ')[-1]}
    }elseif($arguments -match '/FeatureName:([^ ]+)'){
        $n=$Matches[1]
        if($script:failFeature -eq $n){return [pscustomobject]@{Code=5;Out='';Error='mock DISM failure'}}
        if($arguments -match '/Disable-Feature'){$script:features[$n]='Disabled'}else{$script:features[$n]='Enabled'}
    }
    [pscustomobject]@{Code=0;Out='ok';Error=''}
}
function New-TestTx([int[]]$ids,[bool]$absent=$false){
    $script:fixture=Fixture;$script:features=V-FeatureMap $script:fixture.Sections.Features.Data
    $script:bcd=$script:fixture.Sections.BCD.Data | ConvertTo-Json | ConvertFrom-Json
    if($absent){$script:bcd.Present=$false;$script:bcd.Value=$null;$script:fixture.Sections.BCD.Data.Present=$false;$script:fixture.Sections.BCD.Data.Value=$null}
    $script:commands=New-Object Collections.Generic.List[string];$script:failBCD=$false;$script:failFeature=''
    $folder=Join-Path $work ([guid]::NewGuid().ToString('N'));[void](New-Item -ItemType Directory $folder)
    $script:txPath=Join-Path $folder 'VIRTUALIZACION.json'
    $tx=[pscustomobject]@{Schema='RTICS-VIRT-TX-1';Computer=$env:COMPUTERNAME;UUID=$script:fixture.Sections.System.Data.Product.UUID;Status='Prepared';UpdatedUtc=$null;History=@();Backups=@(V-BackupBcd $folder);Operations=(V-BuildPlan $script:fixture $ids);Unexpected=@();RestoreProblems=@();RebootRequired=$false}
    V-SaveTx $tx $script:txPath 'fixture'
    return $tx
}
$tx=New-TestTx @(1,3,4);$tx.Operations=(V-ComboPlan $script:fixture).Operations
V-ApplyTx $tx $script:txPath;$r=V-RestoreTx $tx $script:txPath
Check ($r.Status -eq 'Restored' -and $script:features.VirtualMachinePlatform -eq 'Enabled' -and $script:features.HypervisorPlatform -eq 'Enabled') 'Combo generado aplica y restaura varias operaciones'
$tx=New-TestTx @(1,3,4);V-ApplyTx $tx $script:txPath
Check ($tx.Status -eq 'Applied' -and $script:bcd.Value -eq 'off' -and $script:features.VirtualMachinePlatform -eq 'Disabled') 'Aplicación selectiva verificada'
$count=$script:commands.Count;V-ApplyTx $tx $script:txPath;Check ($count -eq $script:commands.Count) 'Aplicación repetida de la transacción: sin más cambios'
$tx=Get-Content -LiteralPath $script:txPath -Raw | ConvertFrom-Json
$script:features['Unrelated']='Enabled'
$r=V-RestoreTx $tx $script:txPath
Check ($r.Status -eq 'Restored' -and $script:bcd.Value -eq 'auto' -and $script:features.VirtualMachinePlatform -eq 'Enabled' -and $script:features.Unrelated -eq 'Enabled') 'Restaura desde diario JSON persistido sin tocar ajenos'
$count=$script:commands.Count;$r=V-RestoreTx $tx $script:txPath;Check ($count -eq $script:commands.Count) 'Restauración repetida: cero escrituras de sistema adicionales'
$tx=New-TestTx @(1) $true;V-ApplyTx $tx $script:txPath;$r=V-RestoreTx $tx $script:txPath
Check (!$script:bcd.Present -and @($script:commands | Where-Object {$_ -match '/deletevalue'}).Count -eq 1) 'Restaura ausencia original BCD con deletevalue'
$tx=New-TestTx @(1);$script:failBCD=$true;V-ApplyTx $tx $script:txPath
Check ($tx.Status -eq 'Partial' -and $script:bcd.Value -eq 'auto') 'Error BCD: detención sin declarar éxito'
$tx=New-TestTx @(3,4);$script:failFeature='HypervisorPlatform';V-ApplyTx $tx $script:txPath
Check ($tx.Status -eq 'Partial' -and $script:features.VirtualMachinePlatform -eq 'Disabled') 'Fallo tras cambio parcial registrado'
$r=V-RestoreTx $tx $script:txPath
Check ($script:features.VirtualMachinePlatform -eq 'Enabled' -and $r.Status -eq 'RestorePending' -and $r.Problems.Count -gt 0) 'Parcial: restaura lo probado y reporta estado incierto'
$tx=New-TestTx @(3);V-ApplyTx $tx $script:txPath;$script:features.VirtualMachinePlatform='DisablePending';$r=V-RestoreTx $tx $script:txPath
Check ($r.Status -eq 'RestorePending') 'Restauración pospuesta por DISM pendiente'
$script:features.VirtualMachinePlatform='Disabled';$r=V-RestoreTx $tx $script:txPath;Check ($r.Status -eq 'Restored') 'Restauración continúa después de reinicio simulado'
$tx=New-TestTx @(1);V-ApplyTx $tx $script:txPath;$script:bcd.Entry='{87654321-1234-1234-1234-123456789abc}';$r=V-RestoreTx $tx $script:txPath
Check ($r.Status -eq 'RestorePending' -and $r.Problems.Count) 'No sobrescribe BCD cambiado por terceros'
$tx=New-TestTx @(3);$tx.UUID='other';Throws {V-RestoreTx $tx $script:txPath} 'Rechaza respaldo de otro equipo'
$tx=New-TestTx @(3);$tx.Backups[0].SHA256='bad';Throws {V-RestoreTx $tx $script:txPath} 'Respaldo alterado rechazado'
$before=Fixture;$after=Fixture;$before.Rows=V-Rows $before;$after.Rows=V-Rows $after
$after.Sections.System.Data.OS.LastBootUpTime=(Get-Date).ToString('o')
Check (V-Compare $before $after).RestartObserved 'Comparación detecta reinicio y conserva No probado'
# Exercise submenu routing without Windows calls.
$script:queue=New-Object Collections.Generic.Queue[string];foreach($n in @('1','2','3','4','5','6','7','A','C','8')){$script:queue.Enqueue($n)}
$script:routed=New-Object Collections.Generic.List[string]
function Read-Host($prompt){$script:queue.Dequeue()}
function UI-Title{};function UI-Line($m,$c){};function UI-Section($m){};function UI-Pause{}
function V-Diagnose {$script:routed.Add('diagnose');$script:vLastDiagnostic=Fixture;return $script:vLastDiagnostic}
function V-AnalyzeSEB($d){$script:routed.Add('seb')};function V-StartRepair{param([switch]$Automatic,[switch]$Combo);if($Combo){$script:routed.Add('combo')}elseif($Automatic){$script:routed.Add('automatic')}else{$script:routed.Add('repair')}};function V-ShowDependencies($d){$script:routed.Add('dependencies')};function V-RestoreMenu{$script:routed.Add('restore')};function V-CompareMenu{$script:routed.Add('compare')};function V-ExportReport($d){$script:routed.Add('export')}
Virtualization-Menu
Check (@('diagnose','seb','repair','dependencies','restore','compare','export','automatic','combo' | Where-Object {$script:routed -notcontains $_}).Count -eq 0) 'Rutas del submenú incluidas A y C'
'ALL PASS: proveedores simulados en PowerShell 7/Linux. No valida Windows 5.1, DISM, BCD o SEB reales.'
Remove-Item -LiteralPath $work -Recurse -Force
