function UI-Title {
    param([switch]$MenuLogo)
    Clear-Host
    Write-Host @'
 _          _     ____       _ _               ____ _     ___ 
| |    __ _| |__ |  _ \ ___ | (_) ___ _   _   / ___| |   |_ _|
| |   / _` | '_ \| |_) / _ \| | |/ __| | | | | |   | |    | | 
| |__| (_| | |_) |  __/ (_) | | | (__| |_| | | |___| |___ | | 
|_____\__,_|_.__/|_|   \___/|_|_|\___|\__, |  \____|_____|___|
                                      |___/                   
'@ -ForegroundColor Cyan
    if ($MenuLogo) {
        try { $Host.UI.RawUI.WindowTitle='LabPolicy CLI | Menú principal' } catch {}
        return
    }
    Write-Host '  LabPolicy CLI | Versión 8.2' -ForegroundColor White
    Write-Host '  Diagnóstico y administración local de Windows' -ForegroundColor White
    Write-Host '  Creado por Joshtin Yael Cortes López' -ForegroundColor Magenta
    Write-Host ('  '+('-'*68)) -ForegroundColor DarkCyan
    try { $Host.UI.RawUI.WindowTitle='LabPolicy CLI | Diagnóstico y administración' } catch {}
}
function UI-Line([string]$message,[string]$color='Gray') {
    Write-Host ('  '+$message) -ForegroundColor $color
    if ($script:consoleLog) { Add-Content -LiteralPath $script:consoleLog -Value ((Get-Date -Format o)+' | '+$message) -Encoding UTF8 }
}
function UI-Pause { [void](Read-Host '  Enter para volver al menú') }
function UI-Section([string]$name) { Write-Host "`n  === $name ===" -ForegroundColor Cyan }
function Write-AtomicJson($object,[string]$path) {
    $temp=$path+'.new'
    try {
        [IO.File]::WriteAllText($temp,(ConvertTo-Json -InputObject $object -Depth 20),(New-Object Text.UTF8Encoding($true)))
        $stream=[IO.File]::Open($temp,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::Read)
        try { $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($path)) { [IO.File]::Replace($temp,$path,$path+'.anterior') } else { [IO.File]::Move($temp,$path) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}
function New-Session([string]$purpose) {
    $id=(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$purpose+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $path=Join-Path $script:sessionBase $id
    [void](New-Item -ItemType Directory -Path $path -Force)
    return $path
}
function Invoke-Process([string]$exe,[string]$arguments,[int]$timeout=25) {
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$exe;$info.Arguments=$arguments;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $p=New-Object Diagnostics.Process;$p.StartInfo=$info
    try {
        [void]$p.Start();$out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
        if (!$p.WaitForExit($timeout*1000)) { try { $p.Kill();[void]$p.WaitForExit(2000) } catch {};return [pscustomobject]@{Code=-2;Out='';Error='Tiempo agotado; resultado desconocido.'} }
        $stdout='';$stderr=''
        if ($out.Wait(1500)) { $stdout=$out.Result };if ($err.Wait(1500)) { $stderr=$err.Result }
        return [pscustomobject]@{Code=$p.ExitCode;Out=$stdout;Error=$stderr}
    } catch { return [pscustomobject]@{Code=-1;Out='';Error=$_.Exception.Message} }
    finally { $p.Dispose() }
}
function Invoke-Probe([string]$task,[string]$folder,[switch]$CompactPolicy) {
    $output=Join-Path $folder ($task+'.json')
    $taskLabels=@{Machine='Equipo';Network='Red';Storage='Almacenamiento';Devices='Dispositivos';Users='Usuarios';Software='Software';Startup='Inicio y servicios';Security='Seguridad';Restrictions='Restricciones';Functionality='Funcionamiento'}
    $taskLabel=$task
    if ($taskLabels.ContainsKey($task)) { $taskLabel=$taskLabels[$task] }
    UI-Line ("Consultando: $taskLabel...") DarkCyan
    $worker=Join-Path $script:appRoot 'Probe.ps1'
    $result=Invoke-Process (Join-Path $PSHOME 'powershell.exe') ('-NoProfile -ExecutionPolicy Bypass -File "'+$worker+'" -Task '+$task+' -OutputFile "'+$output+'"') 45
    if ($result.Code -ne 0 -or !(Test-Path -LiteralPath $output)) {
        $data=@()
        if (Test-Path -LiteralPath $output) { try { $data=@(Get-Content -LiteralPath $output -Raw | ConvertFrom-Json) } catch {} }
        $data+=@([pscustomobject]@{Area=$task;Estado='NO_DISPONIBLE';Datos=($result.Error+' '+$result.Out);Error='Consulta incompleta. Se conservan los resultados anteriores disponibles.'})
        Write-AtomicJson $data $output
    } else { $data=@(Get-Content -LiteralPath $output -Raw | ConvertFrom-Json) }
    if ($CompactPolicy) {
        UI-Section 'INVENTARIO ADICIONAL | Registro y control de aplicaciones'
        foreach ($row in $data) {
            if ($row.Error) { UI-Line "[ERROR] $($row.Area) | $($row.Error)" Red }
            elseif ($row.Estado -eq 'CONSULTADO') { UI-Line "[CONSULTADO] $($row.Area)" Gray }
            else { UI-Line "[SIN RESULTADOS] $($row.Area)" Yellow }
        }
        UI-Line 'Consulte Restrictions.txt para ver los datos técnicos completos.' White
    } else {
    foreach ($row in $data) {
        $color='Green';if ($row.Estado -ne 'CONSULTADO') { $color='Yellow' }
        UI-Line ($row.Area+' | '+$row.Estado) $color
        if ($row.Error) { UI-Line $row.Error Yellow }
        if ($null -ne $row.Datos) { Write-Host ($row.Datos | Format-List | Out-String -Width 110) }
    }
    }
    $text=($data | ForEach-Object { $_.Area+' | '+$_.Estado; $_.Error; $_.Datos | Format-List | Out-String -Width 150 }) -join [Environment]::NewLine
    $text | Out-File -LiteralPath (Join-Path $folder ($task+'.txt')) -Encoding UTF8
    return ,$data
}
function Assert-Admin {
    if (!$script:isAdmin) { throw 'Esta acción requiere elevación. Usa [E] y vuelve a elegirla. La consulta de información funciona sin elevar.' }
}
function Backup-Mirror([string]$folder) {
    try {
        if ([IO.Path]::GetPathRoot($folder) -eq [IO.Path]::GetPathRoot($script:packageRoot)) { return }
        if ($script:packageRoot.StartsWith('\\')) { return }
        $dest=Join-Path $script:packageRoot ('datos\Respaldos\'+$env:COMPUTERNAME+'-'+(Split-Path $folder -Leaf))
        [void](New-Item -ItemType Directory -Path $dest -Force)
        foreach ($f in Get-ChildItem -LiteralPath $folder -File) {
            $target=Join-Path $dest $f.Name
            Copy-Item -LiteralPath $f.FullName -Destination $target -Force
            if ((Get-FileHash $target).Hash -ne (Get-FileHash $f.FullName).Hash) { throw 'Copia no coincide.' }
        }
        UI-Line ("Copia externa verificada: $dest") Green
    } catch { UI-Line ('No se completó la segunda copia: '+$_.Exception.Message) Yellow }
}

function Show-MainMenu {
    param([string]$Account, [bool]$Elevated)
    $size = $Host.UI.RawUI.WindowSize
    $paired = $size.Width -ge 70 -and ($size.Height -lt 36 -or $size.Width -lt 77)
    $width = [Math]::Min(96, [Math]::Max(34, $size.Width - 5))
    $margin = '  '
    $prefix = ' {0,4}  '
    $indent = 7
    if ($paired -and $size.Width -lt 93) {
        $margin = ''
        $width = $size.Width - 1
        $prefix = '{0,4} '
        $indent = 5
    }
    $column = [Math]::Min(40 + $indent, $width - 30 - $indent)
    $right = $width - $column
    $role = if ($Elevated) { 'Administrador' } else { 'Usuario estándar' }
    UI-Title -MenuLogo
    Write-Host '  LabPolicy CLI  ' -ForegroundColor White -NoNewline
    Write-Host ' v8.2 ' -BackgroundColor DarkCyan -ForegroundColor White -NoNewline
    Write-Host '   /   Creado por Joshtin Yael Cortes López' -ForegroundColor Magenta
    Write-Host '  Diagnóstico y administración local de Windows' -ForegroundColor Gray
    if ($Account.Length -gt ($width - 25)) { $Account = $Account.Substring(0, $width - 28) + '...' }
    Write-Host ('  ' + $Account) -ForegroundColor White -NoNewline
    Write-Host ('   /   ' + $role) -ForegroundColor Cyan

    $labels = @(
        'Diagnóstico de restricciones y respaldo'
        'Desbloqueo de restricciones'
        'Administrar directivas locales'
        'Restaurar configuración desde respaldo'
        'Pruebas de funcionamiento de Windows'
        'Configuración y estado de red'
        'Información de hardware y Windows'
        'Estado de almacenamiento y batería'
        'Dispositivos e impresoras'
        'Cuentas de usuario y grupos'
        'Programas y actualizaciones'
        'Servicios, tareas e inicio'
        'Diagnóstico de seguridad'
        'Pruebas de conectividad'
        'Generar informe del sistema'
        'Consultar informes y respaldos'
        'Virtualización y Safe Exam Browser'
    )
    $details = @(
        'Revisar restricciones y respaldar'
        'Corregir restricciones locales'
        'Elegir qué reglas cambiar'
        'Recuperar ajustes anteriores'
        'Probar funciones de Windows'
        'IP, MAC, DNS y puerta de enlace'
        'Modelo, serie, procesador y RAM'
        'Espacio libre y cifrado BitLocker'
        'Hardware y controladores'
        'Perfiles y administradores'
        'Aplicaciones y actualizaciones'
        'Tareas e inicio automático'
        'Firewall, TPM y certificados'
        'Probar un equipo o un puerto TCP'
        'Informe de solo lectura'
        'Ver las carpetas de resultados'
        'Compatibilidad con Safe Exam Browser'
    )
    function Write-Band([string]$Title, [int]$Length, [string]$Color) {
        Write-Host ((' ' + $Title).PadRight($Length)) -BackgroundColor $Color -ForegroundColor White -NoNewline
    }
    function Write-Entry([int]$Number, [int]$Length) {
        $ink = if ($Number -in 2,3,4) { 'Yellow' } else { 'Cyan' }
        $label = $labels[$Number - 1]
        $space = $Length - $indent
        $limit = $space
        if ($Number -le 9) { $limit-- }
        $split = $label.Length
        if ($paired -and $label.Length -gt $limit) {
            $split = $label.LastIndexOf(' ', $limit)
        }
        if ($paired -and $continuation) {
            Write-Host (' ' * $indent) -NoNewline
            Write-Host ($label.Substring($split).TrimStart().PadRight($space)) -ForegroundColor White -NoNewline
            return
        }
        Write-Host ($prefix -f "[$Number]") -ForegroundColor $ink -NoNewline
        if ($paired) {
            Write-Host ($label.Substring(0,$split).PadRight($space)) -ForegroundColor White -NoNewline
        } else {
            Write-Host ($label.PadRight(39)) -ForegroundColor White -NoNewline
            if ($width -ge 85) {
                Write-Host ' | ' -ForegroundColor DarkCyan -NoNewline
                Write-Host $details[$Number - 1] -ForegroundColor Gray -NoNewline
            }
        }
    }
    if ($paired) {
        Write-Host $margin -NoNewline
        Write-Band 'DIRECTIVAS Y EQUIPO' ($column - 1) DarkCyan
        Write-Host ' ' -NoNewline
        Write-Band 'SOPORTE E INFORMES' $right DarkMagenta
        Write-Host ''
        for ($i = 1; $i -le 9; $i++) {
            $wrap = ($labels[$i-1].Length -gt ($column - $indent - 1)) -or
                    ($i -lt 9 -and $labels[$i+8].Length -gt ($right - $indent))
            for ($continuation = 0; $continuation -le [int]$wrap; $continuation++) {
                Write-Host $margin -NoNewline
                Write-Entry $i $column
                if ($i -lt 9) { Write-Entry ($i + 9) $right }
                Write-Host ''
            }
        }
    } else {
        $groups = @{1='DIAGNÓSTICO Y DIRECTIVAS';6='INVENTARIO DEL EQUIPO';14='SOPORTE E INFORMES'}
        for ($i = 1; $i -le 17; $i++) {
            if ($groups.ContainsKey($i)) {
                if ($size.Height -ge 40) { Write-Host '' }
                Write-Host '  ' -NoNewline
                $band = if ($i -eq 6) { 'DarkMagenta' } else { 'DarkCyan' }
                Write-Band $groups[$i] $width $band
                Write-Host ''
            }
            Write-Host '  ' -NoNewline
            Write-Entry $i $width
            Write-Host ''
        }
    }
    Write-Host ($margin + ('-' * $width)) -ForegroundColor DarkCyan
    Write-Host '    [E]  ' -ForegroundColor Yellow -NoNewline
    $adminText = if ($Elevated) { 'Ya eres administrador' } else { 'Ejecutar como administrador' }
    Write-Host $adminText -ForegroundColor White -NoNewline
    Write-Host '     [0]  ' -ForegroundColor Cyan -NoNewline
    Write-Host 'Salir' -ForegroundColor White
    UI-Line 'Uso exclusivo en equipos propios o autorizados.' Yellow
    Write-Host '  Seleccione una opción (1-17, E o 0): ' -ForegroundColor Cyan -NoNewline
}
