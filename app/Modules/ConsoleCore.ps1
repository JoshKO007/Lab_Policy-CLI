function UI-Title {
    Clear-Host
    Write-Host @'
 _          _     ____       _ _               ____ _     ___ 
| |    __ _| |__ |  _ \ ___ | (_) ___ _   _   / ___| |   |_ _|
| |   / _` | '_ \| |_) / _ \| | |/ __| | | | | |   | |    | | 
| |__| (_| | |_) |  __/ (_) | | | (__| |_| | | |___| |___ | | 
|_____\__,_|_.__/|_|   \___/|_|_|\___|\__, |  \____|_____|___|
                                      |___/                   
'@ -ForegroundColor Cyan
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
function Invoke-Probe([string]$task,[string]$folder) {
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
    foreach ($row in $data) {
        $color='Green';if ($row.Estado -ne 'CONSULTADO') { $color='Yellow' }
        UI-Line ($row.Area+' | '+$row.Estado) $color
        if ($row.Error) { UI-Line $row.Error Yellow }
        if ($null -ne $row.Datos) { Write-Host ($row.Datos | Format-List | Out-String -Width 110) }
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
