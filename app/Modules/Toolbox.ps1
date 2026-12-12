function Run-Inventory([string[]]$tasks,[switch]$CompactPolicy) {
    $folder=New-Session 'informe'
    $summary=@()
    foreach ($task in $tasks) {
        if ($CompactPolicy) { $data=Invoke-Probe $task $folder -CompactPolicy }
        else { $data=Invoke-Probe $task $folder }
        $summary+=@($data | Select-Object Area,Estado,Error)
    }
    $summary | Export-Csv -LiteralPath (Join-Path $folder 'RESUMEN.csv') -NoTypeInformation -Encoding UTF8
    UI-Line "Informes TXT/JSON y resumen CSV: $folder" Green
    UI-Line 'CONSULTADO significa lectura completada; no certifica ausencia de restricciones ni salud total.' Yellow
}
function Connectivity-Menu {
    UI-Section 'Prueba de conectividad a un destino elegido'
    $target=(Read-Host '  IP o nombre DNS (Enter cancela)').Trim()
    if (!$target) { return }
    if ($target.Length -gt 253 -or $target -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.:-]*$') { throw 'Destino no válido. Escribe solo una IP o nombre DNS, sin URL, opciones ni espacios.' }
    $folder=New-Session 'conectividad'
    $result=Invoke-Process (Join-Path $env:WINDIR 'System32\ping.exe') ('-n 2 -w 1500 '+$target) 8
    $result | ConvertTo-Json | Out-File (Join-Path $folder 'PING.json') -Encoding UTF8
    Write-Host $result.Out
    UI-Line ('Ping código '+$result.Code+'. Si falla, puede ser ICMP filtrado; no demuestra falta de red.') Yellow
    $portText=Read-Host '  Puerto TCP opcional (ej. 443; Enter omite)'
    if ($portText) {
        $port=0;if (![int]::TryParse($portText,[ref]$port) -or $port -lt 1 -or $port -gt 65535) { throw 'Puerto fuera de rango.' }
        $client=New-Object Net.Sockets.TcpClient
        try {
            $task=$client.ConnectAsync($target,$port)
            if (!$task.Wait(5000)) { throw 'Tiempo agotado (5 s).' }
            if (!$client.Connected) { throw 'No conectado.' }
            $tcp=[pscustomobject]@{Destino=$target;Puerto=$port;Resultado='CONECTADO';Detalle='No verifica autenticación, HTTP, TLS ni permisos de aplicación.'}
        } catch { $tcp=[pscustomobject]@{Destino=$target;Puerto=$port;Resultado='NO_CONECTADO';Detalle=$_.Exception.Message} }
        finally { $client.Dispose() }
        Write-AtomicJson $tcp (Join-Path $folder 'TCP.json');Write-Host ($tcp | Format-List | Out-String)
    }
    UI-Line "Resultado: $folder" Green
}
function Functional-Menu {
    UI-Section 'Verificación funcional'
    $folder=New-Session 'funcionalidad'
    [void](Invoke-Probe 'Functionality' $folder)
    UI-Line ("Pruebas actuales con SID $script:currentSid; cuenta elevada=$script:isAdmin") Yellow
    UI-Line 'Para validar al usuario restringido, inicia LabPolicy CLI en su sesión SIN elevar. Una prueba de administrador no lo representa.' Yellow
    if ($script:currentSid -ne $OriginSid) { UI-Line 'La elevación cambió de cuenta; las pruebas de interfaz quedan deshabilitadas en esta sesión.' Yellow;return }
    $checks=@(
        @{Id=1;Name='Configuración';Exe='ms-settings:';Note='Comprueba que abra y que puedas entrar en la página que estaba bloqueada.'},
        @{Id=2;Name='Panel de control';Exe=(Join-Path $env:WINDIR 'System32\control.exe');Note='Comprueba que el panel abra y permita la acción requerida.'},
        @{Id=3;Name='Administrador de tareas';Exe=(Join-Path $env:WINDIR 'System32\taskmgr.exe');Note='Comprueba que se abra; no cierres procesos para probarlo.'},
        @{Id=4;Name='Descarga autorizada';Exe='';Note='En el navegador y usuario afectados, intenta descargar un archivo de prueba permitido. No se prueba internet automáticamente.'},
        @{Id=5;Name='Instalación autorizada';Exe='';Note='Prueba el instalador aprobado correspondiente. MSI y EXE son distintos. LabPolicy CLI no instala software de prueba.'},
        @{Id=6;Name='USB lectura/escritura';Exe='';Note='Prueba lectura y una copia de prueba en el dispositivo elegido. No formatees para verificar.'},
        @{Id=7;Name='Acceso a página web';Exe='';Note='Abre la página que fallaba en el navegador afectado. Anota URL y mensaje de bloqueo.'},
        @{Id=8;Name='Persistencia tras reinicio';Exe='';Note='Después de guardar y reiniciar tú mismo, verifica la misma función. Conserva el informe anterior.'}
    )
    $results=@()
    while ($true) {
        foreach ($check in $checks) { UI-Line ("[$($check.Id)] $($check.Name)") }
        $answer=Read-Host '  Prueba a registrar (Enter termina)';if (!$answer) { break }
        $id=0;if (![int]::TryParse($answer,[ref]$id) -or $id -notin $checks.Id) { UI-Line 'Opción no válida.' Yellow;continue }
        $check=@($checks | Where-Object Id -eq $id)[0]
        UI-Line $check.Note Cyan
        if ($check.Exe) {
            try { Start-Process -FilePath $check.Exe -ErrorAction Stop | Out-Null;UI-Line 'Solicitud de apertura enviada. Confirma lo que realmente aparece.' Yellow }
            catch { UI-Line ('No se pudo solicitar apertura: '+$_.Exception.Message) Yellow }
        }
        $status=(Read-Host '  Resultado observado: F=funciona, B=bloqueado/falla, N=no probado').Trim().ToUpperInvariant()
        if ($status -notin @('F','B','N')) { UI-Line 'Resultado no registrado: opción no válida.' Yellow;continue }
        $note=Read-Host '  Nota o mensaje exacto (opcional)'
        $results+=[pscustomobject]@{Fecha=(Get-Date -Format o);Prueba=$check.Name;Resultado=$status;Fuente='Observación del operador';SID=$script:currentSid;Elevado=$script:isAdmin;Nota=$note}
        $results | Export-Csv -LiteralPath (Join-Path $folder 'PRUEBAS_OBSERVADAS.csv') -NoTypeInformation -Encoding UTF8
    }
    UI-Line "Verificación guardada: $folder" Green
}
function Launch-Legacy([string]$mode) {
    $scriptFile=Join-Path $script:appRoot 'RTICS.ps1'
    # Propagar SID original: elevar con otra cuenta no autoriza a tocar su HKCU por error.
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -ExecutionPolicy Bypass -File $scriptFile -Mode $mode -ExpectedUserSid $OriginSid
    UI-Line ('El asistente terminó. Revisa su resultado y carpeta de sesión; código de proceso '+$LASTEXITCODE+'.') Cyan
}
function Show-LocalReports {
    UI-Section 'Sesiones e informes recientes'
    foreach ($base in @($script:sessionBase,(Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RTICS-Revision'))) {
        if (Test-Path -LiteralPath $base) {
            UI-Line $base Cyan
            Write-Host (Get-ChildItem -LiteralPath $base -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 15 Name,FullName,LastWriteTime | Format-Table -Wrap | Out-String -Width 110)
        }
    }
    UI-Line 'POLITICAS.json restaura bloqueos seleccionables. RESTAURAR.json restaura el desbloqueo avanzado.' Yellow
    UI-Line 'Conserva la carpeta completa de la sesión. Los informes pueden contener nombres de equipo, cuentas, rutas y red.' Yellow
}
