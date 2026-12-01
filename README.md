<div align="center">

```text
 _          _     ____       _ _               ____ _     ___
| |    __ _| |__ |  _ \ ___ | (_) ___ _   _   / ___| |   |_ _|
| |   / _` | '_ \| |_) / _ \| | |/ __| | | | | |   | |    | |
| |__| (_| | |_) |  __/ (_) | | | (__| |_| | | |___| |___ | |
|_____\__,_|_.__/|_|   \___/|_|_|\___|\__, |  \____|_____|___|
                                      |___/
```

# LabPolicy CLI

**Diagnóstico, administración local y soporte técnico de Windows**

![Versión](https://img.shields.io/badge/versión-8.2-087F91?style=flat-square)
![Plataforma](https://img.shields.io/badge/plataforma-Windows-0078D4?style=flat-square)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1-5391FE?style=flat-square)
![Interfaz](https://img.shields.io/badge/interfaz-Español-16805B?style=flat-square)
![Estado](https://img.shields.io/badge/estado-validación%20pendiente-E8A23A?style=flat-square)

*Una consola para conocer el estado de un equipo, administrar configuraciones locales y conservar un camino de recuperación.*

Desarrollado por **Joshtin Yael Cortes López**.

[Introducción](#introducción) · [Inicio](#inicio-rápido) · [Menú](#menú-principal) · [Recuperación](#respaldos-y-restauración) · [Arquitectura](#estructura-del-proyecto)

</div>

---

## Introducción

LabPolicy CLI es una aplicación modular de Windows PowerShell orientada al personal de soporte técnico, administradores de sistemas y responsables de laboratorios informáticos. Centraliza consultas de hardware, software, redes, seguridad y directivas locales, así como operaciones administrativas selectivas con respaldo previo y restauración.

El proyecto nació de necesidades reales de mantenimiento y administración de equipos en laboratorios de cómputo. Su enfoque es separar el diagnóstico de las modificaciones, presentar el alcance de cada intervención y conservar evidencia de los cambios realizados.

> [!IMPORTANT]
> Utilizar únicamente en equipos propios o con autorización explícita del administrador responsable. No sustituye las políticas institucionales, los procedimientos de seguridad ni las herramientas de gestión centralizada. Las operaciones de modificación deben probarse primero en un entorno controlado.

## Características principales

- 17 opciones de diagnóstico, inventario, administración y recuperación en una sola consola.
- 9 controles seleccionables de directivas locales, diferenciando configuraciones de usuario y de equipo.
- Inventario técnico exportable en TXT, JSON y CSV, con estados de consulta y errores registrados.
- Respaldos de configuraciones seleccionadas antes de escribir, comprobación posterior y reversión ante fallos cuando es posible.
- Identificación de conflictos para evitar sobrescribir indiscriminadamente cambios posteriores.
- Diagnóstico de virtualización y dependencias del sistema.
- Funcionamiento local sin descargar dependencias; las pruebas de conectividad utilizan un destino indicado por el operador.

## Inicio rápido

### Requisitos

| Componente | Requisito |
| --- | --- |
| Sistema operativo | Windows con los proveedores y componentes necesarios para las consultas solicitadas |
| Consola | Windows PowerShell 5.1 o superior según el script; el lanzador utiliza Windows PowerShell integrado |
| Permisos | Usuario estándar para consultas disponibles; administrador autorizado para aplicar y restaurar cambios |
| Almacenamiento | Una carpeta escribible y espacio para informes y respaldos |
| Dependencias | Módulo PolicyFileEditor incluido; conservar su carpeta completa |
| Internet | No es necesario para el inventario local; las pruebas de red dependen del destino seleccionado |

No se declara compatibilidad universal con todas las ediciones o versiones de Windows. Algunos proveedores requieren permisos adicionales o no existen en determinados equipos.

1. Descarga el proyecto y extrae **todo** su contenido, conservando las subcarpetas.
2. Abre `INICIAR.cmd` desde la cuenta que deseas diagnosticar, inicialmente sin elevar permisos.
3. Consulta el inventario, las restricciones y el funcionamiento antes de decidir cualquier intervención.
4. Para operaciones administrativas autorizadas, utiliza **E** y acepta el aviso normal de elevación de Windows. La consola original permanece disponible para comparar resultados desde el usuario afectado.
5. Conserva las carpetas completas de informes y respaldos que indica la aplicación.

El lanzador configura la política de ejecución para su propio proceso; no cambia permanentemente la política de ejecución del sistema. Una directiva impuesta, AppLocker, WDAC o el lenguaje restringido pueden impedir el inicio. En ese caso corresponde revisar el problema con el administrador, no forzar la ejecución.

## Menú principal

### Diagnóstico y administración de directivas

| Opción | Función | Qué realiza en Windows |
| --- | --- | --- |
| **01** | Diagnosticar restricciones y generar respaldo inicial | Examina políticas y posibles orígenes de restricciones; conserva copias iniciales de los elementos inventariados y genera informes. No realiza reparaciones. |
| **02** | Revisar y recuperar restricciones locales | Asistente avanzado de mantenimiento: analiza orígenes locales conocidos, prepara un plan selectivo, conserva respaldos y, previa autorización y confirmación, aplica las operaciones elegidas. Genera un índice de recuperación para los cambios concretos. |
| **03** | Administrar directivas locales seleccionadas | Permite configurar o retirar valores de un catálogo cerrado de directivas. Distingue el perfil cargado del ámbito de todo el equipo; registra estados previos y posteriores. No elimina indiscriminadamente todas las políticas. |
| **04** | Restaurar cambios desde un respaldo | Recupera las configuraciones registradas por las opciones 2 y 3, según el formato de respaldo. Comprueba el destino y conserva conflictos en vez de sobrescribirlos a ciegas. |
| **05** | Comprobar funcionamiento | Realiza consultas CIM, lectura y escritura temporal, comprobaciones de servicios, herramientas y espacio. Permite registrar pruebas observadas por el operador. No garantiza que todas las funciones estén disponibles. |

La opción 5 diferencia las comprobaciones automáticas de las observadas: Configuración, Panel de control, Administrador de tareas, descargas, instalaciones, dispositivos extraíbles, acceso a páginas y persistencia después de reiniciar. Los resultados observados se registran como **F** (funciona), **B** (bloqueado o falla) o **N** (no probado). Deben comprobarse desde la cuenta afectada.

### Inventario y herramientas de soporte

| Opción | Función | Información y alcance |
| --- | --- | --- |
| **06** | Red | IPv4, IPv6, prefijos, DNS, DHCP, puerta de enlace, MAC, estado de enlaces, rutas predeterminadas, proxy y archivo hosts. No consulta la IP pública. |
| **07** | Equipo | Fabricante, modelo, serie de BIOS, UUID, placa base, procesador, módulos de RAM, versión de Windows, último inicio y activación. No extrae claves de producto. |
| **08** | Almacenamiento | Discos, modelos, series, capacidad, espacio disponible, salud reportada, volúmenes, BitLocker y batería. No extrae claves de recuperación ni realiza una prueba física completa del disco. |
| **09** | Dispositivos | Dispositivos y códigos de problema, vídeo, audio, USB e impresoras. No instala ni descarga controladores. |
| **10** | Usuarios | Cuentas locales, administradores locales, grupos del token y perfiles cargados. No crea, elimina ni modifica cuentas. |
| **11** | Software | Programas registrados y actualizaciones conocidas. Evita Win32_Product y sus posibles efectos de comprobación o reparación MSI. |
| **12** | Inicio y servicios | Servicios, tareas programadas e inicio automático. No ejecuta tareas ni exporta sus comandos o argumentos. |
| **13** | Seguridad | Estado de Defender, ASR, protección de carpetas y red, firewall efectivo, TPM, Secure Boot y metadatos públicos de certificados raíz. Es una consulta, no una desactivación de protecciones. |
| **14** | Conectividad | Dos pruebas ping con espera limitada y, opcionalmente, conexión a un puerto TCP del destino indicado. No autentica aplicaciones ni valida por sí sola HTTP o TLS. |
| **15** | Informe técnico completo | Reúne diez áreas de inventario y funcionamiento en informes JSON/TXT y un resumen CSV. Puede crear y eliminar un archivo temporal de prueba; no cambia la configuración administrativa. |
| **16** | Historial | Muestra rutas y sesiones recientes de informes y respaldos. No modifica configuraciones. |
| **17** | Compatibilidad y virtualización | Examina el hipervisor, componentes opcionales, dependencias y posibles problemas de compatibilidad en equipos físicos; incluye operaciones administrativas selectivas y recuperación específica. |

### Sesión

| Opción | Función |
| --- | --- |
| **E** | Abre otra consola con elevación habitual de Windows. No guarda credenciales. La cuenta elevada puede ser distinta del usuario original. |
| **0** | Finaliza la consola. |

## Administración de directivas locales

La opción 3 contiene un catálogo explícito de configuraciones. El alcance de cada una se muestra antes de modificar el Registro de Windows; las políticas de usuario requieren que su perfil esté cargado. No se modifican contraseñas ni pertenencias a grupos de administración.

| Control | Ámbito | Efecto y límite |
| --- | --- | --- |
| Configuración y Panel de control | Usuario | Restringe el acceso a las interfaces de configuración correspondientes. |
| Administrador de tareas | Usuario | Restringe la herramienta; no elimina privilegios administrativos. |
| Descargas desde Edge | Usuario | Control de descargas mediante la política del navegador; no cubre otros programas. |
| Descargas desde Chrome | Usuario | Control equivalente para Chrome; no constituye un bloqueo universal de descargas. |
| Windows Installer (MSI) | Equipo | Restringe instalaciones y reparaciones MSI; no abarca todos los ejecutables, aplicaciones portables o Microsoft Store. |
| Menú Ejecutar | Usuario | Restringe la interfaz Ejecutar; no es una lista de aplicaciones permitidas. |
| Editor del Registro | Usuario | Restringe el acceso al editor gráfico del Registro. |
| Almacenamiento extraíble | Equipo | Restringe el acceso a almacenamiento extraíble; puede afectar el acceso a la propia unidad de trabajo. |
| Escritura en discos extraíbles | Usuario | Restringe la escritura en la clase de discos extraíbles seleccionada. |

El asistente avanzado de la opción 2 tiene una cobertura distinta: inspecciona valores y archivos de políticas locales conocidos, registra posibles orígenes y contempla operaciones complementarias selectivas. No modifica todas las configuraciones que detecta. Las políticas de dominio, MDM, quiosco y otros agentes pueden prevalecer o volver a aplicar restricciones; deben gestionarse desde su origen por el responsable autorizado.

> [!CAUTION]
> Las restricciones de ámbito de equipo pueden afectar a otros usuarios. Antes de una intervención autorizada, guarda el trabajo y conserva el programa y los respaldos en un almacenamiento local accesible. Un cambio registrado correctamente no demuestra por sí solo que una función haya cambiado efectivamente.

## Compatibilidad y virtualización

El módulo 17 reúne diagnósticos de virtualización y dependencias de Windows. También contiene un análisis de compatibilidad con Safe Exam Browser (SEB), pensado para la investigación de incidencias en hardware físico por personal autorizado.

| Subopción | Función |
| --- | --- |
| **1** | Diagnóstico completo de virtualización y estado del sistema. |
| **2** | Análisis de compatibilidad con SEB y exportación de reporte técnico. |
| **3** | Asistente de intervención selectiva en equipos físicos elegibles, con comprobaciones y respaldo. |
| **4** | Consulta de componentes y dependencias de virtualización. |
| **5** | Restauración de la configuración anterior registrada por el módulo. |
| **6** | Comparación de diagnósticos antes y después de una intervención o reinicio. |
| **7** | Exportación de reporte técnico. |
| **A** | Plan automatizado de alcance mínimo, sujeto a comprobaciones y confirmación. |
| **C** | Plan ampliado de operaciones elegibles, con respaldo y verificación; tiene mayor impacto potencial. |
| **8** | Regreso al menú principal. |

Las intervenciones de virtualización pueden modificar configuraciones de arranque y características opcionales de Windows, con impacto sobre WSL2, Docker, máquinas virtuales y Windows Sandbox. El código establece condiciones de elegibilidad y puede detenerse si la información es insuficiente o existen protecciones, administración institucional u otros impedimentos. No desactiva VBS, HVCI, Credential Guard, Defender, Secure Boot ni BitLocker para forzar una reparación.

No modifica identificadores de hardware, el ejecutable de SEB ni la configuración del examen. No garantiza que SEB acepte un equipo. Las incidencias relacionadas con exámenes deben resolverse con el administrador responsable y mediante equipos y versiones aprobados; la herramienta no debe emplearse para eludir los controles de una evaluación.

## Respaldos y restauración

### Cómo se conserva la configuración anterior

La aplicación separa las operaciones de diagnóstico de las que escriben configuraciones. Para los cambios seleccionables, registra el estado anterior (incluida la presencia o ausencia del valor), el cambio previsto y el estado de cada operación. El índice se guarda antes de modificar Windows y se verifica el resultado de la escritura.

```mermaid
flowchart TD
    A[Diagnóstico] --> B[Plan y revisión de alcance]
    B --> C{Autorización y respaldo disponible}
    C -- No --> D[Cancelar o conservar diagnóstico]
    C -- Sí --> E[Guardar estado anterior]
    E --> F[Aplicar cambios seleccionados]
    F --> G{Verificación correcta}
    G -- Sí --> H[Conservar respaldo y probar funcionamiento]
    G -- No --> I[Intentar reversión y registrar conflictos]
    H --> J[Restaurar si se necesita]
    I --> K[Revisar informe y recuperación pendiente]
```

Los formatos no son intercambiables:

| Respaldo | Origen | Ruta de restauración |
| --- | --- | --- |
| `POLITICAS.json` | Opción 3: directivas seleccionables | Menú principal **4 → 1** |
| `RESTAURAR.json` | Opción 2: asistente avanzado | Menú principal **4 → 2** o `utilidades/RESTAURAR.cmd` con permisos de administrador |
| `VIRTUALIZACION.json` | Módulo de virtualización | Menú principal **17 → 5** |

### Dónde están guardados

| Carpeta | Contenido |
| --- | --- |
| `%LOCALAPPDATA%\RTICS-Revision` | Sesiones del asistente avanzado, diagnóstico y recuperación. |
| `%LOCALAPPDATA%\RTICS-Herramientas` | Sesiones de la consola, informes y respaldos de directivas seleccionables. |
| `%ProgramData%\RTICS\Virtualizacion` | Respaldos de virtualización por equipo. |
| `datos/Sesiones/` | Ruta alternativa de sesiones de la consola si la principal no es escribible. |
| `datos/Respaldos/` | Copias adicionales cuando las condiciones de la unidad y permisos lo permiten. |

Las rutas `RTICS` conservan nombres históricos para mantener compatibilidad. El programa informa la ruta efectiva y si la copia adicional se completó. Una segunda copia no está garantizada; una copia en el mismo disco tampoco protege contra su fallo físico.

### Restauración paso a paso

1. Identifica qué intervención deseas revertir y localiza la **carpeta completa** de su sesión. La opción 16 ayuda a encontrar sesiones recientes de la consola y el asistente avanzado.
2. Comprueba que estás en el mismo equipo. Para configuraciones de usuario, asegúrate de que el perfil correspondiente esté cargado. Guarda tu trabajo antes de continuar.
3. Abre LabPolicy CLI con permisos administrativos autorizados.
4. Selecciona la ruta de restauración de la tabla anterior, según el archivo generado.
5. Introduce la ruta completa al archivo JSON correspondiente. Revisa las operaciones o mensajes que presenta la consola.
6. Escribe `RESTAURAR` cuando el programa solicite confirmación.
7. Comprueba el resultado de la restauración. Si es necesario, guarda el trabajo y cierra/reabre sesión o reinicia el equipo conforme al tipo de cambio.
8. Repite las consultas y pruebas funcionales desde el usuario afectado. Conserva los informes y los respaldos incluso si la restauración parece correcta.

#### Qué ocurre durante la recuperación

- **Directivas seleccionables:** si el valor existía, se repone su DWORD anterior; si no existía, se elimina el valor creado. Pueden permanecer claves contenedoras vacías. Se validan los destinos, el formato y el equipo; si hubo un cambio posterior incompatible, se registra el conflicto y se conserva dicho cambio.
- **Asistente avanzado:** utiliza el índice `RESTAURAR.json`, las copias de archivos de la sesión y los datos de operaciones para intentar revertir los elementos modificados. Verifica integridad cuando corresponde y, tras una reversión correcta, solicita actualizar directivas mediante `gpupdate`. El diario `DIARIO.jsonl` ayuda a identificar operaciones interrumpidas.
- **Virtualización:** utiliza su propio índice y copias para recuperar únicamente las operaciones del módulo, verificando la identidad del equipo y las condiciones de recuperación. Puede ser necesario reiniciar y volver a comparar el estado.

En las transacciones de directivas, la escritura del índice JSON se realiza mediante sustitución atómica, conservando una copia `.anterior`. La restauración de `POLITICAS.json` intenta leer esa copia si el índice principal es ilegible. El asistente avanzado también contempla la recuperación de su índice anterior. No se debe editar manualmente un respaldo para intentar forzar una restauración.

### Si algo sale mal

| Situación | Actuación recomendada |
| --- | --- |
| No hay permisos o espacio para respaldos | Detener la intervención, conservar el diagnóstico y resolver la causa antes de continuar. |
| Cierre inesperado o corte eléctrico | Localizar la sesión pendiente y usar su mecanismo de recuperación antes de iniciar otros cambios. |
| `REVERSION_PARCIAL` o conflicto | Conservar los informes y respaldos; revisar con el administrador los elementos pendientes. No repetir modificaciones a ciegas. |
| Índice dañado o copias incompletas | Conservar la carpeta y revisar los índices anteriores disponibles. Si faltan datos necesarios, la recuperación automática puede no ser posible. |
| Una directiva reaparece | Revisar su origen y la administración efectiva del equipo; una política externa puede volver a imponerla. |
| Windows no arranca o el almacenamiento falla | Usar el procedimiento de recuperación del sistema y copias externas correspondientes. Está fuera del alcance de LabPolicy CLI. |

> [!WARNING]
> Los respaldos de LabPolicy CLI cubren configuraciones y operaciones seleccionadas, no son imágenes completas del sistema ni copias de documentos, credenciales o controladores. La reversión automática puede ser parcial. Conserva una copia externa independiente antes de intervenciones importantes.

## Informes y privacidad

Los módulos de inventario generan informes por tarea en JSON y TXT; el informe completo incluye `RESUMEN.csv`. Las consultas se aíslan en procesos con límite de tiempo, conservando los resultados disponibles cuando una consulta no se completa.

| Estado | Significado |
| --- | --- |
| `CONSULTADO` | El proveedor respondió; no certifica que una función esté desbloqueada. |
| `SIN_RESULTADOS` | No se obtuvieron filas; no descarta otros orígenes. |
| `NO_DISPONIBLE` | Error, permiso insuficiente, componente ausente o tiempo agotado. |

Los informes pueden contener nombres de equipos, cuentas, SID, UUID, números de serie, rutas, IP y MAC. No se suben automáticamente. No publiques informes reales, respaldos, registros ni capturas con información identificable en GitHub. Utiliza datos ficticios o anonimizados para ejemplos públicos.

## Estructura del proyecto

```text
LabPolicy-CLI/
├── INICIAR.cmd                  # Lanzador de la aplicación
├── LEEME.txt                    # Guía breve incluida
├── README.md                    # Documentación principal
├── app/
│   ├── RTICS-Console.ps1         # Menú y despacho de opciones
│   ├── RTICS.ps1                 # Asistente avanzado y recuperación
│   ├── Probe.ps1                 # Consultas de inventario aisladas
│   ├── Virtualization.Probe.ps1  # Consultas de virtualización
│   └── Modules/
│       ├── ConsoleCore.ps1       # Interfaz, sesiones y funciones comunes
│       ├── PolicyControls.ps1    # Directivas y transacciones
│       ├── Toolbox.ps1           # Inventario y pruebas funcionales
│       ├── AdvancedDiagnostics.ps1
│       ├── Virtualization.ps1
│       ├── Virtualization.Core.ps1
│       ├── Virtualization.Repair.ps1
│       └── PolicyFileEditor/    # Dependencia incluida
├── utilidades/
│   ├── DIAGNOSTICO.cmd
│   ├── RESTAURAR.cmd
│   └── pruebas/
├── docs/                        # Manuales, cobertura y validación
└── datos/                       # Datos de ejecución (no publicar)
```

Los nombres de algunos archivos y esquemas internos se conservan para no romper la compatibilidad. El nombre de presentación de la aplicación es LabPolicy CLI.

### Documentación complementaria

- [Manual de herramientas](docs/MANUAL.txt)
- [Cobertura y límites](docs/COBERTURA.txt)
- [Planes ante fallos](docs/PLANES_ANTE_FALLOS.txt)
- [Validación general](docs/VALIDACION.txt)
- [Auditoría de la revisión](docs/AUDITORIA.md)
- [Manifiesto de integridad](docs/SHA256SUMS.txt)

## Estado de desarrollo y validación

Versión documentada: **8.2, revisión de identidad LabPolicy CLI**.

La documentación original registra pruebas de código, archivos POL, reversión, conflictos y rutas del menú en PowerShell 7.4.2 sobre Linux con proveedores simulados. Esto no equivale a validar la aplicación completa en Windows físico. La presente revisión del README se basa en la lectura estática de los scripts y documentos; no se han ejecutado operaciones sobre Windows.

Antes de distribuir una versión estable, comprobar el funcionamiento en una máquina Windows de prueba autorizada, verificar la restauración de cada tipo de respaldo y documentar los resultados con datos anonimizados.

## Autoría y licencia

**Joshtin Yael Cortes López** — Desarrollo del proyecto LabPolicy CLI.

La dependencia **PolicyFileEditor 3.0.1**, de Dave Wyatt, se distribuye bajo Apache License 2.0. Su licencia está incluida en [`app/Modules/PolicyFileEditor/LICENSE`](app/Modules/PolicyFileEditor/LICENSE). Conservar los avisos correspondientes.

La licencia del código propio queda sujeta a la autorización de publicación y a la incorporación del archivo `LICENSE` en la raíz del repositorio. La licencia de la dependencia no determina automáticamente la licencia del resto del proyecto.

---

<div align="center">

**LabPolicy CLI** · Diagnosticar con criterio, administrar con responsabilidad y conservar la posibilidad de restaurar.

</div>
