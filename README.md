<div align="center">
  <img src="assets/RSP_Logo.png" alt="RSP — IT Support & Cybersecurity" width="145">

  <h1>Windows 11 Boot Recovery</h1>
  <p><strong>Diagnóstico de arranque · Recuperación de sistemas · Ciberseguridad</strong></p>
  <p>Roy Sánchez Prato | IT Support &amp; Cybersecurity</p>
  <p><code>INC-2026-001</code> · <code>Windows 11 Pro</code> · <code>26–27 Nov 2026</code></p>
  <p><strong>ES</strong> · <a href="#english-summary">EN — English summary</a></p>
</div>

---

> **Resultado:** arranque de Windows recuperado sin formatear ni reinstalar el sistema operativo. Las comprobaciones posteriores fueron satisfactorias; la validación completa del respaldo permanece pendiente.

## Índice

[Contexto](#contexto) · [Diagnóstico](#diagnóstico) · [Recuperación](#recuperación) · [Resultados](#resultados) · [Impacto](#impacto) · [Prevención](#prevención) · [Documentación](#documentación) · [English summary](#english-summary)

## Contexto

Este proyecto documenta una intervención técnica real, presentada como un caso de estudio de soporte informático para un usuario particular anónimo. El equipo, un portátil MSI con Windows 11 Pro, no podía iniciar el sistema operativo y la reparación automática no conseguía resolver la incidencia.

Mi prioridad fue proteger la información, localizar el componente implicado y recuperar el servicio con el menor cambio posible, evitando una reinstalación innecesaria.

| Ficha de incidencia | Detalle |
| --- | --- |
| Identificador | INC-2026-001 |
| Clasificación | Incidencia crítica de disponibilidad |
| Sistema | Windows 11 Pro |
| Código de error | `0xc000007b` |
| Componente implicado | `SophosEL.sys` — controlador ELAM |
| Almacenamiento | SSD NVMe WD PC SN560; SSD externo para respaldo |
| Estado | Arranque recuperado; seguimiento del respaldo pendiente |

## Diagnóstico

### Evidencia inicial

<div align="center">
  <img src="evidence/Initial_Incident.jpg" alt="Pantalla de recuperación de Windows con error 0xc000007b y referencia a SophosEL.sys" width="530">
  <p><em>Figura 1. Fotografía real de la incidencia inicial, recortada para publicación.</em></p>
</div>

El mensaje de recuperación identificaba un controlador crítico que no se encontraba o estaba dañado. El registro `SrtTrail.txt` volvió a señalar `SophosEL.sys`; las acciones de reparación automática de archivos devolvieron el error `0x57`.

ELAM (Early Launch Anti-Malware) permite cargar un controlador antimalware en una fase temprana del arranque. Un problema en este componente puede impedir que Windows complete su inicio.

```mermaid
flowchart TD
    A[Encendido del equipo] --> B[Inicio de Windows]
    B --> C[Carga temprana de controladores ELAM]
    C --> D[Problema asociado a SophosEL.sys]
    D --> E[Arranque interrumpido]
    E --> F[Entorno de recuperación WinRE]
    style D fill:#FDE8E7,stroke:#B42318,color:#172B3A
    style E fill:#FDE8E7,stroke:#B42318,color:#172B3A
    style F fill:#DCEEF4,stroke:#09627E,color:#102D40
```

La comparación binaria reveló diferencias entre el controlador del sistema y la copia del producto. La copia de Endpoint Defense coincidía con la caché instalada y mostraba una firma digital correcta de Windows Early Launch Anti-malware Publisher.

**Conclusión del diagnóstico:** las evidencias respaldan un deterioro o inconsistencia del controlador implicado. No permiten determinar qué originó el problema ni atribuirlo a una actualización concreta o a una infección.

## Recuperación

### Flujo de intervención

```mermaid
flowchart TD
    A[01 · Evaluación inicial y acceso a WinRE] --> B[02 · Respaldo preventivo con Robocopy]
    B --> C[03 · Análisis de registros y copias del controlador]
    C --> D[04 · Comparación binaria y firma digital]
    D --> E[05 · Respaldo temporal y sustitución controlada]
    E --> F[06 · Arranque de Windows recuperado]
    F --> G[07 · Desinstalación de Sophos Home y reinicio]
    G --> H[08 · Verificación de integridad y seguridad]
    H --> I[09 · Prevención y seguimiento]
    style F fill:#DDF5DA,stroke:#368744,color:#102D40
    style I fill:#DCEEF4,stroke:#09627E,color:#102D40
```

| Fase | Actuación | Justificación |
| --- | --- | --- |
| Preservación | Identificación de unidades y respaldo externo | Reducir el riesgo de pérdida de información |
| Diagnóstico | WinRE, SrtTrail, búsqueda de archivos | Localizar el componente implicado |
| Investigación | Comparación byte a byte, firmas y metadatos | Seleccionar una copia local con evidencias de autenticidad |
| Reparación | Conservación temporal del original y reemplazo localizado | Recuperar el arranque sin reinstalar Windows |
| Regularización | Desinstalación oficial de Sophos Home y reinicio | Retirar el producto y verificar la protección alternativa |
| Validación | SFC, CHKDSK, estado de discos y Defender | Comprobar el resultado de la intervención |

### Herramientas y comandos representativos

| Herramienta / comando | Aplicación en el caso |
| --- | --- |
| WinRE y BitLocker | Acceso autorizado al entorno de recuperación e identificación de volúmenes |
| `robocopy` | Respaldo preventivo del perfil de usuario |
| `dir /s /b /a` | Localización de copias de `SophosEL.sys` |
| `type` | Lectura del registro de reparación y del archivo INF |
| `fc.exe /b` | Comparación binaria de controladores |
| Propiedades de archivo / firmas digitales | Validación de la firma de la copia local |
| `copy` | Respaldo temporal y sustitución del controlador |
| `sfc /scannow` | Comprobación de archivos protegidos de Windows |
| `chkdsk` | Comprobación del sistema de archivos NTFS |
| `Get-PhysicalDisk` | Estado de salud comunicado por los discos |
| `Get-MpComputerStatus` | Protección antivirus y fechas del examen |
| `Get-WinEvent` | Trazabilidad del examen de Microsoft Defender |
| `Get-MpThreatDetection` / `Get-MpThreat` | Revisión de detecciones históricas y estado de amenazas |

<details>
<summary><strong>Consultar ejemplos de comandos de diagnóstico y verificación</strong></summary>

En WinRE (CMD), Windows estaba identificado como `D:`:

```cmd
dir D:\SophosEL.sys /s /b /a
type D:\Windows\System32\LogFiles\Srt\SrtTrail.txt
D:\Windows\System32\fc.exe /b "D:\Windows\System32\drivers\SophosEL.sys" "D:\Windows\ELAMBKUP\SophosEL.sys"
D:\Windows\System32\fc.exe /b "D:\Program Files\Sophos\Endpoint Defense\SophosEL.sys" "D:\ProgramData\Sophos\AutoUpdate\Cache\installed\sed64\SophosEL.sys"
```

Tras recuperar Windows, en CMD con permisos de administrador:

```cmd
sfc /scannow
```

En PowerShell con permisos de administrador (equivalentes a las consultas lanzadas desde CMD):

```powershell
Get-PhysicalDisk | Format-Table FriendlyName, MediaType, HealthStatus, OperationalStatus -AutoSize
Get-MpComputerStatus | Select-Object FullScanStartTime, FullScanEndTime, FullScanAge
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';ID=1000,1001,1002,1005} -MaxEvents 6 | Format-List TimeCreated,Id,Message
Get-MpThreat | Format-Table ThreatName,IsActive,DidThreatExecute,SeverityID -AutoSize
```

Estos comandos documentan el caso y no constituyen un script de reparación universal. Las letras de unidad pueden cambiar en WinRE. La sustitución de controladores críticos debe evaluarse individualmente y realizarse con respaldo, autorización y orientación del fabricante.

</details>

## Resultados

<div align="center">
  <img src="evidence/System_Recovered.jpg" alt="Escritorio de Windows 11 recuperado tras la intervención" width="680">
  <p><em>Figura 2. Evidencia real del primer arranque satisfactorio.</em></p>
</div>

| Prueba de validación | Resultado observado |
| --- | --- |
| Arranque de Windows 11 | **Recuperado**, sin formateo |
| Reinicio tras desinstalar Sophos Home | Correcto |
| SFC | Sin infracciones de integridad detectadas |
| CHKDSK | Sin problemas reportados en el sistema de archivos |
| Estado de los SSD | Healthy / OK, según Windows |
| Microsoft Defender y firewall | Activos |
| Examen completo de Defender | Finalizado — 1 h 59 min 25 s |
| Amenazas registradas | 4 tipos históricos de PUA; ninguno activo ni registrado como ejecutado |
| Protección del sistema | Habilitada; creación efectiva del punto de restauración pendiente de acreditar |
| Integridad completa del respaldo | Pendiente de conciliación y prueba de restauración |

Las pruebas realizadas no certifican la ausencia absoluta de malware ni la salud física completa de los discos.

## Impacto

### Disponibilidad y protección de datos

| Indicador | Valor |
| --- | ---: |
| Respaldo observado en propiedades de carpeta | 196 GB de tamaño lógico |
| Archivos con error en una ejecución de Robocopy | 64.984 |
| Reinstalaciones del sistema realizadas | 0 |
| Duración observada del examen completo | 1 h 59 min 25 s |

Los errores de copia no representan automáticamente archivos perdidos. La copia preventiva debe conservarse hasta comprobar qué elementos quedaron pendientes y verificar la restauración de los datos. No se afirma una pérdida de datos igual a cero.

### Valoración económica orientativa

El informe técnico desarrolla un escenario hipotético basado en tarifas comerciales publicadas en España. Separa el tiempo de atención activa de las esperas automáticas y el coste de documentación del coste de reparación.

| Concepto | Esfuerzo estimado | Importe sin IVA |
| --- | ---: | ---: |
| Diagnóstico, recuperación y validación | 6,5 h | 325 € |
| Documentación técnica profesional | 5,5 h | 275 € |
| **Total estimado** | **12 h** | **600 €** |
| IVA hipotético (21 %) | — | 126 € |
| **Total con IVA** | — | **726 €** |

Supuesto de 50 €/h. No constituye una factura, un gasto real, una tarifa media nacional ni un registro de horas efectivamente trabajadas.

## Prevención

- Mantener Windows y Microsoft Defender actualizados, con protección en tiempo real y firewall activos.
- Conservar copias independientes y comprobar periódicamente su restauración.
- Mantener habilitada la protección del sistema y verificar los puntos de restauración.
- Evitar instaladores patrocinados y descargas de fuentes no oficiales.
- Revisar periódicamente la salud del almacenamiento y analizar el SSD externo.
- Verificar los documentos y las máquinas virtuales antes de cerrar definitivamente la incidencia.
- Si el problema reaparece, preservar datos, revisar registros y consultar al fabricante antes de modificar controladores críticos.

## Documentación

El caso cuenta con un informe técnico de 40 páginas y 30 evidencias, con cronología, comandos, pruebas de integridad, matriz de riesgos, valoración económica y recomendaciones preventivas.

<!-- Cuando publiques la versión revisada y anonimizada del informe, elimina los delimitadores de comentario de la siguiente línea:
[Consultar informe técnico completo (PDF)](documentation/Technical_Report.pdf)
-->

```text
windows11-boot-recovery-case-study/
├── README.md
├── assets/
│   └── RSP_Logo.png
└── evidence/
    ├── Initial_Incident.jpg
    └── System_Recovered.jpg
```

<details>
<summary><strong>Referencias técnicas y económicas</strong></summary>

- Microsoft Learn — [Early Launch Antimalware](https://learn.microsoft.com/es-es/windows-hardware/drivers/install/early-launch-antimalware)
- Microsoft Support — [Entorno de recuperación de Windows](https://support.microsoft.com/es-es/windows/experience/backup-recovery/windows-recovery-environment)
- Microsoft Learn — [Robocopy](https://learn.microsoft.com/es-es/windows-server/administration/windows-commands/robocopy)
- Microsoft Learn — [CHKDSK](https://learn.microsoft.com/es-es/windows-server/administration/windows-commands/chkdsk)
- Sophos Home Help — [Uninstalling Sophos Home on Windows](https://support.home.sophos.com/hc/en-us/articles/115005494583-Uninstalling-Sophos-Home-on-Windows-computers)
- Microsoft Learn — [Troubleshooting Microsoft Defender Antivirus](https://learn.microsoft.com/es-es/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- Referencias comerciales: [InformáticaPymes](https://informaticapymes.es/tarifas/), [Smythsys](https://www.smythsys.es/soporte-informatico-empresas-mantenimiento-informatico/), [Entreredes](https://entreredes.es/soporte-informatico/).

Fuentes recogidas en el informe técnico V2.0; tarifas sujetas a cambios.

</details>

## English summary

This portfolio case study documents a real Windows 11 boot recovery intervention, presented as an anonymised IT support scenario. The computer failed to boot with error `0xc000007b`, pointing to the Sophos ELAM driver (`SophosEL.sys`).

I prioritised data preservation, examined the Windows Recovery Environment and startup repair logs, compared local driver copies byte by byte, verified a digital signature and performed a controlled replacement. Windows booted again without formatting or reinstalling the operating system. I subsequently removed Sophos Home through its standard uninstaller and validated system integrity, storage health and Microsoft Defender protection.

**Key outcomes:** restored boot availability, successful SFC and CHKDSK checks, active antivirus and firewall, and a completed full malware scan with no active threats recorded in the reviewed threat inventory.

**Limitations:** the underlying cause of the driver deterioration remains unconfirmed. Full backup verification and restoration testing are still pending. The financial assessment is illustrative, not an actual invoice.

**Skills demonstrated:** Windows troubleshooting, disaster recovery, data preservation, binary comparison, digital signature verification, security event analysis, risk assessment and technical documentation.

📄 [Consultar informe técnico completo (PDF)](./RSP_Informe%20de%20incidencia%20tecnica.pdf)

---

<table lang="es" role="presentation" cellpadding="0" cellspacing="0" border="0"
       style="border-collapse:collapse; font-family:Arial,Helvetica,sans-serif; color:#243447;">
  <tr>
    <!-- Logo enlazado al portfolio -->
    <td valign="top" style="padding:2px 14px 0 0;">
      <a href="https://roysanchezprato.netlify.app/" style="text-decoration:none;">
        <img src="https://roysanchezprato.netlify.app/assets/Logo/Logo_sin_fondo.png"
             alt="RSP Logo" width="76"
             style="display:block; width:76px; height:auto; border:0;">
      </a>
    </td>

    <!-- Identidad y contacto -->
    <td valign="top" style="border-left:2px solid #168577; padding:0 0 0 14px;">
      <table role="presentation" cellpadding="0" cellspacing="0" border="0"
             style="border-collapse:collapse;">
        <tr>
          <td style="font-size:19px; line-height:24px; color:#143555;">
            <strong>Roy Sánchez Prato</strong>
          </td>
        </tr>
        <tr>
          <td style="padding:2px 0 8px; font-size:13px; line-height:18px; color:#245a65;">
            <strong>Técnico Informático (ASIR) | Junior Cybersecurity Analyst</strong>
          </td>
        </tr>
        <tr>
          <td style="font-size:13px; line-height:20px;">
            <img src="https://fonts.gstatic.com/s/e/notoemoji/17.0/1f4cd/32.png"
                 alt="" width="14" height="14" style="vertical-align:middle; border:0;">
            &nbsp;Madrid, España
          </td>
        </tr>
        <tr>
          <td style="font-size:13px; line-height:20px;">
            <img src="https://fonts.gstatic.com/s/e/notoemoji/17.0/1f310/32.png"
                 alt="" width="14" height="14" style="vertical-align:middle; border:0;">
            &nbsp;<a href="https://roysanchezprato.netlify.app/"
                     style="color:#145a78; text-decoration:underline;"><strong>roysanchezprato.netlify.app</strong></a>
          </td>
        </tr>
        <tr>
          <td style="padding-top:8px;">
            <!-- Redes sociales -->
            <table role="presentation" cellpadding="0" cellspacing="0" border="0">
              <tr>
                <td style="padding-right:16px; font-size:12px;">
                  <a href="https://github.com/Roysanchezprato"
                     style="color:#143555; text-decoration:none;">
                    <img src="https://roysanchezprato.netlify.app/assets/Logo/github.png"
                         alt="" width="18" height="18" style="vertical-align:middle; border:0;">
                    &nbsp;GitHub
                  </a>
                </td>
                <td style="font-size:12px;">
                  <a href="https://www.linkedin.com/in/roysp/"
                     style="color:#143555; text-decoration:none;">
                    <img src="https://roysanchezprato.netlify.app/assets/Logo/linkedin.png"
                         alt="" width="18" height="18" style="vertical-align:middle; border:0;">
                    &nbsp;LinkedIn
                  </a>
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </td>
  </tr>

  <!-- Pie de firma -->
  <tr>
    <td colspan="2" style="padding-top:14px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
             style="border-collapse:collapse; max-width:500px;">
        <tr>
          <td style="border-top:1px solid #cddcde; padding-top:8px;
                     font-size:11px; line-height:16px; color:#52616c;">
            <strong>© 2026 Roy Sánchez Prato.</strong> Todos los derechos reservados.<br>
            <em>Aviso Legal: Este mensaje y cualquier archivo adjunto son confidenciales
            y van dirigidos exclusivamente a su destinatario.</em>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
