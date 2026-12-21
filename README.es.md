<div align="center">

<img src="assets/banner.svg" alt="CREDWATCH — Encuentra los secretos antes que otro." width="100%">

<br>

[![Release](https://img.shields.io/github/v/release/D1se0/credwatch?color=ff7a1a&label=release&logo=github)](https://github.com/D1se0/credwatch/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/D1se0/credwatch/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/D1se0/credwatch/actions/workflows/ci.yml)
[![Web](https://img.shields.io/badge/web-online-3ddc84?logo=githubpages&logoColor=white)](https://d1se0.github.io/credwatch/)
![Plataforma](https://img.shields.io/badge/Windows-10%20%C2%B7%2011%20%C2%B7%20Server%202019%2B-0078D4?logo=windows&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/tests-175%20OK-3ddc84)
![Cobertura](https://img.shields.io/badge/cobertura-95%-3ddc84)
![Solo lectura](https://img.shields.io/badge/modo-solo%20lectura-ff7a1a)
![Telemetría](https://img.shields.io/badge/telemetr%C3%ADa-ninguna-ff7a1a)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue)](LICENSE)

**[🌐 Web interactiva](https://d1se0.github.io/credwatch/)** · **[⬇ Descargar](https://github.com/D1se0/credwatch/releases/latest)** · **[📖 Manual de usuario](docs/USER_MANUAL.md)** · **[🇬🇧 English](README.md)**

</div>

---

**CREDWATCH** audita un equipo Windows — o un dominio de Active Directory completo — en busca de **credenciales expuestas** y de las **configuraciones débiles que facilitan su robo**. Cada hallazgo se explica con evidencia censurada, impacto, una corrección concreta y su técnica MITRE ATT&CK.

Está pensado para **red teamers, pentesters, auditores y defensores** que quieren una primera mirada rápida y fiable a un entorno Windows: solo lectura, sin conexión y con cada secreto censurado en el instante en que se encuentra.

<div align="center">
<img src="docs/screenshots/00-dashboard.png" alt="Dashboard de CREDWATCH" width="92%">
<br><sub>Dashboard — todas las capturas usan el <b>dataset ficticio de demostración</b> (<code>CREDWATCH.exe --demo</code>); no se muestra ningún equipo real.</sub>
</div>

> **Uso previsto.** Ejecútalo solo en sistemas propios o para los que tengas autorización expresa. **No** vuelca LSASS, no lee contraseñas almacenadas, no descifra almacenes ni contraseñas de GPP, no captura teclas y no toca secretos de otros usuarios: por diseño y verificado con tests.

## Qué incluye

| | |
|---|---|
| 🔍 **Encuentra exposición real** | Secretos en claro en `.env`, JSON, XML, INI, PowerShell, batch y ficheros de configuración; claves privadas; `cpassword` de GPP y credenciales en SYSVOL / scripts de inicio |
| 🛡 **Mide lo fácil que es robar credenciales** | Protección de LSA, WDigest, Credential Guard, nivel NTLM/LM, cifrados Kerberos, inicios en caché, autologon, Windows Hello e inventario del Administrador de credenciales (solo metadatos) |
| 🏰 **Entiende Active Directory** | Cuentas kerberoasteables y AS-REP, delegación sin restricciones, grupos privilegiados, antigüedad de `krbtgt`, LAPS, MachineAccountQuota, firma LDAP / channel binding, Zerologon, Print Spooler en DC: **44 checks de AD**, LDAP de solo lectura, sin RSAT |
| 🕵 **Detecta ataques en los logs** | Fuerza bruta, spraying, bloqueos, accesos fuera de horario o desde IP públicas y, en un DC: **Kerberoasting**, exposición AS-REP, fallos de preautenticación Kerberos y de validación NTLM |
| 🎯 **Habla ATT&CK** | Cada check lleva su técnica MITRE; los informes muestran qué tácticas exponen tus hallazgos abiertos (37 técnicas mapeadas) |
| 🔁 **Pensado para retests** | `--compare base.json` muestra qué es nuevo, resuelto o peor y añade «Changes since baseline» al informe |
| 📄 **Informes útiles** | HTML autocontenido (sin JS, CSP estricta), JSON, CSV y **Markdown** listo para pegar en tu informe de auditoría |
| 🧪 **Seguro para demos** | `--demo` carga una empresa ficticia (ACME): ideal para formación, diapositivas y capturas; no audita nada |
| 📦 **Sin dependencias para ejecutar** | EXE gráfico de un solo fichero, EXE de consola pequeño y zip portable. Sin Python ni instalador |

<table>
<tr>
<td width="50%"><img src="docs/screenshots/07-active-directory.png" alt="Active Directory"><br><sub><b>Active Directory</b> — revisión LDAP de solo lectura con evidencia censurada</sub></td>
<td width="50%"><img src="docs/screenshots/03-authentication-analysis.png" alt="Análisis de autenticación"><br><sub><b>Autenticación</b> — fuerza bruta, Kerberoasting, inicios por hora</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/02-credential-audit.png" alt="Auditoría de credenciales"><br><sub><b>Credenciales</b> — secretos en ficheros + protecciones de credenciales</sub></td>
<td><img src="docs/screenshots/08-reports.png" alt="Informes y ATT&CK"><br><sub><b>Informes</b> — HTML / JSON / CSV / Markdown, línea base y exposición ATT&CK</sub></td>
</tr>
</table>

## Los ocho módulos

| # | Módulo | Qué hace |
|---|---|---|
| 1 | **System Information** | Rol (estación / servidor / DC), build de Windows, usuario y SID, privilegios, UAC, hardware, red, firewall y Defender |
| 2 | **Credential Audit** | Escanea tu perfil, Public, Temp y `C:\inetpub` (y las carpetas que añadas) buscando `password=`, `passwd=`, `token=`, `api_key=`, `secret=`, `credentials=`, `authorization=` y claves privadas. Los valores se censuran **en memoria** |
| 3 | **Windows Credential Security** | LSA/PPL, WDigest, Credential Guard, NTLM y Kerberos, inicios en caché, autologon, Windows Hello, metadatos del Administrador de credenciales |
| 4 | **Authentication Analysis** | Eventos 4624/4625/4648/4672/4740 del log de seguridad — y 4768/4769/4771/4776 en un DC — con rango temporal a elegir |
| 5 | **Password Policy** | Longitud, complejidad, caducidad, historial, bloqueo y cifrado reversible frente a CIS / NIST 800-63B; cuentas locales |
| 6 | **Credential Exposure** | Simulador de canarios: planta credenciales ficticias en una carpeta de laboratorio, las localiza y demuestra que el escáner las detecta todas |
| 7 | **Security Configuration** | Defender, firewall, UAC, RDP/NLA, SMB1/firma, LLMNR, logging de PowerShell, servicios de riesgo, administradores, PATH escribible, rutas de servicio sin comillas |
| 8 | **Active Directory** *(nuevo)* | Política de dominio, grupos privilegiados, cuentas roasteables, delegación, krbtgt, LAPS, MAQ, `cpassword` de GPP, scripts de SYSVOL, endurecimiento del DC |

Cada hallazgo tiene **ID**, **severidad** (CRITICAL → INFO), **evidencia censurada**, **impacto**, **recomendación** y **referencia**. Una **nota global 0–100** resume la postura (fórmula en el [manual](docs/USER_MANUAL.md#how-the-score-works)). El catálogo completo, generado desde el código: [FINDINGS_CATALOG.md](docs/FINDINGS_CATALOG.md).

## Novedades de la 1.1

- **Módulo Active Directory** (44 checks) con recolector LDAP de solo lectura, validado contra el propio módulo `ActiveDirectory` de Microsoft en un controlador de dominio Windows Server 2019 real.
- **Detecciones Kerberos / NTLM** desde los logs del DC: ráfagas de Kerberoasting, exposición AS-REP, spraying de preautenticación y fallos de validación NTLM.
- **Mapa de exposición MITRE ATT&CK** en la GUI y en los informes HTML, JSON y Markdown.
- **Comparación con línea base** (`--compare`) para retests y seguimiento de la remediación.
- **Exportación a Markdown** y **modo demo** (`--demo`).
- **Consciente del DC**: se omiten los checks de cuentas locales (que tardan ~40 s en colgarse en un DC); una auditoría completa de un DC con 100 k cuentas tarda ~35 s.
- Corrección: CREDWATCH ya no marca sus propios informes exportados como secretos.

Consulta el [CHANGELOG](CHANGELOG.md).

## Inicio rápido

1. Descarga de la **[última release](https://github.com/D1se0/credwatch/releases/latest)**: `CREDWATCH.exe` (GUI), `CREDWATCH-cli.exe` (consola) o el zip portable.
2. Verifícalo:
   ```powershell
   Get-FileHash .\CREDWATCH.exe -Algorithm SHA256   # compara con SHA256SUMS.txt
   ```
3. Ejecútalo **como Administrador** para resultados completos (log de seguridad, exportación de política, exclusiones de Defender) y pulsa **Run full audit**.

Los ejecutables **aún no están firmados**: SmartScreen puede mostrar «editor desconocido»; continúa solo si el hash coincide. No hace falta Python ni instalador. Pruébalo sin riesgo antes: `CREDWATCH.exe --demo`.

## Línea de comandos

```powershell
CREDWATCH-cli.exe --cli --out informe.html                           # auditoría completa + informe HTML
CREDWATCH-cli.exe --cli --modules active_directory,password_policy   # solo lo que necesites
CREDWATCH-cli.exe --cli --paths "C:\Proyectos;D:\Share" --out secretos.md   # caza de secretos, salida Markdown
CREDWATCH-cli.exe --cli --out retest.html --compare base.json        # demuestra la corrección
CREDWATCH-cli.exe --cli --demo --out demo.html                       # datos ficticios, no audita nada
```

| Flag | Significado |
|---|---|
| `--cli` | Ejecución sin interfaz; imprime una línea por módulo + nota + resumen ATT&CK |
| `--modules a,b` | `system_info`, `credential_audit`, `windows_security`, `authentication_audit`, `password_policy`, `credential_exposure`, `security_config`, `active_directory` |
| `--out FICHERO` | Informe; formato por extensión: `.html` `.json` `.csv` `.md` |
| `--paths "A;B"` | Carpetas para la auditoría de credenciales |
| `--hours N` | Rango del log de autenticación (por defecto 168) |
| `--compare BASE.json` | Diff contra un informe JSON anterior |
| `--demo` | Usa la sesión ficticia ACME (GUI o CLI) |
| `--smoke N` / `--smoke-audit` | Autotests de la GUI |

Códigos de salida: `0` correcto · `1` error de auditoría/informe/línea base (mensaje por stderr) · `2` error de uso. Referencia completa en el [manual](docs/USER_MANUAL.md#command-line).

## Usarlo en un ejercicio

1. **Triaje** — auditoría completa elevada en un foothold o jump box; lee los *Top findings* y la tarjeta ATT&CK para acotar qué podría encadenar un atacante.
2. **Quick wins** — `credential_audit` + `active_directory` sacan en minutos cuentas roasteables, contraseñas de GPP, secretos en scripts y delegación.
3. **Detecta lo que provocaste** — `authentication_audit` en un DC enseña cómo se ve tu propio Kerberoasting o spraying desde el lado defensivo (debrief de purple team).
4. **Informe** — exporta Markdown directo a tu sección de hallazgos; cada elemento ya trae evidencia, impacto, recomendación y referencia.
5. **Retest** — vuelve a ejecutar con `--compare base.json` para demostrar qué se corrigió.

## Informes

| Formato | Para qué |
|---|---|
| **HTML** | Un único fichero autocontenido: resumen ejecutivo, gauge de nota, sistema, cada hallazgo abierto, acciones priorizadas, exposición ATT&CK y cambios frente a la línea base. Sin scripts, CSP estricta, apto para imprimir |
| **JSON** | Legible por máquinas (`schema_version`, hallazgos, datos estructurados, `mitre`, `comparison`) |
| **CSV** | Una fila por hallazgo; neutraliza la inyección de fórmulas |
| **Markdown** | Para pentesters: pégalo en un ticket, wiki o informe de auditoría |

Ejemplos (datos ficticios): [`docs/examples/`](docs/examples).

## Garantías (verificadas, no solo declaradas)

| Promesa | Cómo se verificó |
|---|---|
| **Solo lectura** | Una auditoría completa solo ejecutó `whoami`, `secedit /export`, `wevtutil qe` y PowerShell de lectura (15 scripts inspeccionados, 0 verbos que cambien estado). Registro y log de seguridad intactos. En un controlador de dominio el **USN del directorio no avanzó**: no se escribió ni un objeto de AD |
| **Sin conexión** | Un gate estático rompe el build si se importa alguna librería de red; **0 sockets TCP/UDP** abiertos por cualquiera de los ejecutables en 365 muestras de dos auditorías completas. En un equipo de dominio el módulo AD solo habla con *tu* controlador (LDAP/SMB) |
| **Sin secretos en reposo** | 3.000 secretos aleatorios: ninguno se filtró; 12 secretos falsos sembrados no aparecieron en ningún JSON/CSV/HTML/log. `[REDACTED:short\|medium\|long]` no conserva prefijo, sufijo ni hash. Un `cpassword` de GPP se censura al verlo y **jamás se descifra** |
| **Sin persistencia oculta** | Claves Run, tareas programadas, servicios, inicio, WMI y reglas de firewall idénticos antes y después |
| **Datos de AD validados** | Política, cuentas AS-REP/kerberoasteables, Domain Admins, MachineAccountQuota, edad de `krbtgt`, usuarios habilitados, Spooler, firma LDAP y GPP contrastados con el módulo AD de Microsoft |

## Validado en máquinas reales

| Entorno | Resultado |
|---|---|
| Windows 11 Pro 26H2 (grupo de trabajo) — elevado y usuario estándar, GUI en el escritorio real | 32/32 comprobaciones de release · auditoría completa ≈ 12 s |
| Controlador de dominio Windows Server 2019, 101.631 cuentas de AD, **sin Python instalado** | 30/30 comprobaciones, 12 validaciones cruzadas contra el módulo oficial de AD · módulo AD ≈ 12 s |
| Tests unitarios / componentes / gates de calidad | 175 OK, cobertura 95% |

Detalle y límites honestos (una sola build por familia de SO, sin firmar, bloqueos 4740 y spraying remoto verificados con eventos sintéticos…): [VALIDATION.md](docs/VALIDATION.md) · [REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md).

## Arquitectura

```mermaid
flowchart LR
  A["Recolectores<br/>registro · wevtutil · secedit<br/>PowerShell→JSON · ADSI/LDAP"] --> B["Censura<br/>al descubrir"]
  B --> C["Hallazgos tipados"]
  C --> D["Motor<br/>módulos aislados · 1 hilo de trabajo"]
  D --> E["Nota 0-100<br/>+ exposición ATT&CK"]
  E --> F["HTML · JSON · CSV · Markdown"]
  E --> G["GUI PySide6"]
```

Los módulos devuelven **datos, nunca texto**; la GUI, los informes y la nota consumen los mismos objetos `Finding` tipados. Un módulo que falle genera una entrada de error y la auditoría continúa. Más detalle: [TECHNICAL.md](docs/TECHNICAL.md).

## Compilar y probar desde el código

Windows 10/11 o Server 2019+, x64, **Python 3.12 de python.org** (el Python de la Microsoft Store redirige `%LOCALAPPDATA%` y distorsiona los tests basados en ficheros).

```powershell
python -m venv .venv ; .\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest                      # 175 tests
.\.venv\Scripts\python main.py --demo                 # GUI con datos ficticios
.\build\build_windows.ps1 -Python .\.venv\Scripts\python.exe   # tests + PyInstaller + smoke tests + zip portable + SHA256
```

## Roadmap

**Próximo:** auditoría de plantillas AD CS (ESC1–ESC8) · revisión de ACL (DCSync, AdminSDHolder, GPO) · exportación SARIF · binarios firmados · Windows 10 y más idiomas · generador de scripts de remediación.
**Lista de deseos:** modo multi-equipo sin agente por WinRM · API de plugins · reglas Sigma desde las detecciones · exportación compatible con BloodHound · checks WDAC/AppLocker/ASR/BitLocker · checks de Entra ID · líneas base programadas con alertas de deriva.

## Contribuir

Issues y pull requests bienvenidos: consulta [CONTRIBUTING.md](CONTRIBUTING.md). ¿Has encontrado una vulnerabilidad en CREDWATCH? Lee [SECURITY.md](SECURITY.md).

## Licencia y aviso

[MIT](LICENSE). CREDWATCH se ofrece para **evaluaciones de seguridad autorizadas, laboratorios y formación**. Tú eres responsable de tener permiso para auditar los sistemas donde lo ejecutes.
