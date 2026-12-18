# Análisis Estático, OSINT y Evasión Web de URL Maliciosa (`gdriveuilm[.]mnixzbh[.]shop`)

## Resumen Ejecutivo
Investigación pasiva (OSINT) y reconocimiento controlado sobre un dominio sospechoso que suplanta una referencia a Google Drive (`gdriveuilm`). El objetivo fue documentar su infraestructura, técnicas de evasión HTTP y reputación en motores de seguridad, utilizando máquinas virtuales aisladas en VMware Workstation (Kali Linux y Windows 11).

* **Fecha del análisis:** 17 de diciembre de 2026
* **Veredicto:** Malicioso / Campaña evasive temporal (`1/93` en VirusTotal, bloqueado por Kaspersky Free)
* **Entorno de laboratorio:** VMware Workstation (Kali Linux en NAT para recon / Windows 11 para validación visual)

---

## Indicadores de Compromiso (IoCs)

> **Nota de seguridad:** Los indicadores están desarmados (*defanged*) para prevenir accesos accidentales.

| Tipo | Indicador | Observación |
| :--- | :--- | :--- |
| **URL** | `hxxps://gdriveuilm[.]mnixzbh[.]shop/` | Subdominio que imita "gdrive" |
| **Dominio** | `mnixzbh[.]shop` | Dominio recién registrado (< 1 mes) |
| **IP (Proxy)** | `172[.]67[.]151[.]217` | Nodo de Cloudflare (AS13335) |
| **IP (Proxy)** | `104[.]21[.]1[.]16` | Nodo de Cloudflare (AS13335) |
| **IP (Proxy)** | `188[.]114[.]97[.]3` | Nodo de Cloudflare observado en `urlscan.io` |

---

## Metodología y Hallazgos Técnicos

### 1. Inteligencia de Fuentes Abiertas (OSINT)
* **VirusTotal:**
  * Detección **`1/93`**: marcado como **Malware** por **VIPRE**.
  * Categorizado como `new_domain_1m` (**BitDefender**) y `newly registered websites` (**Forcepoint ThreatSeeker**).
  * Primera sumisión registrada: `2026-12-17 22:27:56 UTC`.
* **urlscan.io:**
  * Confirmó proxy detrás de **Cloudflare, Inc. (AS13335)** y certificado TLS recién emitido por **`YE1` el 8 de diciembre de 2026**.
  * Primer escaneo público del dominio, sin clasificación previa en listas masivas.
* **Detección en tiempo real (Kaspersky Free):**
  * Bloqueó la navegación directamente antes de cargar la página, clasificándola como **sitio web malicioso** orientado a infectar o dañar el equipo.

### 2. Evasión HTTP y Análisis de Cabeceras (`curl`)
* **Petición `HEAD` (`curl -I -L`):** Devolvió **`HTTP/2 204 No Content`** con `cf-cache-status: DYNAMIC`.
* **Petición `GET` simulando Chrome en Windows:** Devolvió **`HTTP/2 404`** con `content-type: text/html; charset=UTF-8`, pero **sin cuerpo HTML** (`tail -n +20` vacío). El encabezado `server-timing: cfEdge;dur=40, cfOrigin;dur=420` confirmó que la petición sí llegó al servidor de origen.
* **Conclusión de comportamiento:** El servidor aplica filtrado por ruta/parámetros (tipo `?id=...` o `/file/...`) generados desde una página puente o campaña previa; al consultar la raíz `/` sin dichos parámetros, responde vacío para evadir bots y analistas.

### 3. Enumeración de Directorios (`ffuf`)
* **`robots.txt` (`HTTP/2 200`, 26 bytes):** Contiene `User-agent: *` y `Disallow: /` para bloquear la indexación en buscadores.
* **Carpetas confirmadas (`HTTP/2 301`):** `/assets/`, `/library/` y `/tags/`.
* **Rutas filtradas por WAF (`HTTP/2 403`):** `cmd`, `phpMyAdmin`, `shell` y `xmlrpc.php` bloqueadas por Cloudflare (`Size: 460`, ~180 ms). `server-status` (`Size: 3008`) llegó al servidor de origen pero denegó acceso.
* **Enumeración dentro de `/assets/` (36,912 pruebas con extensiones):** Únicamente se descubrió la subcarpeta `/assets/icons/` (`301` -> `403 Forbidden`) con cabecera **`last-modified: Sat, 07 Nov 2026 04:41:14 GMT`**, lo que sugiere reutilización de una plantilla o servidor montado un mes antes de registrar el dominio.

### 4. Validación en Navegadores (Kali Linux y Windows 11)
* Se realizó la prueba visual directa en **Firefox (Kali Linux)** y en una VM limpia de **Windows 11** aislada en VMware.
* En ambos entornos la URL raíz no mostró contenido ni disparó descargas, confirmando la dependencia de parámetros externos de campaña o la desactivación temporal de la carga útil.

---

## Estructura del Repositorio
* `README.md` — Informe técnico completo del análisis.
* `evidencia/` — Salidas en texto plano de `curl` (`prueba_chrome.txt`, cabeceras HTTP).
* `capturas/` — Evidencias visuales de terminal, `ffuf`, VirusTotal, `urlscan.io` y Kaspersky Free.

---

## Recomendación Defensiva
Bloquear el dominio `mnixzbh[.]shop` y sus subdominios en DNS/firewall corporativo, y evitar interactuar con enlaces acortados o de dominios `.shop` recién registrados que suplanten servicios de almacenamiento en la nube.
