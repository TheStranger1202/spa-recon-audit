# Manual de Usuario — `spa_recon.sh`

## 1. Propósito de la herramienta

`spa_recon.sh` es una utilidad de línea de comandos escrita en Bash diseñada para realizar **reconocimiento y auditoría estática/pasiva de aplicaciones web SPA** (*Single Page Applications*), como aplicaciones desarrolladas con Angular, React, Vue, Vite, Webpack, esbuild o Next.js.

Su objetivo es recolectar, organizar y verificar evidencia técnica de forma reproducible y tolerante a fallos parciales, sin enviar cargas de explotación ni realizar pruebas activas intrusivas.

---

## 2. Requisitos y entorno compatible

### Sistemas operativos y shell
* **Linux** y **macOS** (compatible con **Bash 3.2+**).

### Dependencias obligatorias
El script comprueba estas utilidades al arrancar:
* `curl`, `awk`, `sed`, `grep`, `find`, `xargs`, `sort`, `tr`, `head`, `tail`, `wc`, `cksum`, `cut`.

### Herramientas opcionales recomendadas
* **`python3`**: habilita el parseo estructurado de HTML (`HTMLParser`), el desempaquetado seguro de *Source Maps* (externos e *inline* en Base64) hacia `codigo_fuente/`, y un formateador de respaldo para JavaScript si `js-beautify` no está disponible.
* **`rg` (*ripgrep*)**: acelera las búsquedas por expresión regular sobre archivos JS y código reconstruido, limitando el ancho de líneas muy largas.
* **`js-beautify`**: formatea archivos JavaScript antes del análisis estático para facilitar la lectura de contexto.
* **`openssl`**: permite inspeccionar certificados TLS (`X.509`, fechas, emisor, huella SHA-256 y extensiones SAN) cuando no se usa *proxy*, y calcular *hashes* SHA-256 si no están disponibles `sha256sum` o `shasum`.

---

## 3. Instalación rápida

1. Guarda el script en tu equipo (por ejemplo, `spa_recon.sh`).
2. Otorga permisos de ejecución:

```bash
chmod +x spa_recon.sh
```

3. Consulta la ayuda integrada:

```bash
./spa_recon.sh -h
```

---

## 4. Sintaxis y opciones de ejecución

Puedes invocar la herramienta pasando la URL como argumento inicial o mediante `-u`:

```bash
./spa_recon.sh -u <URL_OBJETIVO> [opciones]
./spa_recon.sh <URL_OBJETIVO> [opciones]
```

### Tabla de opciones

| Flag | Argumento | Descripción | Valor por defecto |
|---|---|---|---|
| `-u` | `<url>` | URL de la aplicación SPA a auditar (`http://` o `https://`). Si omites el esquema, asume `https://`. | Requerido |
| `-H` | `<header>` | Añade una cabecera HTTP personalizada (repetible, por ejemplo `-H "Authorization: Bearer ..."`). | Ninguna |
| `-b` | `<cookie>` | Define una cadena de cookies (`"clave=valor; ..."`) o la ruta a un archivo *cookie-jar*. | Ninguna |
| `-x` | `<proxy>` | Envía el tráfico a través de un proxy HTTP/SOCKS (ej. `http://127.0.0.1:8080`). | Ninguno |
| `-k` | — | Permite certificados TLS autofirmados, vencidos o emitidos por una CA interna. | Desactivado |
| `-s` | `<regex>` | Expresión regular para incluir dominios/hosts adicionales dentro del alcance. | Solo host objetivo / efectivo |
| `-a` | — | Extrae también archivos de dependencias (`node_modules`) al desempaquetar *Source Maps*. | Desactivado |
| `-j` | `<num>` | Número de trabajadores concurrentes para descargas y formateo. | `6` |
| `-t` | `<seg>` | Tiempo máximo de transferencia por recurso (en segundos). | `45` |
| `-m` | `<num>` | Límite máximo de *lazy chunks* candidatos a sondear. | `300` |
| `-A` | `<ua>` | Define un *User-Agent* personalizado. | Chrome 131 (Windows) |
| `-o` | `<dir>` | Ruta personalizada para el directorio de salida. | `recon_<host>_<timestamp>` |
| `-v` | — | Muestra mensajes de depuración adicionales en consola. | Desactivado |
| `-h` | — | Muestra la ayuda y finaliza. | — |

---

## 5. Ejemplos prácticos de uso

### Auditoría básica de una aplicación web
```bash
./spa_recon.sh -u https://app.ejemplo.com
```

### Entorno corporativo interno con certificado de CA propia y concurrencia moderada
```bash
./spa_recon.sh -u https://herramienta.empresa.local/portal -k -j 3
```

### Sesión autenticada mediante cabecera o cookie, incluyendo subdominios autorizados
```bash
./spa_recon.sh -u https://panel.empresa.com \
  -H "Authorization: Bearer <TOKEN_DE_PRUEBA>" \
  -b "session_id=<VALOR>" \
  -s '.*\.empresa\.com$'
```

### Enrutamiento a través de proxy local para inspección pasiva
```bash
./spa_recon.sh -u https://staging.empresa.com -x http://127.0.0.1:8080 -k -v
```

---

## 6. Estructura de la carpeta de salida

Cada ejecución crea un directorio con los artefactos recolectados y sus bitácoras:

* `reporte_auditoria.md`: resumen ejecutivo, métricas de la corrida, tiempos por fase, archivos capturados y tabla consolidada de incidencias con sugerencias de diagnóstico.
* `evidencia_sha256.txt`: inventario de integridad con *hash* SHA-256, tamaño en bytes y ruta relativa de cada archivo generado (respalda la integridad de los archivos recolectados, no el no repudio legal por sí solo).
* `index.html` y `headers.txt`: documento inicial descargado y cabeceras HTTP completas recibidas (incluyendo saltos de redirección).
* `js/`: *scripts* y *chunks* JavaScript descargados y formateados para facilitar la inspección.
* `sourcemaps/`: archivos `.map` y contenidos Base64 *inline* (`*.inline.b64`) validados cuando el servidor expone *Source Maps*.
* `codigo_fuente/`: árbol reconstruido del código fuente original (excluyendo `node_modules` salvo que uses `-a`) cuando los *Source Maps* incluyen `sourcesContent`.
* `resultados/`: archivos de salida (`00_*` para cabeceras, TLS, HTML, SRI, *Source Maps*, dependencias y *robots/sitemap*; `01_*` a `08_*` para coincidencias de rutas, *endpoints*, control de acceso/auth, *storage/postMessage*, *sinks* DOM, patrones sensibles/entorno, dominios/IPs internas y *assets*/comentarios; además de archivos `extra_*` validados).
* `logs/`: bitácoras técnicas (`http_trace.tsv`, `diagnostics.tsv`, `phases.tsv`, `js_manifest.tsv`, `seen_urls.txt`, `errors.log` y `run_state.txt`).

---

## 7. Buenas prácticas de operación

* **Control de alcance:** verifica siempre el host objetivo y usa `-s` únicamente con dominios incluidos en tu autorización.
* **Manejo de credenciales:** evita usar tokens de alto privilegio de forma innecesaria y ten en cuenta que los argumentos pasados en la línea de comandos pueden quedar registrados en el historial del shell.
* **Respeto a la disponibilidad del servicio:** si observas respuestas `HTTP 429` o latencia alta, reduce `-j` (por ejemplo a `1` o `2`) y ajusta `-t`.
* **Diferencia entre hallazgos verificados y coincidencias por patrón:** los archivos descargados, *Source Maps* validados y cabeceras observadas reflejan respuestas reales obtenidas en la ejecución; en cambio, las búsquedas por expresión regular en `resultados/01_*` a `08_*` son coincidencias textuales heurísticas que requieren revisión manual de contexto para descartar falsos positivos o variables/cadenas inocuas.
* **Revisión de diagnósticos al final:** el script continúa ejecutando las fases restantes ante fallos parciales; al terminar, revisa la sección de diagnóstico en `reporte_auditoria.md` o `logs/diagnostics.tsv` para identificar qué falló y cómo corregirlo.