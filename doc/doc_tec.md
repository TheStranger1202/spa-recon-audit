# Documentación Técnica del Proyecto — `spa_recon.sh`

## 1. Arquitectura y filosofía de diseño

`spa_recon.sh` está organizado como una secuencia de **8 fases** controladas por `run_phase`, diseñado para recolectar evidencia estática y pasiva sobre aplicaciones SPA sin detener toda la ejecución ante fallos parciales.

### Decisiones clave de ingeniería
1. **Ejecución tolerante a fallos (*Continue-on-Error*):** el script evita `set -e` y `set -o pipefail` para que errores de red, *timeouts*, bloqueos HTTP en recursos concretos o fallos en una fase no impidan que las etapas posteriores continúen y generen el reporte final con el diagnóstico de incidencias.
2. **Aislamiento de escrituras concurrentes:** los trabajadores paralelos ejecutados con `xargs -P` escriben en archivos por PID dentro de `SPOOL_DIR` (`trace_$$.tsv`, `issues_$$.tsv`, `js_manifest_$$.tsv`, `sourcemaps_$$.tsv`), y `flush_spools` consolida esos datos al terminar cada fase y en los *traps* `INT`, `TERM` y `EXIT`.
3. **Resolución de URLs y validación anti-falsos positivos en recursos:** calcula *origin*, ruta base y `<base href>`, normaliza segmentos `.` y `..`, y aplica comprobaciones de estado HTTP, tipo de contenido y estructura para evitar marcar como *scripts* JS, *Source Maps* o archivos extra válidos lo que en realidad es un *fallback* HTML (`200 OK` devolviendo `index.html`) o una respuesta JSON de error.
4. **Trazabilidad e integridad:** cada petición queda registrada en `logs/http_trace.tsv`, cada incidencia en `logs/diagnostics.tsv` y el inventario de archivos generados se registra con *hashes* SHA-256 en `evidencia_sha256.txt`.

---

## 2. Flujo detallado por fases

### Preflight e inicialización
* Valida y normaliza `TARGET_URL` (añadiendo `https://` si falta esquema) y ajusta valores fuera de rango en `-j`, `-t` y `-m`.
* Comprueba las utilidades obligatorias y detecta herramientas opcionales (`python3`, `rg`, `js-beautify`, `node`, `openssl`).
* Crea el directorio de salida y un archivo temporal de configuración de `curl` (`chmod 600`) con *timeouts*, *retries*, *User-Agent*, *cookies*, *proxy* y cabeceras extra.

### Fase 1 — `FASE_1_TLS`: Inspección pasiva de TLS
* Si el objetivo utiliza `https://`, intenta obtener datos del certificado mediante `openssl s_client` y `openssl x509` (protocolo, cifrado, sujeto, emisor, fechas de validez, número de serie, huella SHA-256 y extensiones `subjectAltName`), con respaldo a la salida detallada de `curl` cuando no está disponible `openssl` o se emplea *proxy*.
* Registra advertencias si la URL inicial usa HTTP plano o si el certificado reporta vencimiento.

### Fase 2 — `FASE_2_ROOT`: Documento raíz, redirecciones, cabeceras, cookies y CORS
* Solicita la URL objetivo registrando código HTTP, *Content-Type*, bytes descargados, número de redirecciones y URL efectiva; ante ciertos fallos de transporte o framing HTTP/2, reintenta con `--http1.1`.
* Detecta redirecciones a otro dominio o hacia rutas típicas de autenticación/SSO.
* Documenta la cadena de redirecciones, la presencia o ausencia de 8 cabeceras de seguridad (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`), las banderas `HttpOnly`, `Secure` y `SameSite` en cabeceras `Set-Cookie`, y cabeceras de caché, CORS o exposición tecnológica.

### Fase 3 — `FASE_3_HTML`: Análisis de HTML, scripts *inline*, SRI y *Wave 1*
* Con `python3`, utiliza `html.parser` para extraer `<base href>`, `<meta>`, formularios, *iframes*/marcos, comentarios HTML, enlaces, `<script src>` y `<link rel="modulepreload">` / `as="script"`, separando *scripts inline* y bloques de estado (`__NEXT_DATA__`, `ng-state`, `__NUXT_DATA__`, JSON). Si no hay `python3`, usa un *parser* de respaldo en Bash/POSIX.
* Comprueba si los *scripts* fuera del alcance incluyen atributo `integrity` (`sha256-`/`sha384-`/`sha512-`).
* Descarga en paralelo los *scripts* dentro del alcance y ejecuta `probe_sourcemap` sobre cada *script* válido.

### Fase 4 — `FASE_4_CHUNKS`: Manifiestos, *Service Workers* y *lazy chunks*
* Consulta manifiestos habituales (`ngsw.json`, `asset-manifest.json`, `.vite/manifest.json`, `assets/.vite/manifest.json`) y extrae referencias a *scripts* listados en ellos.
* Busca llamadas a `serviceWorker.register(...)` en HTML y *scripts* descargados.
* Inspecciona los *scripts* descargados para localizar *chunks* adicionales mediante `import()` / `from` en módulos ESM, rutas de *chunks* (`chunk-...`, `_next/static/...`, `assets/`, `static/js/`, `chunks/`) y mapas de *hashes* habituales en *bundlers* tipo Webpack.
* Deduplica contra URLs ya consultadas, aplica el límite `-m` y descarga los *chunks* en paralelo.

### Fase 5 — `FASE_5_SRC`: Reconstrucción de código fuente desde *Source Maps*
* Busca *Source Maps* mediante cabecera HTTP `SourceMap`/`X-SourceMap`, directiva `sourceMappingURL` (incluyendo *Source Maps* *inline* en Base64) y sondeo por convención `.map` dentro del alcance.
* Cuando existen *Source Maps* y `python3` está disponible, procesa mapas estándar y con `sections`, limpia prefijos anti-XSSI (`)]}'`), cataloga paquetes de `node_modules` (y versiones en `package.json` si están presentes) y escribe los archivos con `sourcesContent` dentro de `codigo_fuente/`, aplicando saneamiento de rutas y comprobación de ruta base con `os.path.commonpath` para evitar *Path Traversal*.

### Fase 6 — `FASE_6_INTEL`: Formateo y extracción heurística por patrones
* Formatea los archivos `raw_*.js` descargados con `js-beautify` o el formateador de respaldo en `python3` (respetando cadenas entre comillas).
* Ejecuta búsquedas por expresión regular sobre los *scripts* formateados y el código fuente propio reconstruido (excluyendo `_vendor/` salvo que se indique `-a`), escribiendo las coincidencias en `resultados/01_*` a `08_*`.

### Fase 7 — `FASE_7_EXTRAS`: Archivos estándar y configuraciones *runtime*
* Verifica rutas como `robots.txt`, `sitemap.xml`, `.well-known/security.txt`, `.well-known/openid-configuration`, `.well-known/assetlinks.json`, `.well-known/apple-app-site-association`, manifiestos web, archivos JSON de configuración habituales y `swagger.json`/`openapi.json`.
* Descarta respuestas HTML o de error JSON y resume directivas/URLs de `robots.txt` y `sitemap.xml` en `00_rutas_robots_sitemap.txt`.

### Fase 8 — `FASE_8_REPORT`: Consolidación, diagnóstico e integridad
* Genera `reporte_auditoria.md` con métricas de la ejecución, estado y duración por fase, archivos capturados y agrupación de errores/advertencias junto con recomendaciones de solución.
* Calcula los *hashes* SHA-256 de los archivos generados en `evidencia_sha256.txt`.

---

## 3. Alcance real, precisión de hallazgos y limitaciones

* **Verificación de artefactos vs. coincidencias heurísticas:** la validación de existencia y formato de archivos descargados, cabeceras recibidas y *Source Maps* comprobados reduce falsos positivos de descarga o *soft-404*. Sin embargo, las reglas de búsqueda textual en `resultados/01_*` a `08_*` operan mediante expresiones regulares sobre código fuente o *bundles* y **pueden producir falsos positivos** (por ejemplo, nombres de variables genéricos, cadenas de ejemplo, URLs de documentación o usos legítimos de APIs del navegador como `localStorage`, `postMessage` o `innerHTML`). Todo hallazgo de seguridad debe validarse manualmente en su contexto real.
* **Reconocimiento estático, sin ejecución de navegador:** no ejecuta la aplicación en un *headless browser*, por lo que rutas o *chunks* construidos dinámicamente en tiempo de ejecución sin referencia estática detectable pueden no aparecer.
* **Límites de *no repudio* y cumplimiento:** `evidencia_sha256.txt` y las bitácoras locales aportan trazabilidad e integridad de los archivos recolectados, pero no sustituyen una autorización formal por escrito, firma digital/PKI o sellado de tiempo confiable si tu proceso exige *no repudio* formal.
* **Confidencialidad de la evidencia:** los archivos generados pueden contener información sensible, configuración interna, *tokens* o código de la aplicación evaluada; no publiques carpetas de resultados en repositorios públicos y protégelas según las políticas de tu organización.