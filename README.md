# `spa_recon.sh`

Utilidad en Bash para el **reconocimiento y auditoría estática/pasiva de aplicaciones web SPA** (*Single Page Applications*), diseñada para recolectar, verificar y consolidar evidencia de forma reproducible en auditorías autorizadas sin enviar cargas de explotación ni realizar pruebas activas intrusivas.

> **Aviso de uso autorizado:** utiliza esta herramienta únicamente sobre sistemas propios o con autorización previa, explícita y por escrito dentro del alcance acordado. Consulta [`AVISO_LEGAL.md`](AVISO_LEGAL.md) antes de ejecutarla.

---

## Características principales

* **Ejecución tolerante a fallos (*Continue-on-Error*):** continúa ejecutando las fases disponibles ante errores de red, *timeouts*, bloqueos puntuales o fallos parciales, consolidando incidencias y sugerencias de diagnóstico al final.
* **Resolución de URLs y control de alcance:** calcula *origin*, ruta base y `<base href>`, respeta el alcance por *host* (ampliable con `-s`) y detecta redirecciones hacia otros dominios o rutas típicas de autenticación/SSO.
* **Validación anti-*soft-404* en recursos:** filtra respuestas *fallback* HTML (`200 OK` devolviendo `index.html`) o errores en JSON al validar *scripts* JS, *Source Maps* y archivos estándar.
* **Descubrimiento de *chunks*, manifiestos y *Service Workers*:** extrae *scripts* iniciales, *modulepreload*, manifiestos habituales (`ngsw.json`, `asset-manifest.json`, `.vite/manifest.json`), registros de *Service Workers* y *lazy chunks* en patrones habituales de *bundlers* (Webpack, Vite, Rollup, esbuild, Next.js).
* **Reconstrucción de código fuente desde *Source Maps*:** cuando el objetivo expone *Source Maps* (externos o *inline* en Base64) con `sourcesContent`, reconstruye el árbol de archivos fuente en `codigo_fuente/` con saneamiento de rutas y control contra *Path Traversal* (separando `node_modules` salvo con `-a`).
* **Extracción heurística estática e integridad:** genera salidas clasificadas en `resultados/`, bitácoras en `logs/`, un resumen en `reporte_auditoria.md` y *hashes* SHA-256 en `evidencia_sha256.txt`.

---

## Requisitos e inicio rápido

* **Entorno:** Linux o macOS con **Bash 3.2+** y utilidades estándar (`curl`, `awk`, `sed`, `grep`, `find`, `xargs`, `sort`, `tr`, `head`, `tail`, `wc`, `cksum`, `cut`).
* **Opcionales recomendadas:** `python3` (parseo HTML, desempaquetado de *Source Maps* y formateador de respaldo), `rg` (*ripgrep*), `js-beautify` y `openssl`.

```bash
git clone <URL_DEL_REPOSITORIO>
cd <CARPETA_DEL_REPOSITORIO>
chmod +x spa_recon.sh
./spa_recon.sh -u https://app.ejemplo.local
```

---

## Estructura de la salida

Cada ejecución crea un directorio `recon_<host>_<timestamp>/` (o la ruta indicada en `-o`) con:

* `reporte_auditoria.md` — Resumen ejecutivo, estado y tiempos por fase, archivos capturados y diagnóstico consolidado.
* `evidencia_sha256.txt` — Inventario de *hashes* SHA-256 y tamaños de los artefactos generados (respalda integridad de archivos, no *no repudio* legal por sí solo).
* `index.html` y `headers.txt` — Documento inicial y cabeceras HTTP completas recibidas.
* `js/` — *Scripts* y *chunks* JavaScript descargados y formateados.
* `sourcemaps/` — *Source Maps* (`.map` y `*.inline.b64`) validados.
* `codigo_fuente/` — Código fuente reconstruido cuando existen *Source Maps* con `sourcesContent`.
* `resultados/` — Evidencia de TLS, cabeceras/cookies/CORS, superficie HTML, SRI, dependencias, archivos extra (`extra_*`) y coincidencias heurísticas (`01_*` a `08_*`).
* `logs/` — Trazas HTTP (`http_trace.tsv`), diagnósticos (`diagnostics.tsv`), tiempos por fase (`phases.tsv`) y estado de ejecución.

---

## Alcance y precauciones

* **Coincidencias heurísticas vs. hechos verificados:** los archivos descargados, cabeceras recibidas y *Source Maps* validados reflejan respuestas observadas; las búsquedas por expresión regular en `resultados/01_*` a `08_*` son coincidencias textuales heurísticas que pueden incluir falsos positivos o cadenas inocuas y requieren revisión de contexto.
* **Reconocimiento estático:** no ejecuta la aplicación en un navegador (*headless browser*) ni realiza pruebas intrusivas.
* **Datos sensibles:** evita subir carpetas de resultados (`recon_*/`) a repositorios públicos; pueden contener información interna, *tokens* o código de terceros.

---

## Documentación del repositorio

* [Manual de Usuario](MANUAL_USUARIO.md) — Opciones CLI, escenarios de uso, estructura de salida y buenas prácticas.
* [Documentación Técnica del Proyecto](DOCUMENTACION_PROYECTO.md) — Arquitectura por fases, decisiones de diseño, validaciones y limitaciones técnicas.
* [Aviso Legal y de Uso Autorizado](AVISO_LEGAL.md) — Condiciones de uso permitido, responsabilidad del operador y tratamiento de datos.