#!/usr/bin/env bash
# ==============================================================================
# spa_recon.sh v3.0 — Reconocimiento Pasivo Profundo y Auditoría de SPAs
# Arquitectura resiliente (Continue-on-Error), extracción segura de código fuente
# desde Source Maps, análisis de TLS/cabeceras/manifiestos y diagnóstico guiado.
# Compatible con Linux y macOS (Bash 3.2+). Uso exclusivo en auditorías autorizadas.
# ==============================================================================

# Solo activamos -u (variables no definidas); NO usamos -e ni pipefail para
# garantizar que ningún fallo parcial ni SIGPIPE detenga las demás fases.
set -u

readonly VERSION="3.0.0"
readonly START_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
readonly START_EPOCH="$(date +%s)"

# --- Configuración por defecto ---
TARGET_URL=""
MAX_JOBS=6
REQ_TIMEOUT=45
CONNECT_TIMEOUT=8
MAX_CHUNKS=300
INSECURE_TLS=0
EXTRACT_VENDOR=0
VERBOSE=0
PROXY_URL=""
COOKIE_DATA=""
SCOPE_REGEX=""
OUT_DIR=""
USER_AGENT="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
CUSTOM_HEADERS=()

RUN_STATUS="EN_PROGRESO"
TMP_DIR=""
SPOOL_DIR=""
CURL_CFG=""
REPORT_DONE=0

# Estado compartido entre fases (con valores seguros por defecto si una fase falla)
TARGET_HOST=""
EFFECTIVE_URL=""
EFFECTIVE_HOST=""
ORIGIN=""
BASE_DIR=""
IDX_CODE="000"

# --- Colores en terminal interactiva ---
if [ -t 1 ] || [ -t 2 ]; then
    C_RST=$'\033[0m'; C_BLU=$'\033[1;34m'; C_GRN=$'\033[1;32m'
    C_YLW=$'\033[1;33m'; C_RED=$'\033[1;31m'; C_CYN=$'\033[1;36m'
else
    C_RST=""; C_BLU=""; C_GRN=""; C_YLW=""; C_RED=""; C_CYN=""
fi

usage() {
    cat <<EOF
Uso:
  $0 -u <URL_OBJETIVO> [opciones]
  $0 <URL_OBJETIVO> [opciones]

Opciones de reconocimiento pasivo:
  -u <url>      URL objetivo (ej. https://portal.empresa.com/app)
  -H <header>   Cabecera HTTP extra (repetible, ej. -H "Authorization: Bearer xxx")
  -b <cookie>   String de cookies ("sid=abc; rol=1") o ruta a archivo cookie-jar
  -x <proxy>    Proxy HTTP/SOCKS (ej. http://127.0.0.1:8080)
  -k            Permitir certificados TLS autofirmados o de CA interna corporativa
  -s <regex>    Regex de hosts adicionales en alcance (ej. '.*\.empresa\.com$')
  -a            Extraer también código de librerías (node_modules) desde Source Maps
  -j <num>      Trabajadores concurrentes (por defecto: $MAX_JOBS)
  -t <seg>      Timeout máximo de transferencia por recurso (por defecto: ${REQ_TIMEOUT}s)
  -m <num>      Límite máximo de lazy chunks a descargar (por defecto: $MAX_CHUNKS)
  -A <ua>       User-Agent personalizado
  -o <dir>      Directorio de salida personalizado
  -v            Modo detallado (muestra descartes y trazas internas)
  -h            Mostrar esta ayuda
EOF
}

# --- Logging y registro estructurado de incidentes (sin condiciones de carrera) ---
log_info()  { printf '%s[*]%s %s\n' "$C_BLU" "$C_RST" "$1" >&2; }
log_ok()    { printf '%s[+]%s %s\n' "$C_GRN" "$C_RST" "$1" >&2; }
log_phase() { printf '\n%s=== [%s] %s ===%s\n' "$C_CYN" "$1" "$2" "$C_RST" >&2; }
log_debug() { [ "${VERBOSE:-0}" -eq 1 ] && printf '    [debug] %s\n' "$1" >&2 || true; }

# record_issue <SEVERIDAD:ERROR|WARN> <CODIGO> <FASE> <RECURSO> <DETALLE> <SOLUCION>
record_issue() {
    local sev="$1" code="$2" phase="$3" res="$4" detail="$5" fix="$6"
    local ts
    ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
    res=$(printf '%s' "$res" | tr '\t\r\n' '   ')
    detail=$(printf '%s' "$detail" | tr '\t\r\n' '   ')
    fix=$(printf '%s' "$fix" | tr '\t\r\n' '   ')

    if [ "$sev" = "ERROR" ]; then
        printf '%s[ERROR:%s/%s]%s %s -> %s\n' "$C_RED" "$phase" "$code" "$C_RST" "$detail" "$res" >&2
    else
        printf '%s[WARN:%s/%s]%s %s -> %s\n' "$C_YLW" "$phase" "$code" "$C_RST" "$detail" "$res" >&2
    fi

    if [ -n "${SPOOL_DIR:-}" ] && [ -d "${SPOOL_DIR:-}" ]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$ts" "$sev" "$code" "$phase" "$res" "$detail" "$fix" >> "$SPOOL_DIR/issues_$$.tsv" 2>/dev/null || true
    fi
}

record_trace() {
    local phase="$1" code="$2" rc="$3" ctype="$4" bytes="$5" verdict="$6" req_url="$7" eff_url="$8"
    if [ -n "${SPOOL_DIR:-}" ] && [ -d "${SPOOL_DIR:-}" ]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
            "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" "$phase" "$code" "$rc" "${ctype:--}" "${bytes:-0}" "$verdict" "$req_url" "$eff_url" \
            >> "$SPOOL_DIR/trace_$$.tsv" 2>/dev/null || true
    fi
}

flush_spools() {
    [ -n "${SPOOL_DIR:-}" ] && [ -d "${SPOOL_DIR:-}" ] || return 0
    local f
    for f in "$SPOOL_DIR"/trace_*.tsv; do
        [ -e "$f" ] || continue
        cat "$f" >> "$OUT_DIR/logs/http_trace.tsv" 2>/dev/null || true
        rm -f "$f"
    done
    for f in "$SPOOL_DIR"/issues_*.tsv; do
        [ -e "$f" ] || continue
        cat "$f" >> "$OUT_DIR/logs/diagnostics.tsv" 2>/dev/null || true
        cat "$f" >> "$OUT_DIR/logs/errors.log" 2>/dev/null || true
        rm -f "$f"
    done
    for f in "$SPOOL_DIR"/js_manifest_*.tsv; do
        [ -e "$f" ] || continue
        cat "$f" >> "$OUT_DIR/logs/js_manifest.tsv" 2>/dev/null || true
        rm -f "$f"
    done
    for f in "$SPOOL_DIR"/sourcemaps_*.tsv; do
        [ -e "$f" ] || continue
        cat "$f" >> "$OUT_DIR/resultados/00_sourcemaps_expuestos.txt" 2>/dev/null || true
        rm -f "$f"
    done
}

# --- Manejo limpio de interrupción manual y cierre garantizado ---
on_int_trap() {
    RUN_STATUS="INTERRUMPIDO_POR_USUARIO"
    printf '\n' >&2
    record_issue "WARN" "USER_INTERRUPT" "SISTEMA" "$TARGET_URL" \
        "Ejecución detenida manualmente (SIGINT/SIGTERM); consolidando evidencia parcial." \
        "Deja finalizar todas las fases o reduce -m / -t si la red es muy lenta."
    flush_spools
    if [ "$REPORT_DONE" -eq 0 ] && [ -n "${OUT_DIR:-}" ] && [ -d "${OUT_DIR:-}/resultados" ]; then
        phase_report_and_hashes || true
    fi
    exit 130
}

on_exit_trap() {
    local rc=$?
    flush_spools
    if [ "$RUN_STATUS" = "EN_PROGRESO" ]; then
        RUN_STATUS="COMPLETADO"
    fi
    if [ -n "${OUT_DIR:-}" ] && [ -d "${OUT_DIR:-}/logs" ]; then
        printf 'estado_final=%s\ncodigo_salida=%s\nfin_utc=%s\n' \
            "$RUN_STATUS" "$rc" "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" >> "$OUT_DIR/logs/run_state.txt" 2>/dev/null || true
    fi
    if [ -n "${TMP_DIR:-}" ] && [ -d "${TMP_DIR:-}" ]; then
        rm -rf "$TMP_DIR" 2>/dev/null || true
    fi
}

trap 'on_int_trap' INT TERM
trap 'on_exit_trap' EXIT

# --- Parseo tolerante de argumentos ---
if [ $# -gt 0 ] && [[ "${1:-}" != -* ]]; then
    TARGET_URL="$1"
    shift
fi

while getopts ":u:H:b:x:s:j:t:m:A:o:kavh" opt; do
    case "$opt" in
        u) TARGET_URL="$OPTARG" ;;
        H) CUSTOM_HEADERS+=("$OPTARG") ;;
        b) COOKIE_DATA="$OPTARG" ;;
        x) PROXY_URL="$OPTARG" ;;
        s) SCOPE_REGEX="$OPTARG" ;;
        j) MAX_JOBS="$OPTARG" ;;
        t) REQ_TIMEOUT="$OPTARG" ;;
        m) MAX_CHUNKS="$OPTARG" ;;
        A) USER_AGENT="$OPTARG" ;;
        o) OUT_DIR="$OPTARG" ;;
        k) INSECURE_TLS=1 ;;
        a) EXTRACT_VENDOR=1 ;;
        v) VERBOSE=1 ;;
        h) usage; exit 0 ;;
        :) printf 'Error: La opción -%s requiere un argumento.\n' "$OPTARG" >&2; usage; exit 2 ;;
        \?) printf 'Error: Opción desconocida -%s.\n' "$OPTARG" >&2; usage; exit 2 ;;
    esac
done

if [ -z "$TARGET_URL" ]; then
    printf 'Error: Debes proporcionar una URL objetivo.\n\n' >&2
    usage
    exit 2
fi

AUTO_HTTPS_NOTE=0
if ! [[ "$TARGET_URL" =~ ^https?:// ]]; then
    TARGET_URL="https://$TARGET_URL"
    AUTO_HTTPS_NOTE=1
fi

if ! [[ "$TARGET_URL" =~ ^https?://[^/[:space:]]+ ]]; then
    printf 'Error: Formato de URL inválido (%s).\n' "$TARGET_URL" >&2
    exit 2
fi

# Autocorrección de parámetros numéricos para no abortar innecesariamente
if ! [[ "$MAX_JOBS" =~ ^[0-9]+$ ]] || [ "$MAX_JOBS" -lt 1 ]; then MAX_JOBS=6; fi
if ! [[ "$REQ_TIMEOUT" =~ ^[0-9]+$ ]] || [ "$REQ_TIMEOUT" -lt 5 ]; then REQ_TIMEOUT=45; fi
if ! [[ "$MAX_CHUNKS" =~ ^[0-9]+$ ]] || [ "$MAX_CHUNKS" -lt 1 ]; then MAX_CHUNKS=300; fi

# --- Verificación de herramientas del sistema ---
REQUIRED_CMDS=(curl awk sed grep find xargs sort tr head tail wc cksum cut)
for cmd in "${REQUIRED_CMDS[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        printf 'Error crítico de entorno: Falta el comando base "%s" en PATH.\n' "$cmd" >&2
        exit 127
    fi
done

HAS_RG=0;       command -v rg >/dev/null 2>&1 && HAS_RG=1
HAS_BEAUTIFY=0; command -v js-beautify >/dev/null 2>&1 && HAS_BEAUTIFY=1
HAS_PYTHON3=0;  command -v python3 >/dev/null 2>&1 && HAS_PYTHON3=1
HAS_NODE=0;     command -v node >/dev/null 2>&1 && HAS_NODE=1
HAS_OPENSSL=0;  command -v openssl >/dev/null 2>&1 && HAS_OPENSSL=1

# --- Inicialización de directorios y bitácoras ---
CLEAN_TARGET="${TARGET_URL%/}"
SAFE_SLUG=$(printf '%s' "$CLEAN_TARGET" | sed -E 's~^https?://~~; s~[^a-zA-Z0-9._-]~_~g' | cut -c1-80)
if [ -z "$OUT_DIR" ]; then
    OUT_DIR="recon_${SAFE_SLUG}_$(date -u +%Y%m%d_%H%M%S)"
fi

if ! mkdir -p "$OUT_DIR/js" "$OUT_DIR/sourcemaps" "$OUT_DIR/codigo_fuente" "$OUT_DIR/resultados" "$OUT_DIR/logs"; then
    printf 'Error crítico: No se pudo crear el directorio de salida "%s" (verifica permisos de disco).\n' "$OUT_DIR" >&2
    exit 1
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/spa_recon.XXXXXX")
SPOOL_DIR="$TMP_DIR/spool"
mkdir -p "$SPOOL_DIR"
CURL_CFG="$TMP_DIR/curl.cfg"

printf 'timestamp_utc\tfase\thttp_code\tcurl_rc\tcontent_type\tbytes\tveredicto\turl_solicitada\turl_efectiva\n' \
    > "$OUT_DIR/logs/http_trace.tsv"
printf 'timestamp_utc\tseveridad\tcodigo\tfase\trecurso\tdetalle\tsolucion_recomendada\n' \
    > "$OUT_DIR/logs/diagnostics.tsv"
printf 'fase_id\tdescripcion\testado\tduracion_seg\n' \
    > "$OUT_DIR/logs/phases.tsv"

: > "$OUT_DIR/logs/errors.log"
: > "$OUT_DIR/logs/js_manifest.tsv"
: > "$OUT_DIR/logs/seen_urls.txt"
: > "$OUT_DIR/resultados/00_sourcemaps_expuestos.txt"

{
    printf 'version_script=%s\n' "$VERSION"
    printf 'inicio_utc=%s\n' "$START_UTC"
    printf 'objetivo_inicial=%s\n' "$TARGET_URL"
    printf 'concurrencia=%s\n' "$MAX_JOBS"
    printf 'timeout_seg=%s\n' "$REQ_TIMEOUT"
    printf 'tls_inseguro=%s\n' "$INSECURE_TLS"
    printf 'extraer_node_modules=%s\n' "$EXTRACT_VENDOR"
    printf 'proxy=%s\n' "${PROXY_URL:-ninguno}"
    printf 'ripgrep=%s\njs_beautify=%s\npython3=%s\nnode=%s\nopenssl=%s\n' \
        "$HAS_RG" "$HAS_BEAUTIFY" "$HAS_PYTHON3" "$HAS_NODE" "$HAS_OPENSSL"
} > "$OUT_DIR/logs/run_state.txt"

[ "$AUTO_HTTPS_NOTE" -eq 1 ] && record_issue "WARN" "URL_AUTO_HTTPS" "PREFLIGHT" "$TARGET_URL" \
    "La URL no incluía esquema; se asumió https:// automáticamente." \
    "Especifica http:// o https:// explícitamente con -u."

if [ -n "$COOKIE_DATA" ] && [[ "$COOKIE_DATA" != *=* ]] && [ ! -f "$COOKIE_DATA" ]; then
    record_issue "WARN" "COOKIE_FILE_MISSING" "PREFLIGHT" "$COOKIE_DATA" \
        "El argumento de -b no contiene '=' ni corresponde a un archivo existente en disco." \
        "Verifica la ruta del archivo cookie-jar o pasa pares clave=valor ('sid=123; rol=admin')."
fi

if [ "$HAS_PYTHON3" -eq 0 ] && [ "$HAS_NODE" -eq 0 ]; then
    record_issue "WARN" "NO_SCRIPT_RUNTIME" "PREFLIGHT" "python3/node" \
        "Ni python3 ni node están instalados; si se hallan Source Maps se guardarán pero no podrán desempaquetarse a código fuente." \
        "Instala python3 en el equipo auditor para habilitar el desempaquetado automático de Source Maps."
fi

# --- Archivo protegido curl -K (oculta credenciales de ps aux) ---
curl_cfg_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

touch "$CURL_CFG"
chmod 600 "$CURL_CFG"
{
    printf 'silent\n'
    printf 'show-error\n'
    printf 'location\n'
    printf 'globoff\n'
    printf 'max-redirs = 6\n'
    printf 'connect-timeout = %s\n' "$CONNECT_TIMEOUT"
    printf 'max-time = %s\n' "$REQ_TIMEOUT"
    printf 'speed-time = 15\n'
    printf 'speed-limit = 512\n'
    printf 'retry = 2\n'
    printf 'retry-delay = 1\n'
    printf 'user-agent = "%s"\n' "$(curl_cfg_escape "$USER_AGENT")"
    if curl --help 2>&1 | grep -q -- '--compressed'; then
        printf 'compressed\n'
    fi
    if [ "$INSECURE_TLS" -eq 1 ]; then
        printf 'insecure\n'
    fi
    if [ -n "$PROXY_URL" ]; then
        printf 'proxy = "%s"\n' "$(curl_cfg_escape "$PROXY_URL")"
    fi
    if [ -n "$COOKIE_DATA" ]; then
        printf 'cookie = "%s"\n' "$(curl_cfg_escape "$COOKIE_DATA")"
    fi
    if [ "${#CUSTOM_HEADERS[@]}" -gt 0 ]; then
        for hdr in "${CUSTOM_HEADERS[@]}"; do
            printf 'header = "%s"\n' "$(curl_cfg_escape "$hdr")"
        done
    fi
} >> "$CURL_CFG"

# --- Motor de diagnóstico HTTP / Red y Resolución RFC 3986 ---
curl_exit_diagnosis() {
    case "$1" in
        3)  printf 'CURL_BAD_URL|URL malformada o con caracteres no válidos|Revisa la URL base o posibles rutas dinámicas mal codificadas.' ;;
        5)  printf 'CURL_PROXY_DNS|No se pudo resolver el host del proxy (-x)|Verifica la dirección/puerto del proxy o quita -x si no está activo.' ;;
        6)  printf 'CURL_DNS_FAIL|Fallo DNS: el dominio no resuelve|Conéctate a la VPN corporativa o verifica /etc/hosts y servidores DNS internos.' ;;
        7)  printf 'CURL_CONN_REFUSED|Conexión TCP rechazada por servidor o firewall|Confirma que el puerto esté abierto, el proxy sea accesible y tu IP esté autorizada.' ;;
        16|92) printf 'CURL_HTTP2_ERR|Error en framing de stream HTTP/2|El servidor/WAF cerró HTTP/2; verifica balanceadores intermedios.' ;;
        28) printf 'CURL_TIMEOUT|Tiempo de espera agotado (conexión >%ss o transferencia estancada)|Aumenta el timeout con -t 90 y reduce la concurrencia con -j 2.' "$CONNECT_TIMEOUT" ;;
        35) printf 'CURL_TLS_HANDSHAKE|Fallo en handshake SSL/TLS (protocolo, SNI o cipher)|Verifica soporte TLS del servidor o enruta por un proxy actualizado (-x).' ;;
        47) printf 'CURL_REDIRECT_LOOP|Exceso o bucle de redirecciones HTTP (>6 saltos)|La app probablemente exige cookies de sesión SSO previas; pásalas con -b.' ;;
        51|60) printf 'CURL_TLS_CERT|Certificado TLS autofirmado, expirado o de CA corporativa interna|Agrega el flag -k para permitir certificados internos o instala la CA raíz de la empresa.' ;;
        52) printf 'CURL_EMPTY_REPLY|El servidor cerró el socket sin enviar respuesta HTTP|Posible bloqueo silencioso de IPS/WAF; reduce concurrencia (-j 2) o ajusta User-Agent (-A).' ;;
        56) printf 'CURL_RECV_RESET|Conexión reseteada (TCP RST) durante la recepción de datos|Posible inspección de firewall o caída de proxy; reintenta con -j 2 y mayor -t.' ;;
        *)  printf 'CURL_ERR_%s|Error de transporte en curl (código %s)|Consulta conectividad de red, VPN y logs/http_trace.tsv.' "$1" "$1" ;;
    esac
}

# http_fetch <fase> <url> <archivo_body> <archivo_headers>
# Imprime en stdout: http_code|content_type|size_bytes|num_redirects|curl_rc|effective_url
http_fetch() {
    local phase="$1" url="$2" body_out="$3" hdr_out="$4"
    local err_tmp="${body_out}.err"
    local rc=0
    local meta=""

    meta=$(curl -K "$CURL_CFG" -D "$hdr_out" -o "$body_out" \
        -w '%{http_code}|%{content_type}|%{size_download}|%{num_redirects}|%{url_effective}' \
        -- "$url" 2>"$err_tmp") || rc=$?

    # Auto-recuperación transparente ante fallos HTTP/2 comunes en balanceadores corporativos
    if [ "$rc" -eq 16 ] || [ "$rc" -eq 92 ] || [ "$rc" -eq 52 ] || [ "$rc" -eq 56 ]; then
        local retry_rc=0 retry_meta=""
        retry_meta=$(curl -K "$CURL_CFG" --http1.1 -D "$hdr_out" -o "$body_out" \
            -w '%{http_code}|%{content_type}|%{size_download}|%{num_redirects}|%{url_effective}' \
            -- "$url" 2>"$err_tmp") || retry_rc=$?
        if [ "$retry_rc" -eq 0 ]; then
            rc=0
            meta="$retry_meta"
            log_debug "[$phase] Auto-recuperado vía HTTP/1.1 en $url"
        fi
    fi

    local http_code="000" ctype="-" dl_bytes="0" num_redirs="0" eff_url="$url"
    if [ -n "$meta" ]; then
        IFS='|' read -r http_code ctype dl_bytes num_redirs eff_url <<< "$meta"
    fi
    ctype=$(printf '%s' "${ctype:--}" | tr -d '\r' | cut -d';' -f1 | tr '[:upper:]' '[:lower:]')
    [ -z "$ctype" ] && ctype="-"
    eff_url=$(printf '%s' "${eff_url:-$url}" | tr -d '\r')
    [ -z "$eff_url" ] && eff_url="$url"

    if [ "$rc" -ne 0 ]; then
        local diag d_code d_msg d_fix err_raw
        diag=$(curl_exit_diagnosis "$rc")
        IFS='|' read -r d_code d_msg d_fix <<< "$diag"
        err_raw=$(tr '\r\n' '  ' < "$err_tmp" 2>/dev/null | cut -c1-160 || true)
        record_issue "ERROR" "$d_code" "$phase" "$url" "${d_msg}${err_raw:+ [$err_raw]}" "$d_fix"
        record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "$d_code" "$url" "$eff_url"
    elif [ "$http_code" = "401" ]; then
        record_issue "WARN" "HTTP_401_UNAUTH" "$phase" "$url" \
            "No autenticado (HTTP 401)" \
            "Pasa un token o cookie de sesión vigente usando -H 'Authorization: ...' o -b 'cookie=...'."
        record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "HTTP_401_UNAUTH" "$url" "$eff_url"
    elif [ "$http_code" = "403" ]; then
        # Nota: 403 en sondeo pasivo de .map o archivos opcionales es habitual cuando están protegidos
        if [ "$phase" = "SOURCEMAP" ] || [ "$phase" = "EXTRA_FILE" ] || [ "$phase" = "MANIFEST" ]; then
            log_debug "[$phase] Acceso restringido (HTTP 403) en recurso opcional: $url"
            record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "PROTEGIDO_403" "$url" "$eff_url"
        else
            record_issue "WARN" "HTTP_403_FORBIDDEN" "$phase" "$url" \
                "Acceso denegado por servidor o WAF (HTTP 403)" \
                "Verifica permisos del rol, lista blanca de IP/VPN, User-Agent (-A) o credenciales (-b / -H)."
            record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "BLOQUEO_403" "$url" "$eff_url"
        fi
    elif [ "$http_code" = "407" ]; then
        record_issue "ERROR" "HTTP_407_PROXY_AUTH" "$phase" "$url" \
            "El proxy exige autenticación (HTTP 407)" \
            "Incluye usuario y clave en el proxy: -x http://usuario:clave@proxy:puerto."
        record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "PROXY_AUTH_407" "$url" "$eff_url"
    elif [ "$http_code" = "429" ]; then
        record_issue "WARN" "HTTP_429_RATELIMIT" "$phase" "$url" \
            "Límite de peticiones excedido (HTTP 429 Rate-Limiting)" \
            "Ejecuta nuevamente reduciendo trabajadores concurrentes a -j 1 o -j 2."
        record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "RATE_LIMITED_429" "$url" "$eff_url"
    elif [[ "$http_code" =~ ^5[0-9]{2}$ ]]; then
        record_issue "WARN" "HTTP_${http_code}_SERVER" "$phase" "$url" \
            "Error interno del servidor/gateway (HTTP $http_code)" \
            "Verifica disponibilidad del entorno auditado o revisa si la ruta requiere cabeceras específicas."
        record_trace "$phase" "$http_code" "$rc" "$ctype" "$dl_bytes" "SERVER_ERR_$http_code" "$url" "$eff_url"
    fi

    rm -f "$err_tmp"
    printf '%s|%s|%s|%s|%s|%s\n' "$http_code" "$ctype" "$dl_bytes" "$num_redirs" "$rc" "$eff_url"
}

extract_host() {
    printf '%s\n' "$1" | sed -E 's~^https?://([^/:?#]+).*~\1~' | tr '[:upper:]' '[:lower:]'
}

extract_port() {
    local u="$1"
    if printf '%s\n' "$u" | grep -qE '^https?://[^/?#]+:[0-9]+'; then
        printf '%s\n' "$u" | sed -E 's~^https?://[^/:?#]+:([0-9]+).*~\1~'
    elif [[ "$u" == https://* ]]; then
        printf '443\n'
    else
        printf '80\n'
    fi
}

normalize_url() {
    awk '
    {
        gsub(/\r/, "")
        if (match($0, /^https?:\/\/[^\/]+/)) {
            origin = substr($0, RSTART, RLENGTH)
            rest = substr($0, RSTART + RLENGTH)
        } else {
            print $0; next
        }
        sub(/#.*$/, "", rest)
        q = ""
        qpos = index(rest, "?")
        if (qpos > 0) {
            q = substr(rest, qpos)
            rest = substr(rest, 1, qpos - 1)
        }
        trailing = (rest ~ /\/$/) ? 1 : 0
        n = split(rest, parts, "/")
        depth = 0
        for (i = 1; i <= n; i++) {
            p = parts[i]
            if (p == "" || p == ".") continue
            if (p == "..") {
                if (depth > 0) depth--
            } else {
                stack[++depth] = p
            }
        }
        path = ""
        for (i = 1; i <= depth; i++) path = path "/" stack[i]
        if (path == "") path = "/"
        else if (trailing && path != "/") path = path "/"
        print origin path q
    }'
}

resolve_url() {
    local ref="$1"
    local active_base="${2:-$BASE_DIR}"
    ref=$(printf '%s' "$ref" | tr -d '\r' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')
    [ -z "$ref" ] && return 0

    if [[ "$ref" =~ ^(data:|javascript:|mailto:|tel:|blob:|about:|#) ]]; then
        return 0
    elif [[ "$ref" =~ ^https?:// ]]; then
        printf '%s\n' "$ref" | normalize_url
    elif [[ "$ref" == //* ]]; then
        local scheme="${ORIGIN%%://*}"
        printf '%s:%s\n' "$scheme" "$ref" | normalize_url
    elif [[ "$ref" == /* ]]; then
        printf '%s%s\n' "$ORIGIN" "$ref" | normalize_url
    else
        printf '%s%s\n' "${active_base%/}/" "$ref" | normalize_url
    fi
}

is_in_scope() {
    local u="$1"
    [ -z "$u" ] && return 1
    local host
    host=$(extract_host "$u")
    if [ "$host" = "$TARGET_HOST" ] || { [ -n "$EFFECTIVE_HOST" ] && [ "$host" = "$EFFECTIVE_HOST" ]; }; then
        return 0
    fi
    if [ -n "${SCOPE_REGEX:-}" ] && printf '%s\n' "$host" | grep -Eq "$SCOPE_REGEX"; then
        return 0
    fi
    return 1
}

# --- Validadores estrictos anti Soft-404 (portables a Linux y macOS) ---
looks_like_html() {
    local file="$1"
    local bom=$'\xef\xbb\xbf'
    LC_ALL=C head -c 1024 "$file" 2>/dev/null \
        | LC_ALL=C tr -d '\000' \
        | LC_ALL=C sed "1s/^${bom}//" \
        | grep -qiE '^[[:space:]]*(<!doctype[[:space:]]+html|<html[[:space:]>]|<head[[:space:]>]|<body[[:space:]>])'
}

is_valid_js() {
    local file="$1" code="$2" ctype="$3"
    [ "$code" = "200" ] || return 1
    [ -s "$file" ] || return 1
    case "$ctype" in
        text/html*|application/xhtml*|application/json*|application/problem+json*|text/plain*|image/*|font/*|audio/*|video/*)
            # Nota: algunos servidores mal configurados sirven .js con text/plain; permitimos text/plain si NO es HTML ni texto de error corto
            if [[ "$ctype" == text/plain* ]]; then
                if head -c 256 "$file" | grep -qiE '^[[:space:]]*(404|403|not found|forbidden|error)'; then
                    return 1
                fi
            else
                return 1
            fi
            ;;
    esac
    if looks_like_html "$file"; then
        return 1
    fi
    return 0
}

is_valid_sourcemap() {
    local file="$1" code="$2" ctype="$3"
    [ "$code" = "200" ] || return 1
    [ -s "$file" ] || return 1
    case "$ctype" in
        text/html*|application/xhtml*|image/*) return 1 ;;
    esac
    if looks_like_html "$file"; then
        return 1
    fi
    local bom=$'\xef\xbb\xbf'
    if ! LC_ALL=C head -c 2048 "$file" 2>/dev/null | LC_ALL=C tr -d '\000' | LC_ALL=C sed "1s/^${bom}//" \
        | grep -qE '^[[:space:]]*(\)\]\}'\''[[:space:]]*)?\{'; then
        return 1
    fi
    if grep -q '"version"' "$file" 2>/dev/null && grep -qE '"(mappings|sources|sections)"' "$file" 2>/dev/null; then
        return 0
    fi
    return 1
}

is_valid_extra() {
    local kind="$1" file="$2" code="$3" ctype="$4"
    [ "$code" = "200" ] || return 1
    [ -s "$file" ] || return 1
    if [[ "$ctype" == text/html* ]] || looks_like_html "$file"; then
        return 1
    fi
    case "$kind" in
        *robots.txt)
            grep -qiE '^[[:space:]]*(user-agent|disallow|allow|sitemap)[[:space:]]*:' "$file" ;;
        *sitemap.xml)
            head -c 2048 "$file" | grep -qiE '<(urlset|sitemapindex)' ;;
        *security.txt)
            grep -qiE '^[[:space:]]*contact[[:space:]]*:' "$file" ;;
        *.json|*.webmanifest|*openid-configuration|*api-docs|*asset-manifest*|*ngsw*)
            head -c 1024 "$file" | grep -qE '^[[:space:]]*[\{\[]' \
                && ! head -c 512 "$file" | grep -qiE '"(status|statusCode|code)"[[:space:]]*:[[:space:]]*(40[0-9]|50[0-9])' ;;
        *)
            return 0 ;;
    esac
}

# --- Ejecutor resiliente de fases ---
run_phase() {
    local pid="$1" pdesc="$2" pfn="$3"
    log_phase "$pid" "$pdesc"
    local t0 t1 dur rc=0 status="OK"
    t0=$(date +%s)
    "$pfn" || rc=$?
    flush_spools
    t1=$(date +%s)
    dur=$((t1 - t0))
    if [ "$rc" -ne 0 ]; then
        status="DEGRADADO(rc=$rc)"
        record_issue "WARN" "PHASE_DEGRADED" "$pid" "$pdesc" \
            "La fase terminó con estado parcial (código $rc); el script continúa con las siguientes fases." \
            "Revisa los detalles específicos de esta fase en la tabla de diagnóstico."
    fi
    printf '%s\t%s\t%s\t%s\n' "$pid" "$pdesc" "$status" "$dur" >> "$OUT_DIR/logs/phases.tsv"
    return 0
}

# Inicializar valores base por defecto a partir de TARGET_URL (por si Fase 2 falla por red)
TARGET_HOST=$(extract_host "$TARGET_URL")
EFFECTIVE_URL="$TARGET_URL"
EFFECTIVE_HOST="$TARGET_HOST"
CLEAN_INIT="${TARGET_URL%%[\?#]*}"
ORIGIN=$(printf '%s\n' "$CLEAN_INIT" | sed -E 's~^(https?://[^/]+).*~\1~')
if [ "$CLEAN_INIT" = "$ORIGIN" ]; then
    BASE_DIR="${ORIGIN}/"
else
    BASE_DIR="${CLEAN_INIT%/*}/"
fi

log_info "Iniciando spa_recon.sh v$VERSION (Modo Resiliente Continue-on-Error)"
log_info "Objetivo: $TARGET_URL | Directorio: $OUT_DIR/"
[ "$INSECURE_TLS" -eq 1 ] && log_info "Modo TLS permisivo activo (-k)."

# ==============================================================================
# FASE 1: Inspección Pasiva de Certificado TLS y Transporte
# ==============================================================================
phase_tls_inspect() {
    local out_tls="$OUT_DIR/resultados/00_certificado_tls.txt"
    if [[ "$TARGET_URL" != https://* ]]; then
        printf 'Objetivo sobre HTTP sin cifrado TLS (%s).\n' "$TARGET_URL" > "$out_tls"
        record_issue "WARN" "NO_HTTPS" "FASE_1_TLS" "$TARGET_URL" \
            "El objetivo utiliza HTTP plano sin cifrado TLS." \
            "Si existe endpoint HTTPS para esta herramienta, audita la URL con https://."
        return 0
    fi

    local port
    port=$(extract_port "$TARGET_URL")
    local cert_pem="$TMP_DIR/server_cert.pem"
    local sclient_out="$TMP_DIR/sclient.txt"

    # Si no hay proxy SOCKS y openssl existe, extraemos certificado X.509 completo y SANs
    if [ "$HAS_OPENSSL" -eq 1 ] && [ -z "$PROXY_URL" ]; then
        if [ "$HAS_PYTHON3" -eq 1 ]; then
            python3 - "$TARGET_HOST" "$port" "$sclient_out" <<'PYEOF' 2>/dev/null || true
import subprocess, sys
host, port, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    p = subprocess.run(
        ["openssl", "s_client", "-servername", host, "-connect", f"{host}:{port}"],
        input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10
    )
    with open(out_path, "wb") as fh:
        fh.write(p.stdout)
except Exception as e:
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(f"OPENSSL_ERROR: {e}\n")
PYEOF
        elif command -v timeout >/dev/null 2>&1; then
            timeout 10 openssl s_client -servername "$TARGET_HOST" -connect "${TARGET_HOST}:${port}" </dev/null >"$sclient_out" 2>&1 || true
        fi

        if [ -s "$sclient_out" ]; then
            awk '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/' "$sclient_out" > "$cert_pem" 2>/dev/null || true
        fi
    fi

    if [ -s "$cert_pem" ] && [ "$HAS_OPENSSL" -eq 1 ]; then
        {
            printf '# Inspección Pasiva TLS (%s:%s)\n\n' "$TARGET_HOST" "$port"
            grep -E '(Protocol[[:space:]]*:|Cipher[[:space:]]*:|Verify return code:)' "$sclient_out" | sed -E 's/^[[:space:]]+//' || true
            printf '\n## Metadatos del Certificado X.509\n'
            openssl x509 -in "$cert_pem" -noout -subject -issuer -dates -serial -fingerprint -sha256 2>/dev/null || true
            printf '\n## Nombres Alternativos del Sujeto (SANs / Subdominios asociados)\n'
            openssl x509 -in "$cert_pem" -noout -ext subjectAltName 2>/dev/null || printf '(Sin extensión SAN)\n'
        } > "$out_tls"

        if ! openssl x509 -in "$cert_pem" -noout -checkend 0 >/dev/null 2>&1; then
            record_issue "WARN" "TLS_CERT_EXPIRED" "FASE_1_TLS" "${TARGET_HOST}:${port}" \
                "El certificado TLS del servidor se encuentra EXPIRADO." \
                "Documentar como hallazgo de configuración y usar -k para que curl no rechace las conexiones."
        fi
        log_ok "Certificado TLS y SANs recolectados en resultados/00_certificado_tls.txt"
    else
        # Fallback vía curl verbose (funciona incluso a través de proxies corporativos HTTP/SOCKS)
        local curl_v="$TMP_DIR/curl_tls.txt"
        curl -K "$CURL_CFG" -vkI --max-redirs 0 -- "$ORIGIN/" >/dev/null 2>"$curl_v" || true
        {
            printf '# Inspección Pasiva TLS vía curl (%s)\n\n' "$ORIGIN"
            grep -E '^\*[[:space:]]+(SSL connection|Server certificate|subject:|start date:|expire date:|issuer:|ALPN)' "$curl_v" \
                | sed 's/^\*[[:space:]]*//' || printf '(No fue posible extraer metadatos TLS de la conexión)\n'
        } > "$out_tls"
        log_info "Metadatos TLS básicos registrados vía curl en resultados/00_certificado_tls.txt"
    fi
    return 0
}

# ==============================================================================
# FASE 2: Documento Raíz, Cadena de Redirecciones, Cabeceras, Cookies y CORS
# ==============================================================================
phase_root_and_headers() {
    local idx_ctype idx_bytes idx_redirs idx_rc
    IFS='|' read -r IDX_CODE idx_ctype idx_bytes idx_redirs idx_rc EFFECTIVE_URL < <(
        http_fetch "INIT_HTML" "$TARGET_URL" "$OUT_DIR/index.html" "$OUT_DIR/headers.txt"
    )

    if [ "$idx_rc" -eq 0 ]; then
        record_trace "INIT_HTML" "$IDX_CODE" "$idx_rc" "$idx_ctype" "$idx_bytes" "OK_ROOT_RESP" "$TARGET_URL" "$EFFECTIVE_URL"
        log_ok "Respuesta inicial: HTTP $IDX_CODE ($idx_bytes bytes, $idx_redirs redirecciones) -> $EFFECTIVE_URL"
    else
        record_issue "ERROR" "ROOT_FETCH_FAILED" "FASE_2_ROOT" "$TARGET_URL" \
            "Fallo al descargar el documento principal (curl rc=$idx_rc). Se intentarán igualmente fases auxiliares." \
            "Revisa el error de transporte anterior (VPN, DNS, proxy -x o certificado -k)."
        EFFECTIVE_URL="$TARGET_URL"
        return 1
    fi

    EFFECTIVE_HOST=$(extract_host "$EFFECTIVE_URL")
    local clean_eff="${EFFECTIVE_URL%%[\?#]*}"
    ORIGIN=$(printf '%s\n' "$clean_eff" | sed -E 's~^(https?://[^/]+).*~\1~')
    if [ "$clean_eff" = "$ORIGIN" ]; then
        BASE_DIR="${ORIGIN}/"
    else
        BASE_DIR="${clean_eff%/*}/"
    fi

    if [ "$TARGET_HOST" != "$EFFECTIVE_HOST" ]; then
        record_issue "WARN" "SSO_CROSS_HOST_REDIRECT" "FASE_2_ROOT" "$EFFECTIVE_URL" \
            "Redirección a otro dominio ('$TARGET_HOST' -> '$EFFECTIVE_HOST'): posible portal SSO/IdP." \
            "Si index.html es la pantalla de login SSO, autentícate en el navegador y pasa las cookies/token con -b o -H."
    elif printf '%s\n' "$EFFECTIVE_URL" | grep -qiE '/(oauth2?|saml|openid|sso|login|signin|auth/realms)(/|$|\?)'; then
        record_issue "WARN" "AUTH_FLOW_URL" "FASE_2_ROOT" "$EFFECTIVE_URL" \
            "La URL efectiva parece una ruta de login/SSO en lugar de la SPA autenticada." \
            "Verifica index.html; si requiere sesión activa, proporciona -b o -H."
    fi

    if [ ! -s "$OUT_DIR/headers.txt" ]; then
        return 0
    fi

    # Extraer cadena completa de saltos HTTP y el último bloque de cabeceras
    local final_hdr="$TMP_DIR/final_headers.txt"
    awk '
        /^HTTP\/[0-9.]+[[:space:]]+[0-9]{3}/ { block = "" }
        { sub(/\r$/, ""); block = block $0 "\n" }
        END { printf "%s", block }
    ' "$OUT_DIR/headers.txt" > "$final_hdr"

    {
        printf '# Auditoría Pasiva de Redirecciones, Cabeceras, Cookies y CORS\n'
        printf 'URL Solicitada: %s\nURL Efectiva:   %s\n\n' "$TARGET_URL" "$EFFECTIVE_URL"

        printf '## 1. Cadena de Respuestas y Redirecciones HTTP\n'
        awk '
            { sub(/\r$/, "") }
            /^HTTP\/[0-9.]+[[:space:]]+[0-9]{3}/ { printf "  -> %s\n", $0 }
            tolower($0) ~ /^location:/ { printf "     %s\n", $0 }
        ' "$OUT_DIR/headers.txt"

        printf '\n## 2. Cabeceras de Seguridad HTTP (Respuesta Final)\n'
        local sec_hdr val
        for sec_hdr in "Strict-Transport-Security" "Content-Security-Policy" "X-Frame-Options" \
                       "X-Content-Type-Options" "Referrer-Policy" "Permissions-Policy" \
                       "Cross-Origin-Opener-Policy" "Cross-Origin-Resource-Policy"; do
            val=$(grep -iE "^${sec_hdr}:" "$final_hdr" | head -n 1 || true)
            if [ -n "$val" ]; then
                printf '[PRESENTE] %s\n' "$val"
            else
                printf '[AUSENTE]  %s\n' "$sec_hdr"
            fi
        done

        printf '\n## 3. Análisis de Cookies (Banderas HttpOnly, Secure, SameSite)\n'
        local cookie_lines
        cookie_lines=$(grep -iE '^Set-Cookie:' "$OUT_DIR/headers.txt" | tr -d '\r' || true)
        if [ -n "$cookie_lines" ]; then
            printf '%s\n' "$cookie_lines" | while IFS= read -r cline; do
                [ -z "$cline" ] && continue
                local cname flags_missing=""
                cname=$(printf '%s' "$cline" | sed -E 's/^[Ss][Ee][Tt]-[Cc][Oo][Oo][Kk][Ii][Ee]:[[:space:]]*([^=;]+).*/\1/')
                printf '%s' "$cline" | grep -qiE ';[[:space:]]*httponly' || flags_missing="${flags_missing} FALTA_HttpOnly"
                printf '%s' "$cline" | grep -qiE ';[[:space:]]*secure'   || flags_missing="${flags_missing} FALTA_Secure"
                printf '%s' "$cline" | grep -qiE ';[[:space:]]*samesite=' || flags_missing="${flags_missing} FALTA_SameSite"
                if [ -z "$flags_missing" ]; then
                    printf '[OK_FLAGS] %s -> (HttpOnly, Secure, SameSite presentes)\n' "$cname"
                else
                    printf '[RIESGO]   %s ->%s | Raw: %s\n' "$cname" "$flags_missing" "$(printf '%s' "$cline" | cut -c1-140)"
                fi
            done
        else
            printf '(No se recibieron cabeceras Set-Cookie en la petición inicial)\n'
        fi

        printf '\n## 4. Políticas de Caché, CORS y Exposición Tecnológica\n'
        grep -iE '^(Server|X-Powered-By|X-AspNet-Version|X-Generator|X-Envoy-.*|Via|Cache-Control|Pragma|Expires|Access-Control-.*):' "$final_hdr" \
            || printf '(Sin cabeceras adicionales de CORS, caché o versión expuestas)\n'
    } > "$OUT_DIR/resultados/00_cabeceras_cookies_cors.txt"

    return 0
}

# Exportar utilidades comunes para trabajadores paralelos en fases 3, 4, 6 y 7
export OUT_DIR TMP_DIR SPOOL_DIR CURL_CFG ORIGIN BASE_DIR TARGET_HOST EFFECTIVE_HOST SCOPE_REGEX REQ_TIMEOUT CONNECT_TIMEOUT MAX_JOBS VERBOSE
export C_RST C_BLU C_GRN C_YLW C_RED
export -f log_info log_ok log_debug record_issue record_trace
export -f curl_exit_diagnosis http_fetch extract_host normalize_url resolve_url is_in_scope
export -f looks_like_html is_valid_js is_valid_sourcemap is_valid_extra

# --- Sondeo completo de Source Maps (Cabecera HTTP, Inline Base64 sin límite de tamaño, Directiva y .map pasivo) ---
probe_sourcemap() {
    local js_url="$1" js_file="$2" js_hdr="$3" uid="$4" safe_fname="$5"
    local js_clean="${js_url%%[\?#]*}"
    local js_dir="${js_clean%/*}/"
    local map_ref=""

    # Vector 1: Cabecera HTTP SourceMap / X-SourceMap
    if [ -s "$js_hdr" ]; then
        map_ref=$(awk 'tolower($0) ~ /^(x-)?sourcemap:/ { sub(/^[^:]+:[[:space:]]*/, ""); sub(/\r$/, ""); val=$0 } END { if (val) print val }' "$js_hdr" 2>/dev/null || true)
    fi

    # Vector 2: Source Maps Inline en Base64 (escanea todo el archivo para no truncar mapas grandes >2KB)
    local inline_matches="$TMP_DIR/inline_sm_${uid}.txt"
    LC_ALL=C grep -oE 'sourceMappingURL=data:application/json[^[:space:]"'\''*\*]*base64,[A-Za-z0-9+/=_-]+' "$js_file" > "$inline_matches" 2>/dev/null || true
    if [ -s "$inline_matches" ]; then
        local idx=0
        while IFS= read -r inl; do
            [ -z "$inl" ] && continue
            idx=$((idx + 1))
            local b64_payload="${inl#*base64,}"
            local b64_out="$OUT_DIR/sourcemaps/${uid}_${safe_fname}_${idx}.inline.b64"
            printf '%s' "$b64_payload" > "$b64_out"
            log_ok "SOURCE MAP INLINE (Base64) capturado en: $js_url -> $(basename "$b64_out")"
            printf 'INLINE_BASE64\t%s\t%s\n' "$js_url" "$(basename "$b64_out")" >> "$SPOOL_DIR/sourcemaps_$$.tsv"
        done < "$inline_matches"
        rm -f "$inline_matches"
        return 0
    fi
    rm -f "$inline_matches"

    # Vector 3: Directiva externa //[#@] sourceMappingURL=... o /*[#@] sourceMappingURL=... */
    if [ -z "$map_ref" ]; then
        map_ref=$(LC_ALL=C tail -c 16384 "$js_file" 2>/dev/null | LC_ALL=C tr -d '\000\r' \
            | grep -oE '(//|/\*)[#@][[:space:]]*sourceMappingURL=[^[:space:]"'\''\*]+' \
            | tail -n 1 | sed -E 's~^(//|/\*)[#@][[:space:]]*sourceMappingURL=~~' || true)
    fi

    local candidates=()
    if [ -n "$map_ref" ] && [[ "$map_ref" != data:* ]]; then
        local explicit_url
        explicit_url=$(resolve_url "$map_ref" "$js_dir")
        if [ -n "$explicit_url" ] && is_in_scope "$explicit_url"; then
            candidates+=("$explicit_url")
        fi
    fi
    # Vector 4: Respaldo pasivo por convención (.map) si no había directiva, apuntaba a localhost o dio 404
    local conv_url="${js_clean}.map"
    if is_in_scope "$conv_url"; then
        if [ "${#candidates[@]}" -eq 0 ] || [ "${candidates[0]}" != "$conv_url" ]; then
            candidates+=("$conv_url")
        fi
    fi

    [ "${#candidates[@]}" -eq 0 ] && return 0

    local cand
    for cand in "${candidates[@]}"; do
        local map_out="$OUT_DIR/sourcemaps/${uid}_${safe_fname}.map"
        local map_hdr="$TMP_DIR/maphdr_${uid}_$$.txt"
        local m_code m_ctype m_bytes m_redirs m_rc m_eff

        IFS='|' read -r m_code m_ctype m_bytes m_redirs m_rc m_eff < <(
            http_fetch "SOURCEMAP" "$cand" "$map_out" "$map_hdr"
        )
        rm -f "$map_hdr"

        if [ "$m_rc" -eq 0 ] && is_valid_sourcemap "$map_out" "$m_code" "$m_ctype"; then
            record_trace "SOURCEMAP" "$m_code" "$m_rc" "$m_ctype" "$m_bytes" "EXPUESTO_VALIDADO" "$cand" "$m_eff"
            log_ok "SOURCE MAP EXPUESTO CONFIRMADO ($m_bytes bytes): $cand"
            printf '%s\t%s bytes\t%s\n' "$cand" "$m_bytes" "$(basename "$map_out")" >> "$SPOOL_DIR/sourcemaps_$$.tsv"
            return 0
        else
            [ "$m_rc" -eq 0 ] && [ "$m_code" != "401" ] && [ "$m_code" != "403" ] && [ "$m_code" != "429" ] \
                && record_trace "SOURCEMAP" "$m_code" "$m_rc" "$m_ctype" "$m_bytes" "NO_DISPONIBLE" "$cand" "$m_eff"
            rm -f "$map_out"
        fi
    done
    return 0
}
export -f probe_sourcemap

process_js_asset() {
    local phase="$1" s_url="$2"
    [ -z "$s_url" ] && return 0
    local clean_path="${s_url%%[\?#]*}"
    local uid
    uid=$(printf '%s' "$s_url" | cksum | awk '{print $1}')
    local raw_base
    raw_base=$(basename "$clean_path" | sed -E 's/[^a-zA-Z0-9._-]/_/g')
    [[ "$raw_base" =~ \.m?js$ ]] || raw_base="${raw_base}.js"

    local raw_path="$OUT_DIR/js/raw_${uid}_${raw_base}"
    local hdr_path="$TMP_DIR/jshdr_${uid}_$$.txt"
    local j_code j_ctype j_bytes j_redirs j_rc j_eff

    IFS='|' read -r j_code j_ctype j_bytes j_redirs j_rc j_eff < <(
        http_fetch "$phase" "$s_url" "$raw_path" "$hdr_path"
    )

    if [ "$j_rc" -eq 0 ] && is_valid_js "$raw_path" "$j_code" "$j_ctype"; then
        record_trace "$phase" "$j_code" "$j_rc" "$j_ctype" "$j_bytes" "OK_JS" "$s_url" "$j_eff"
        printf '%s\t%s\n' "$raw_path" "$j_eff" >> "$SPOOL_DIR/js_manifest_$$.tsv"
        log_ok "[$phase] Descargado: $raw_base ($j_bytes bytes)"
        probe_sourcemap "$j_eff" "$raw_path" "$hdr_path" "$uid" "$raw_base"
    else
        if [ "$j_rc" -eq 0 ] && [ "$j_code" != "401" ] && [ "$j_code" != "403" ] && [ "$j_code" != "429" ]; then
            local reason="HTTP_$j_code"
            [ "$j_code" = "200" ] && reason="DESCARTADO_FALLBACK_NO_JS($j_ctype)"
            record_trace "$phase" "$j_code" "$j_rc" "$j_ctype" "$j_bytes" "$reason" "$s_url" "$j_eff"
            log_debug "[$phase] Descartado $s_url -> $reason"
        fi
        rm -f "$raw_path"
    fi
    rm -f "$hdr_path"
    return 0
}
export -f process_js_asset

# ==============================================================================
# FASE 3: Análisis Profundo del HTML, Scripts Inline, SRI y Scripts Iniciales
# ==============================================================================
phase_html_deep() {
    if [ ! -s "$OUT_DIR/index.html" ]; then
        record_issue "WARN" "INDEX_HTML_EMPTY" "FASE_3_HTML" "$TARGET_URL" \
            "index.html está vacío o no pudo descargarse; se omite el parseo del DOM inicial." \
            "Soluciona el fallo de red/autenticación de Fase 2 para habilitar la extracción de bundles."
        return 1
    fi

    local raw_refs="$TMP_DIR/script_refs.txt"
    local sw_candidates="$TMP_DIR/sw_from_html.txt"
    : > "$raw_refs"
    : > "$sw_candidates"
    : > "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt"
    : > "$OUT_DIR/resultados/00_superficie_html.txt"

    if [ "$HAS_PYTHON3" -eq 1 ]; then
        local py_html="$TMP_DIR/parse_html.py"
        cat <<'PYEOF' > "$py_html"
import sys, re
from html.parser import HTMLParser

html_path, out_surface, out_inline_js, out_state_json, out_tags_tsv = sys.argv[1:6]
with open(html_path, "r", encoding="utf-8", errors="replace") as fh:
    content = fh.read()

class AuditHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.base_href = ""
        self.metas = []
        self.forms = []
        self.iframes = []
        self.links = []
        self.comments = []
        self.scripts_ext = []
        self.preloads = []
        self.in_script = False
        self.cur_script_attrs = {}
        self.cur_script_buf = []
        self.inline_js_blocks = []
        self.state_blocks = []

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs if k}
        if t == "base" and not self.base_href and ad.get("href"):
            self.base_href = ad["href"].strip()
        elif t == "meta":
            name = ad.get("name") or ad.get("property") or ad.get("http-equiv") or ""
            val = ad.get("content") or ad.get("charset") or ""
            if name or val:
                self.metas.append(f"{name}: {val[:220]}")
        elif t == "form":
            self.forms.append(f"method={ad.get('method','GET').upper()} action={ad.get('action','(misma_url)')} id={ad.get('id','-')}")
        elif t in ("iframe", "frame", "embed", "object"):
            src = ad.get("src") or ad.get("data") or ""
            if src:
                self.iframes.append(f"<{t}> src={src} sandbox={ad.get('sandbox','(ausente)')}")
        elif t == "a" and ad.get("href"):
            self.links.append(ad["href"].strip())
        elif t == "link" and ad.get("href"):
            rel = ad.get("rel", "").lower()
            as_v = ad.get("as", "").lower()
            href = ad["href"].strip()
            if "modulepreload" in rel or as_v == "script" or re.search(r"\.m?js(\?|$)", href, re.I):
                self.preloads.append(href)
            elif "manifest" in rel:
                self.links.append(f"[MANIFEST] {href}")
        elif t == "script":
            if ad.get("src"):
                self.scripts_ext.append((ad["src"].strip(), ad.get("integrity", "").strip(), ad.get("crossorigin", "").strip()))
            else:
                self.in_script = True
                self.cur_script_attrs = ad
                self.cur_script_buf = []

    def handle_data(self, data):
        if self.in_script:
            self.cur_script_buf.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self.in_script:
            self.in_script = False
            body = "".join(self.cur_script_buf).strip()
            if body:
                stype = self.cur_script_attrs.get("type", "").lower()
                sid = self.cur_script_attrs.get("id", "")
                if "json" in stype or sid in ("__NEXT_DATA__", "ng-state", "__NUXT_DATA__"):
                    self.state_blocks.append(f"// === Bloque Estado ID={sid or '-'} TYPE={stype or '-'} ===\n{body}\n")
                else:
                    self.inline_js_blocks.append(f"// === Inline Script ID={sid or '-'} ===\n{body}\n")

    def handle_comment(self, data):
        c = " ".join(data.strip().split())
        if c:
            self.comments.append(c[:300])

p = AuditHTMLParser()
p.feed(content)

with open(out_tags_tsv, "w", encoding="utf-8") as fh:
    if p.base_href:
        fh.write(f"BASE\t{p.base_href}\t\n")
    for src, integ, _ in p.scripts_ext:
        fh.write(f"SCRIPT\t{src}\t{integ}\n")
    for href in p.preloads:
        fh.write(f"PRELOAD\t{href}\t\n")
    for m in re.findall(r"/_next/static/[a-zA-Z0-9._/\[\]%-]+\.m?js", content):
        fh.write(f"PRELOAD\t{m}\t\n")

if p.inline_js_blocks:
    with open(out_inline_js, "w", encoding="utf-8") as fh:
        fh.write("\n".join(p.inline_js_blocks))

if p.state_blocks:
    with open(out_state_json, "w", encoding="utf-8") as fh:
        fh.write("\n".join(p.state_blocks))

with open(out_surface, "w", encoding="utf-8") as fh:
    fh.write("# Reconocimiento Estructural de index.html\n\n")
    fh.write(f"## 1. Meta Tags ({len(p.metas)})\n")
    for x in p.metas: fh.write(f"* {x}\n")
    fh.write(f"\n## 2. Formularios Detectados ({len(p.forms)})\n")
    for x in p.forms: fh.write(f"* {x}\n")
    fh.write(f"\n## 3. Iframes / Marcos Embebidos ({len(p.iframes)})\n")
    for x in p.iframes: fh.write(f"* {x}\n")
    fh.write(f"\n## 4. Comentarios HTML Extraídos ({len(p.comments)})\n")
    for x in p.comments: fh.write(f"* <!-- {x} -->\n")
    fh.write(f"\n## 5. Enlaces y Referencias ({len(set(p.links))})\n")
    for x in sorted(set(p.links)): fh.write(f"* {x}\n")
PYEOF
        local tags_tsv="$TMP_DIR/html_tags.tsv"
        local inline_raw="$OUT_DIR/js/raw_000_inline_html.js"
        local state_out="$OUT_DIR/resultados/extra_inline_state.json"

        python3 "$py_html" "$OUT_DIR/index.html" \
            "$OUT_DIR/resultados/00_superficie_html.txt" \
            "$inline_raw" "$state_out" "$tags_tsv" 2>/dev/null || true

        [ -s "$inline_raw" ] && log_ok "Scripts inline extraídos de index.html para análisis estático."
        [ -s "$state_out" ] && log_ok "Estado hidratado (__NEXT_DATA__ / ng-state / JSON) extraído en resultados/extra_inline_state.json"

        if [ -s "$tags_tsv" ]; then
            # Procesar <base href> primero
            local b_href
            b_href=$(awk -F'\t' '$1=="BASE"{print $2; exit}' "$tags_tsv")
            if [ -n "$b_href" ]; then
                local res_base
                res_base=$(resolve_url "$b_href" "$BASE_DIR")
                if [ -n "$res_base" ]; then
                    if [ "$res_base" = "$ORIGIN" ]; then BASE_DIR="${ORIGIN}/"; else BASE_DIR="${res_base%/*}/"; fi
                    export BASE_DIR
                    log_info "Detectado <base href=\"$b_href\"> -> Base efectiva: $BASE_DIR"
                fi
            fi

            while IFS=$'\t' read -r kind ref integ; do
                [ -z "$ref" ] || [ "$kind" = "BASE" ] && continue
                local full_u
                full_u=$(resolve_url "$ref" "$BASE_DIR")
                [ -z "$full_u" ] && continue
                if is_in_scope "$full_u"; then
                    printf '%s\n' "$full_u" >> "$raw_refs"
                elif [ "$kind" = "SCRIPT" ]; then
                    if printf '%s' "$integ" | grep -qiE '^sha(256|384|512)-'; then
                        printf '[SRI_OK]    %s\n' "$full_u" >> "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt"
                    else
                        printf '[FALTA_SRI] %s\n' "$full_u" >> "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt"
                    fi
                    record_trace "HTML_SCRIPT" "-" "0" "-" "0" "TERCERO_FUERA_DE_ALCANCE" "$full_u" "-"
                fi
            done < "$tags_tsv"
        fi
    else
        # Fallback POSIX puro (compatible con BSD sed de macOS, sin flag /I)
        local norm_html="$TMP_DIR/norm_index.html"
        tr '\r\n' '  ' < "$OUT_DIR/index.html" | sed -E 's/</\n</g' > "$norm_html"

        {
            printf '# Comentarios HTML Extraídos (Fallback POSIX)\n'
            grep -oE '<!--[^-]*-->' "$OUT_DIR/index.html" 2>/dev/null | head -n 100 || true
        } > "$OUT_DIR/resultados/00_superficie_html.txt"

        local b_href
        b_href=$(grep -iE '^<base[[:space:]]' "$norm_html" \
            | grep -oiE 'href=(["'\''][^"'\'']+["'\'']|[^[:space:]>]+)' | head -n 1 \
            | sed -E 's/^[Hh][Rr][Ee][Ff]=["'\'']?//; s/["'\'']?$//' || true)
        if [ -n "$b_href" ]; then
            local res_base
            res_base=$(resolve_url "$b_href" "$BASE_DIR")
            if [ -n "$res_base" ]; then
                [ "$res_base" = "$ORIGIN" ] && BASE_DIR="${ORIGIN}/" || BASE_DIR="${res_base%/*}/"
                export BASE_DIR
            fi
        fi

        while IFS= read -r tag_line; do
            [ -z "$tag_line" ] && continue
            local src_val
            src_val=$(printf '%s\n' "$tag_line" | grep -oiE 'src=(["'\''][^"'\'']+["'\'']|[^[:space:]>]+)' | head -n 1 \
                | sed -E 's/^[Ss][Rr][Cc]=["'\'']?//; s/["'\'']?$//' || true)
            [ -z "$src_val" ] && continue
            local full_u
            full_u=$(resolve_url "$src_val" "$BASE_DIR")
            [ -z "$full_u" ] && continue
            if is_in_scope "$full_u"; then
                printf '%s\n' "$full_u" >> "$raw_refs"
            else
                if printf '%s\n' "$tag_line" | grep -qiE 'integrity=["'\'']sha(256|384|512)-'; then
                    printf '[SRI_OK]    %s\n' "$full_u" >> "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt"
                else
                    printf '[FALTA_SRI] %s\n' "$full_u" >> "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt"
                fi
            fi
        done < <(grep -iE '^<script[[:space:]]' "$norm_html" || true)
    fi

    local wave1="$TMP_DIR/wave1_urls.txt"
    sort -u "$raw_refs" > "$wave1"

    if [ -s "$wave1" ]; then
        cp "$wave1" "$OUT_DIR/logs/seen_urls.txt"
        local w1_count
        w1_count=$(wc -l < "$wave1" | tr -d ' ')
        log_info "Descargando $w1_count scripts iniciales en alcance (concurrencia: $MAX_JOBS)..."
        tr '\n' '\0' < "$wave1" \
            | xargs -0 -n 1 -P "$MAX_JOBS" "$BASH" -c 'process_js_asset "JS_INICIAL" "$1"' _ || true
    else
        log_info "No se hallaron scripts externos en alcance en index.html (revisando manifiestos y scripts inline)."
    fi
    return 0
}

# ==============================================================================
# FASE 4: Service Workers, Manifiestos de Build y Descubrimiento de Lazy Chunks
# ==============================================================================
phase_manifests_and_chunks() {
    flush_spools
    local candidate_chunks="$TMP_DIR/candidate_chunks.txt"
    : > "$candidate_chunks"

    # 4.1 Sondeo pasivo de manifiestos de compilación SPA (Angular ngsw, CRA/Webpack, Vite)
    local manifests=("ngsw.json" "asset-manifest.json" ".vite/manifest.json" "assets/.vite/manifest.json")
    local mf
    for mf in "${manifests[@]}"; do
        local mf_url mf_safe mf_out mf_hdr m_code m_ctype m_bytes m_red m_rc m_eff
        mf_url=$(resolve_url "$mf" "$BASE_DIR")
        [ -z "$mf_url" ] && continue
        mf_safe=$(printf '%s' "$mf" | tr '/' '_')
        mf_out="$OUT_DIR/resultados/extra_manifest_${mf_safe}"
        mf_hdr="$TMP_DIR/mfhdr_${mf_safe}.txt"

        IFS='|' read -r m_code m_ctype m_bytes m_red m_rc m_eff < <(
            http_fetch "MANIFEST" "$mf_url" "$mf_out" "$mf_hdr"
        )
        rm -f "$mf_hdr"

        if [ "$m_rc" -eq 0 ] && is_valid_extra "$mf" "$mf_out" "$m_code" "$m_ctype"; then
            record_trace "MANIFEST" "$m_code" "$m_rc" "$m_ctype" "$m_bytes" "MANIFIESTO_EXPUESTO" "$mf_url" "$m_eff"
            log_ok "Manifiesto de build detectado: $mf_url ($m_bytes bytes)"
            # Extraer referencias a bundles .js/.mjs declarados dentro del manifiesto
            grep -oE '"[^"]+\.m?js(\?[^"]*)?"' "$mf_out" 2>/dev/null | tr -d '"' | while IFS= read -r js_ref; do
                local u
                u=$(resolve_url "$js_ref" "$BASE_DIR")
                [ -n "$u" ] && is_in_scope "$u" && printf '%s\n' "$u" >> "$candidate_chunks"
            done || true
        else
            rm -f "$mf_out"
        fi
    done

    # 4.2 Detectar registros de Service Worker en HTML y scripts iniciales
    local sw_refs="$TMP_DIR/sw_refs.txt"
    : > "$sw_refs"
    local search_targets=()
    [ -s "$OUT_DIR/index.html" ] && search_targets+=("$OUT_DIR/index.html")
    local f
    for f in "$OUT_DIR/js"/raw_*.js; do
        [ -e "$f" ] && search_targets+=("$f")
    done

    if [ "${#search_targets[@]}" -gt 0 ]; then
        grep -ohE 'serviceWorker\.register[[:space:]]*\([[:space:]]*["'\''][^"'\'']+["'\'']' "${search_targets[@]}" 2>/dev/null \
            | sed -E 's/^serviceWorker\.register[[:space:]]*\([[:space:]]*["'\'']//; s/["'\'']$//' >> "$sw_refs" || true
    fi

    if [ -s "$sw_refs" ]; then
        sort -u "$sw_refs" | while IFS= read -r sw_path; do
            local sw_u
            sw_u=$(resolve_url "$sw_path" "$BASE_DIR")
            if [ -n "$sw_u" ] && is_in_scope "$sw_u"; then
                log_info "Service Worker registrado detectado: $sw_u"
                printf '%s\n' "$sw_u" >> "$candidate_chunks"
            fi
        done
    fi

    # 4.3 Inspección de bundles descargados (Webpack 4/5, Vite, Rollup, Angular esbuild, Next.js)
    if [ -s "$OUT_DIR/logs/js_manifest.tsv" ]; then
        log_info "Analizando bundles iniciales para descubrir lazy chunks bajo demanda..."
        while IFS=$'\t' read -r local_js parent_url; do
            [ -f "$local_js" ] || continue
            local parent_clean="${parent_url%%[\?#]*}"
            local parent_dir="${parent_clean%/*}/"

            # Imports ESM dinámicos y estáticos (Vite, Angular 17+ esbuild, Rollup)
            grep -oE '(import[[:space:]]*\(|from[[:space:]]*)["'\''][^"'\'']+\.m?js(\?[^"'\'']*)?["'\'']' "$local_js" 2>/dev/null \
                | sed -E 's/^(import[[:space:]]*\(|from[[:space:]]*)["'\'']//; s/["'\'']$//' \
                | while IFS= read -r rel_mod; do
                    [ -z "$rel_mod" ] && continue
                    local u
                    u=$(resolve_url "$rel_mod" "$parent_dir")
                    [ -n "$u" ] && is_in_scope "$u" && printf '%s\n' "$u" >> "$candidate_chunks"
                done || true

            # Chunks en mapas de dependencias (__vite__mapDeps, chunk-XXXX.js de esbuild, Next.js, static/js)
            grep -oE '["'\'']((\./|\.\./)?chunk-[A-Za-z0-9._-]+|/?_next/static/[a-zA-Z0-9._/\[\]%-]+|/?(assets|static/js|chunks)/[a-zA-Z0-9._/-]+)\.m?js(\?[^"'\'']*)?["'\'']' "$local_js" 2>/dev/null \
                | tr -d "\"'" \
                | while IFS= read -r asset_mod; do
                    [ -z "$asset_mod" ] && continue
                    local u
                    if [[ "$asset_mod" == /* ]]; then
                        u=$(resolve_url "$asset_mod" "$BASE_DIR")
                    elif [[ "$asset_mod" == assets/* ]] || [[ "$asset_mod" == static/* ]]; then
                        u=$(resolve_url "$asset_mod" "$BASE_DIR")
                    else
                        u=$(resolve_url "$asset_mod" "$parent_dir")
                    fi
                    [ -n "$u" ] && is_in_scope "$u" && printf '%s\n' "$u" >> "$candidate_chunks"
                done || true

            # Mapas de hashes Webpack 4/5 (claves numéricas {142:"a1b2c3d4"} o con comillas + pares nombre.hash)
            if [[ "$(basename "$local_js")" == *runtime* ]] || grep -qE '(__webpack_require__|webpackChunk)' "$local_js" 2>/dev/null; then
                local wp_suffix=".js"
                grep -q '\.chunk\.js' "$local_js" 2>/dev/null && wp_suffix=".chunk.js"

                grep -oE '("[0-9a-zA-Z_-]+"|[0-9]{1,5}):"[a-fA-F0-9]{8,20}"' "$local_js" 2>/dev/null \
                    | tr -d '"' | tr ':' '.' \
                    | while IFS= read -r id_hash; do
                        [ -z "$id_hash" ] && continue
                        local u
                        u=$(resolve_url "${id_hash}${wp_suffix}" "$parent_dir")
                        [ -n "$u" ] && is_in_scope "$u" && printf '%s\n' "$u" >> "$candidate_chunks"
                    done || true
            fi
        done < "$OUT_DIR/logs/js_manifest.tsv"
    fi

    local wave2_dedup="$TMP_DIR/wave2_dedup.txt"
    local wave2_final="$TMP_DIR/wave2_final.txt"
    sort -u "$candidate_chunks" > "$wave2_dedup"

    if [ -s "$OUT_DIR/logs/seen_urls.txt" ]; then
        grep -vxFf "$OUT_DIR/logs/seen_urls.txt" "$wave2_dedup" > "$wave2_final" 2>/dev/null || true
    else
        cp "$wave2_dedup" "$wave2_final"
    fi

    if [ -s "$wave2_final" ]; then
        local total_cand
        total_cand=$(wc -l < "$wave2_final" | tr -d ' ')
        if [ "$total_cand" -gt "$MAX_CHUNKS" ]; then
            record_issue "WARN" "CHUNK_CAP_REACHED" "FASE_4_CHUNKS" "$TARGET_URL" \
                "Se descubrieron $total_cand candidatos a chunks; truncando a $MAX_CHUNKS para proteger tiempos de red." \
                "Amplía el límite ejecutando con -m $((total_cand + 50)) si deseas descargar absolutamente todos."
            head -n "$MAX_CHUNKS" "$wave2_final" > "${wave2_final}.cap"
            mv "${wave2_final}.cap" "$wave2_final"
        fi
        cat "$wave2_final" >> "$OUT_DIR/logs/seen_urls.txt"
        local w2_count
        w2_count=$(wc -l < "$wave2_final" | tr -d ' ')
        log_info "Descargando $w2_count lazy chunks / workers descubiertos..."
        tr '\n' '\0' < "$wave2_final" \
            | xargs -0 -n 1 -P "$MAX_JOBS" "$BASH" -c 'process_js_asset "LAZY_CHUNK" "$1"' _ || true
    fi
    return 0
}

# ==============================================================================
# FASE 5: Reconstrucción Segura de Código Fuente Original desde Source Maps
# ==============================================================================
phase_unpack_sources() {
    flush_spools
    : > "$OUT_DIR/resultados/00_dependencias_terceros.txt"
    : > "$OUT_DIR/resultados/00_arbol_fuentes_declarado.txt"

    local map_count
    map_count=$(find "$OUT_DIR/sourcemaps" -maxdepth 1 -type f \( -name "*.map" -o -name "*.inline.b64" \) 2>/dev/null | wc -l | tr -d ' ')
    if [ "$map_count" -eq 0 ]; then
        log_info "La configuración del servidor no expuso Source Maps (.map ni inline); no hay código fuente original expuesto."
        return 0
    fi

    if [ "$HAS_PYTHON3" -eq 0 ]; then
        record_issue "WARN" "SOURCEMAP_NO_PYTHON" "FASE_5_SRC" "$OUT_DIR/sourcemaps/" \
            "Se capturaron $map_count Source Maps expuestos, pero python3 no está disponible para desempaquetarlos." \
            "Instala python3 para reconstruir automáticamente el árbol de archivos fuente originales."
        return 1
    fi

    log_info "Desempaquetando código fuente original desde $map_count Source Map(s) con protección anti Path-Traversal..."
    local py_unpack="$TMP_DIR/unpack_maps.py"
    cat <<'PYEOF' > "$py_unpack"
import os, sys, re, json, base64, hashlib

smap_dir, src_root, out_deps, out_tree, out_stats, extract_vendor_str = sys.argv[1:7]
extract_vendor = (extract_vendor_str == "1")

os.makedirs(src_root, exist_ok=True)
src_root_real = os.path.realpath(src_root)

vendor_pkgs = set()
declared_paths = set()
files_written = 0
maps_failed = []

def sanitize_rel_path(raw_path):
    p = raw_path.strip().replace("\\", "/")
    # Eliminar esquemas virtuales (webpack:///, ng:///, vite:///, turbopack:///, file:///)
    p = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://+", "", p)
    p = re.sub(r"^[a-zA-Z]:/+", "", p)
    # Preservar bloques virtuales de Vue/Vite (?vue&type=script...) sin sobrescribir el .vue base
    if "?" in p:
        base_p, query_p = p.split("?", 1)
        q_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", query_p)[:45].strip("_")
        if q_slug:
            root_n, ext_n = os.path.splitext(base_p)
            p = f"{root_n}__{q_slug}{ext_n or '.js'}"
        else:
            p = base_p
    p = p.split("#", 1)[0]

    parts = []
    for seg in p.split("/"):
        seg = seg.strip()
        if not seg or seg == ".":
            continue
        if seg == "..":
            parts.append("_up_")
            continue
        clean_seg = re.sub(r'[^a-zA-Z0-9._@-]', '_', seg)
        if len(clean_seg) > 95:
            h = hashlib.sha1(clean_seg.encode("utf-8", "ignore")).hexdigest()[:8]
            base_s, ext_s = os.path.splitext(clean_seg)
            clean_seg = f"{base_s[:75]}_{h}{ext_s[:12]}"
        parts.append(clean_seg)

    if not parts:
        parts = ["unnamed_source.js"]
    return os.path.join(*parts)

def iter_map_entries(obj):
    # Soporta Source Map v3 estándar y mapas índice con 'sections'
    if isinstance(obj, dict):
        sources = obj.get("sources")
        contents = obj.get("sourcesContent")
        sroot = obj.get("sourceRoot") or ""
        if isinstance(sources, list):
            for idx, s in enumerate(sources):
                if not isinstance(s, str):
                    continue
                full_s = f"{sroot.rstrip('/')}/{s.lstrip('/')}" if (sroot and not re.match(r"^[a-zA-Z]+://", s)) else s
                c = contents[idx] if (isinstance(contents, list) and idx < len(contents)) else None
                yield full_s, c
        sections = obj.get("sections")
        if isinstance(sections, list):
            for sec in sections:
                if isinstance(sec, dict) and isinstance(sec.get("map"), dict):
                    yield from iter_map_entries(sec["map"])

for fname in sorted(os.listdir(smap_dir)):
    fpath = os.path.join(smap_dir, fname)
    if not os.path.isfile(fpath) or not (fname.endswith(".map") or fname.endswith(".inline.b64")):
        continue
    try:
        if fname.endswith(".inline.b64"):
            with open(fpath, "rb") as fh:
                b64_raw = fh.read().strip()
            pad = (-len(b64_raw)) % 4
            if pad:
                b64_raw += b"=" * pad
            raw_text = base64.urlsafe_b64decode(b64_raw).decode("utf-8", errors="replace") if b"-" in b64_raw or b"_" in b64_raw else base64.b64decode(b64_raw).decode("utf-8", errors="replace")
        else:
            with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                raw_text = fh.read()

        raw_text = raw_text.lstrip("\ufeff \t\r\n")
        if raw_text.startswith(")]}'"):
            nl = raw_text.find("\n")
            raw_text = raw_text[nl + 1:] if nl != -1 else raw_text[4:]

        data = json.loads(raw_text)
        bundle_slug = re.sub(r"[^a-zA-Z0-9._-]", "_", re.sub(r"(\.inline\.b64|\.map)$", "", fname))[:70]
        bundle_dir = os.path.realpath(os.path.join(src_root_real, bundle_slug))

        for src_path, src_content in iter_map_entries(data):
            declared_paths.add(src_path)
            norm_slash = src_path.replace("\\", "/")

            # Clasificar dependencias de terceros (node_modules)
            is_vendor = False
            nm_idx = norm_slash.rfind("node_modules/")
            if nm_idx != -1:
                is_vendor = True
                tail = norm_slash[nm_idx + len("node_modules/"):]
                segs = [x for x in tail.split("/") if x]
                if segs:
                    pkg = f"{segs[0]}/{segs[1]}" if (segs[0].startswith("@") and len(segs) > 1) else segs[0]
                    ver = ""
                    if segs[-1] == "package.json" and isinstance(src_content, str):
                        try:
                            ver = json.loads(src_content).get("version", "")
                        except Exception:
                            pass
                    vendor_pkgs.add(f"{pkg}" + (f"@{ver}" if ver else ""))
            elif any(tok in norm_slash for tok in ("webpack/bootstrap", "webpack/runtime", "(webpack)/", "vite/preload-helper")):
                is_vendor = True

            if is_vendor and not extract_vendor:
                continue
            if not isinstance(src_content, str) or not src_content.strip():
                continue

            rel_safe = sanitize_rel_path(src_path)
            sub_root = os.path.join(bundle_dir, "_vendor") if is_vendor else bundle_dir
            dest_path = os.path.realpath(os.path.join(sub_root, rel_safe))

            # Verificación criptográfica/estructural contra Path Traversal
            if os.path.commonpath([src_root_real, dest_path]) != src_root_real:
                continue

            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            with open(dest_path, "w", encoding="utf-8") as out_f:
                out_f.write(src_content)
            files_written += 1

    except Exception as exc:
        maps_failed.append(f"{fname}: {str(exc)[:140]}")

with open(out_deps, "w", encoding="utf-8") as fh:
    for p in sorted(vendor_pkgs):
        fh.write(p + "\n")

with open(out_tree, "w", encoding="utf-8") as fh:
    for p in sorted(declared_paths):
        fh.write(p + "\n")

with open(out_stats, "w", encoding="utf-8") as fh:
    fh.write(f"FILES_WRITTEN={files_written}\n")
    fh.write(f"VENDOR_COUNT={len(vendor_pkgs)}\n")
    fh.write(f"DECLARED_COUNT={len(declared_paths)}\n")
    for err in maps_failed:
        fh.write(f"ERR={err}\n")
PYEOF

    local stats_file="$TMP_DIR/unpack_stats.txt"
    python3 "$py_unpack" "$OUT_DIR/sourcemaps" "$OUT_DIR/codigo_fuente" \
        "$OUT_DIR/resultados/00_dependencias_terceros.txt" \
        "$OUT_DIR/resultados/00_arbol_fuentes_declarado.txt" \
        "$stats_file" "$EXTRACT_VENDOR" 2>/dev/null || true

    if [ -s "$stats_file" ]; then
        local fw vc dc
        fw=$(grep '^FILES_WRITTEN=' "$stats_file" | cut -d= -f2 || printf '0')
        vc=$(grep '^VENDOR_COUNT=' "$stats_file" | cut -d= -f2 || printf '0')
        dc=$(grep '^DECLARED_COUNT=' "$stats_file" | cut -d= -f2 || printf '0')
        log_ok "Código fuente original extraído: $fw archivos reconstruidos en $OUT_DIR/codigo_fuente/ ($dc rutas declaradas, $vc librerías catalogadas)."

        if [ "${fw:-0}" -eq 0 ] && [ "${dc:-0}" -gt 0 ]; then
            record_issue "WARN" "SOURCEMAP_NO_CONTENT" "FASE_5_SRC" "$OUT_DIR/sourcemaps/" \
                "Los Source Maps expuestos declaran $dc rutas internas pero omiten el campo 'sourcesContent'." \
                "Revisa resultados/00_arbol_fuentes_declarado.txt para auditar la estructura interna del repositorio."
        fi

        grep '^ERR=' "$stats_file" | cut -d= -f2- | while IFS= read -r map_err; do
            [ -z "$map_err" ] && continue
            record_issue "WARN" "SOURCEMAP_CORRUPT" "FASE_5_SRC" "$map_err" \
                "Un archivo Source Map estaba truncado o malformado y fue omitido sin detener el resto." \
                "Si el archivo era muy grande y se truncó por red, reintenta aumentando el timeout con -t 120."
        done || true
    fi
    return 0
}

# ==============================================================================
# FASE 6: Formateo de Bundles y Extracción Contextualizada de Inteligencia
# ==============================================================================
PY_WRAPPER="$TMP_DIR/js_wrap.py"
if [ "$HAS_BEAUTIFY" -eq 0 ] && [ "$HAS_PYTHON3" -eq 1 ]; then
    cat <<'PYEOF' > "$PY_WRAPPER"
import sys
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    data = fh.read()
out, quote, esc = [], None, False
for ch in data:
    out.append(ch)
    if quote:
        if esc: esc = False
        elif ch == "\\": esc = True
        elif ch == quote: quote = None
        continue
    if ch in ('"', "'", "`"): quote = ch
    elif ch in (";", "{", "}"): out.append("\n")
with open(sys.argv[2], "w", encoding="utf-8") as out_fh:
    out_fh.write("".join(out))
PYEOF
fi
export HAS_BEAUTIFY HAS_PYTHON3 PY_WRAPPER

format_one_js() {
    local raw_js="$1"
    local dir_part base_part clean_js
    dir_part=$(dirname "$raw_js")
    base_part=$(basename "$raw_js")
    clean_js="${dir_part}/${base_part#raw_}"

    if [ "$HAS_BEAUTIFY" -eq 1 ]; then
        js-beautify "$raw_js" > "$clean_js" 2>/dev/null || cp "$raw_js" "$clean_js"
    elif [ "$HAS_PYTHON3" -eq 1 ]; then
        python3 "$PY_WRAPPER" "$raw_js" "$clean_js" 2>/dev/null || cp "$raw_js" "$clean_js"
    else
        cp "$raw_js" "$clean_js"
    fi
    rm -f "$raw_js"
    return 0
}
export -f format_one_js

phase_static_intel() {
    local raw_list="$TMP_DIR/raw_js_files.nul"
    find "$OUT_DIR/js" -maxdepth 1 -type f -name "raw_*.js" -print0 > "$raw_list" 2>/dev/null || true

    if [ -s "$raw_list" ]; then
        if [ "$HAS_BEAUTIFY" -eq 1 ]; then
            log_info "Formateando bundles JavaScript en paralelo con js-beautify..."
        elif [ "$HAS_PYTHON3" -eq 1 ]; then
            log_info "Formateando bundles JavaScript con estructurador Python3..."
        else
            record_issue "WARN" "NO_JS_FORMATTER" "FASE_6_INTEL" "$OUT_DIR/js/" \
                "Ni js-beautify ni python3 están instalados; se analizarán los bundles minificados originales." \
                "Instala js-beautify (npm i -g js-beautify) o python3 para mejorar la legibilidad de contexto."
        fi
        xargs -0 -n 1 -P "$MAX_JOBS" "$BASH" -c 'format_one_js "$1"' _ < "$raw_list" || true
    fi

    # Construir lista de archivos a auditar: bundles formateados + código fuente propio reconstruido
    local scan_files=()
    local f
    while IFS= read -r -d '' f; do
        scan_files+=("$f")
    done < <(find "$OUT_DIR/js" -maxdepth 1 -type f \( -name "*.js" -o -name "*.mjs" \) ! -name "raw_*" -print0 2>/dev/null)

    while IFS= read -r -d '' f; do
        scan_files+=("$f")
    done < <(find "$OUT_DIR/codigo_fuente" -type f ! -path "*/_vendor/*" \
        \( -name "*.ts" -o -name "*.tsx" -o -name "*.js" -o -name "*.jsx" -o -name "*.vue" -o -name "*.json" -o -name "*.env*" \) -print0 2>/dev/null)

    if [ "${#scan_files[@]}" -eq 0 ]; then
        log_info "Sin archivos JS ni código fuente local para análisis estático."
        return 0
    fi

    log_info "Ejecutando extracción de inteligencia sobre ${#scan_files[@]} archivos (bundles + código fuente propio)..."

    search_ctx() {
        local regex="$1" out="$2" ctx="${3:-0}"
        if [ "$HAS_RG" -eq 1 ]; then
            if [ "$ctx" -gt 0 ]; then
                rg -n --no-heading --with-filename -M 320 --max-columns-preview -C "$ctx" -e "$regex" "${scan_files[@]}" > "$out" 2>/dev/null || true
            else
                rg -n --no-heading --with-filename -M 320 --max-columns-preview -e "$regex" "${scan_files[@]}" > "$out" 2>/dev/null || true
            fi
        else
            if [ "$ctx" -gt 0 ]; then
                LC_ALL=C grep -rn -C "$ctx" -E "$regex" "${scan_files[@]}" 2>/dev/null | cut -c1-400 > "$out" || true
            else
                LC_ALL=C grep -rn -E "$regex" "${scan_files[@]}" 2>/dev/null | cut -c1-400 > "$out" || true
            fi
        fi
    }

    search_tokens() {
        local regex="$1" out="$2"
        shift 2
        if [ "$HAS_RG" -eq 1 ]; then
            rg -o --no-filename -e "$regex" "$@" 2>/dev/null > "$TMP_DIR/tok_raw.txt" || true
        else
            LC_ALL=C grep -rohE "$regex" "$@" 2>/dev/null > "$TMP_DIR/tok_raw.txt" || true
        fi
        tr -d "\"'\`" < "$TMP_DIR/tok_raw.txt" | sort -u > "$out"
    }

    # 1. Rutas de Frontend
    search_ctx "(path[[:space:]]*:[[:space:]]*['\"][^'\"]+['\"]|loadChildren|loadComponent|createBrowserRouter|<Route[[:space:]]|router\.navigate)" \
        "$OUT_DIR/resultados/01_rutas_frontend.txt" 0

    # 2. Endpoints API, GraphQL y WebSockets
    search_tokens "['\"\`](https?://|wss?://|/?api/|/?v[0-9]+/|/?graphql([^a-zA-Z0-9]|$)|/?oauth2?/|/?auth/|/?rest/)[^'\"\`[:space:]<>]{2,}['\"\`]" \
        "$TMP_DIR/ep_raw.txt" "${scan_files[@]}"
    grep -viE '^https?://(www\.w3\.org|schemas\.|reactjs\.org|angular\.io|angular\.dev|vuejs\.org|developer\.mozilla\.org|npmjs\.com|github\.com|example\.com|localhost:4200)' \
        "$TMP_DIR/ep_raw.txt" > "$OUT_DIR/resultados/02_endpoints_api_graphql_ws.txt" 2>/dev/null || true

    # 3. Control de acceso, Roles, Guards y Configuración OAuth/OIDC
    search_ctx "(^|[^a-zA-Z0-9_])(canActivate|canActivateChild|canMatch|canLoad|hasPermissions?|hasRoles?|hasAuthority|getRols|isAdmin|isSuperAdmin|checkPermission|authorities|permissions|client_id|tenantId|redirect_uri|keycloak|cognito|msalConfig)([^a-zA-Z0-9_]|$)" \
        "$OUT_DIR/resultados/03_roles_permisos_y_auth.txt" 3

    # 4. Storage, Cookies y Mensajería Cross-Origin (postMessage / BroadcastChannel)
    search_ctx "(^|[^a-zA-Z0-9_])(localStorage|sessionStorage|indexedDB|document\.cookie|CookieService|postMessage|BroadcastChannel)([^a-zA-Z0-9_]|$)|addEventListener[[:space:]]*\([[:space:]]*['\"]message['\"]" \
        "$OUT_DIR/resultados/04_storage_cookies_y_postmessage.txt" 1

    # 5. Observación pasiva de Sinks DOM y ejecución dinámica en cliente
    search_ctx "(innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|bypassSecurityTrust(Html|Script|ResourceUrl|Url)|v-html|(^|[^a-zA-Z0-9_])eval[[:space:]]*\(|new[[:space:]]+Function[[:space:]]*\()" \
        "$OUT_DIR/resultados/05_sinks_dom_y_ejecucion.txt" 1

    # 6. Secretos, Tokens, Variables de Entorno y Configuraciones Cloud
    search_ctx "(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|ghp_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{20,}|glpat-[0-9A-Za-z_-]{20,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|-----BEGIN[[:space:]]+[A-Z ]*PRIVATE[[:space:]]+KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}|firebaseio\.com|supabase\.co|s3[.-][a-z0-9-]*\.amazonaws\.com|ingest\.sentry\.io|process\.env\.[A-Z0-9_]+|import\.meta\.env\.[A-Z0-9_]+|(api_?key|client_?secret|app_?secret|access_?token|authDomain|databaseURL|private_?key)[[:space:]]*[:=][[:space:]]*['\"][^'\"]{8,}['\"])" \
        "$TMP_DIR/sec_raw.txt" 2
    grep -vE 'data:(image|font|audio|application/font)' "$TMP_DIR/sec_raw.txt" \
        > "$OUT_DIR/resultados/06_secretos_tokens_y_env.txt" 2>/dev/null || true

    # 7. Dominios, Subdominios e Infraestructura Interna (RFC1918 / .corp / .local / .internal)
    local extra_html=()
    [ -s "$OUT_DIR/index.html" ] && extra_html+=("$OUT_DIR/index.html")
    search_tokens "https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:[0-9]{2,5})?" "$TMP_DIR/urls_hosts.txt" "${scan_files[@]}" ${extra_html[@]+"${extra_html[@]}"}
    search_tokens "((https?://)?(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|localhost)(:[0-9]{2,5})?|[a-zA-Z0-9._-]+\.(internal|corp|intranet|lan|local)(:[0-9]{2,5})?)" \
        "$TMP_DIR/internal_hosts.txt" "${scan_files[@]}" ${extra_html[@]+"${extra_html[@]}"}

    {
        printf '# 1. Dominios y Subdominios Referenciados\n'
        sed -E 's~^https?://~~; s~/.*$~~' "$TMP_DIR/urls_hosts.txt" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort -u \
            | grep -vE '^(www\.w3\.org|schemas\.|reactjs\.org|angular\.io|angular\.dev|vuejs\.org|developer\.mozilla\.org|npmjs\.com|github\.com|example\.com)$' \
            | while IFS= read -r h; do
                [ -z "$h" ] && continue
                if is_in_scope "https://$h"; then
                    printf '[EN_ALCANCE] %s\n' "$h"
                else
                    printf '[EXTERNO]    %s\n' "$h"
                fi
            done
        printf '\n# 2. IPs Privadas RFC1918 y Hosts Internos Detectados\n'
        cat "$TMP_DIR/internal_hosts.txt" 2>/dev/null || true
    } > "$OUT_DIR/resultados/07_dominios_subdominios_e_ips.txt"

    # 8. Assets, Especificaciones OpenAPI, Correos Corporativos y Comentarios TODO/FIXME
    {
        printf '# 1. Referencias a Archivos Estáticos y Especificaciones API\n'
        search_tokens "['\"](/?assets/[^'\"?[:space:]]+|[^'\"[:space:]]+\.(swagger|openapi)\.json|[^'\"[:space:]]+\.(pdf|xlsx|csv|yaml|yml|sql|env|bak))['\"]" \
            "$TMP_DIR/assets_found.txt" "${scan_files[@]}" ${extra_html[@]+"${extra_html[@]}"}
        cat "$TMP_DIR/assets_found.txt" 2>/dev/null || true

        printf '\n# 2. Correos Electrónicos Referenciados en Código\n'
        search_tokens "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,10}" "$TMP_DIR/emails_found.txt" "${scan_files[@]}"
        grep -viE '@(example\.com|test\.com|domain\.com|email\.com|[0-9]+x\.png)' "$TMP_DIR/emails_found.txt" 2>/dev/null || true

        printf '\n# 3. Notas de Desarrollo (TODO / FIXME / HACK / SECURITY) en Código\n'
        search_ctx "(//|/\*)[[:space:]]*(TODO|FIXME|HACK|XXX|BUG|SECURITY|WORKAROUND)[:[:space:]]" "$TMP_DIR/todos_found.txt" 0
        cat "$TMP_DIR/todos_found.txt" 2>/dev/null || true
    } > "$OUT_DIR/resultados/08_assets_comentarios_y_metadatos.txt"

    return 0
}

# ==============================================================================
# FASE 7: Archivos Estándar, Metadatos Well-Known y Configuraciones Runtime
# ==============================================================================
fetch_extra_file() {
    local extra="$1"
    local url
    if [[ "$extra" == .* ]] || [ "$extra" = "robots.txt" ] || [ "$extra" = "sitemap.xml" ]; then
        url=$(resolve_url "/$extra" "$BASE_DIR")
    else
        url=$(resolve_url "$extra" "$BASE_DIR")
    fi
    [ -z "$url" ] && return 0

    local safe_name
    safe_name=$(printf '%s' "$extra" | tr '/' '_')
    local out_f="$OUT_DIR/resultados/extra_${safe_name}"
    local hdr_f="$TMP_DIR/extrahdr_${safe_name}_$$.txt"
    local e_code e_ctype e_bytes e_redirs e_rc e_eff

    IFS='|' read -r e_code e_ctype e_bytes e_redirs e_rc e_eff < <(
        http_fetch "EXTRA_FILE" "$url" "$out_f" "$hdr_f"
    )
    rm -f "$hdr_f"

    if [ "$e_rc" -eq 0 ] && is_valid_extra "$extra" "$out_f" "$e_code" "$e_ctype"; then
        record_trace "EXTRA_FILE" "$e_code" "$e_rc" "$e_ctype" "$e_bytes" "ENCONTRADO_VALIDO" "$url" "$e_eff"
        log_ok "Archivo expuesto verificado: $url ($e_bytes bytes)"
    else
        [ "$e_rc" -eq 0 ] && [ "$e_code" != "401" ] && [ "$e_code" != "403" ] && [ "$e_code" != "429" ] \
            && record_trace "EXTRA_FILE" "$e_code" "$e_rc" "$e_ctype" "$e_bytes" "AUSENTE_O_FALLBACK" "$url" "$e_eff"
        rm -f "$out_f"
    fi
    return 0
}
export -f fetch_extra_file

phase_standard_files() {
    local extras=(
        "robots.txt"
        "sitemap.xml"
        ".well-known/security.txt"
        ".well-known/openid-configuration"
        ".well-known/assetlinks.json"
        ".well-known/apple-app-site-association"
        "manifest.webmanifest"
        "assets/public/site.webmanifest"
        "assets/config.json"
        "assets/app-config.json"
        "assets/env.json"
        "config.json"
        "swagger.json"
        "openapi.json"
    )

    printf '%s\0' "${extras[@]}" \
        | xargs -0 -n 1 -P "$MAX_JOBS" "$BASH" -c 'fetch_extra_file "$1"' _ || true

    # Extraer rutas listadas en robots.txt y sitemap.xml si existen
    if [ -s "$OUT_DIR/resultados/extra_robots.txt" ] || [ -s "$OUT_DIR/resultados/extra_sitemap.xml" ]; then
        {
            if [ -s "$OUT_DIR/resultados/extra_robots.txt" ]; then
                printf '# Directivas en robots.txt\n'
                grep -iE '^[[:space:]]*(disallow|allow|sitemap)[[:space:]]*:' "$OUT_DIR/resultados/extra_robots.txt" || true
                printf '\n'
            fi
            if [ -s "$OUT_DIR/resultados/extra_sitemap.xml" ]; then
                printf '# URLs en sitemap.xml\n'
                grep -oE '<loc>[^<]+</loc>' "$OUT_DIR/resultados/extra_sitemap.xml" | sed -E 's~</?loc>~~g' || true
            fi
        } > "$OUT_DIR/resultados/00_rutas_robots_sitemap.txt"
    fi
    return 0
}

# ==============================================================================
# FASE 8: Inventario SHA-256, Diagnóstico Consolidado de Errores y Reporte Final
# ==============================================================================
calc_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" 2>/dev/null | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" 2>/dev/null | awk '{print $1}'
    elif [ "$HAS_OPENSSL" -eq 1 ]; then
        openssl dgst -sha256 "$file" 2>/dev/null | awk '{print $NF}'
    else
        cksum "$file" 2>/dev/null | awk '{print "cksum:"$1}'
    fi
}

phase_report_and_hashes() {
    flush_spools
    REPORT_DONE=1

    local js_analyzed sm_count src_recovered deps_count ext_no_sri missing_hdrs cookie_risks extra_found err_total warn_total
    js_analyzed=$(find "$OUT_DIR/js" -maxdepth 1 -type f \( -name "*.js" -o -name "*.mjs" \) ! -name "raw_*" 2>/dev/null | wc -l | tr -d ' ')
    sm_count=$(wc -l < "$OUT_DIR/resultados/00_sourcemaps_expuestos.txt" 2>/dev/null | tr -d ' ')
    src_recovered=$(find "$OUT_DIR/codigo_fuente" -type f ! -path "*/_vendor/*" 2>/dev/null | wc -l | tr -d ' ')
    deps_count=0
    [ -s "$OUT_DIR/resultados/00_dependencias_terceros.txt" ] && deps_count=$(wc -l < "$OUT_DIR/resultados/00_dependencias_terceros.txt" | tr -d ' ')
    ext_no_sri=0
    [ -s "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt" ] && ext_no_sri=$(grep -c '^\[FALTA_SRI\]' "$OUT_DIR/resultados/00_scripts_externos_y_sri.txt" 2>/dev/null || printf '0')
    missing_hdrs=0
    [ -s "$OUT_DIR/resultados/00_cabeceras_cookies_cors.txt" ] && missing_hdrs=$(grep -c '^\[AUSENTE\]' "$OUT_DIR/resultados/00_cabeceras_cookies_cors.txt" 2>/dev/null || printf '0')
    cookie_risks=0
    [ -s "$OUT_DIR/resultados/00_cabeceras_cookies_cors.txt" ] && cookie_risks=$(grep -c '^\[RIESGO\]' "$OUT_DIR/resultados/00_cabeceras_cookies_cors.txt" 2>/dev/null || printf '0')
    extra_found=$(find "$OUT_DIR/resultados" -maxdepth 1 -type f -name "extra_*" 2>/dev/null | wc -l | tr -d ' ')

    err_total=$(awk -F'\t' 'NR>1 && $2=="ERROR"{c++} END{print c+0}' "$OUT_DIR/logs/diagnostics.tsv" 2>/dev/null)
    warn_total=$(awk -F'\t' 'NR>1 && $2=="WARN"{c++} END{print c+0}' "$OUT_DIR/logs/diagnostics.tsv" 2>/dev/null)

    local end_epoch total_dur
    end_epoch=$(date +%s)
    total_dur=$((end_epoch - START_EPOCH))

    local report_md="$OUT_DIR/reporte_auditoria.md"
    {
        printf '# Reporte Ejecutivo de Reconocimiento y Auditoría SPA (v%s)\n\n' "$VERSION"
        printf '| Indicador | Resultado |\n|---|---|\n'
        printf '| **Objetivo solicitado** | `%s` |\n' "$TARGET_URL"
        printf '| **URL efectiva final** | `%s` (HTTP `%s`) |\n' "$EFFECTIVE_URL" "$IDX_CODE"
        printf '| **Inicio UTC / Duración** | `%s` (%ss) |\n' "$START_UTC" "$total_dur"
        printf '| **Bundles / Scripts JS analizados** | `%s` |\n' "$js_analyzed"
        printf '| **Source Maps expuestos** | `%s` |\n' "$sm_count"
        printf '| **Archivos de código fuente reconstruidos** | `%s` (en `codigo_fuente/`) |\n' "$src_recovered"
        printf '| **Dependencias de terceros identificadas** | `%s` |\n' "$deps_count"
        printf '| **Scripts externos sin SRI** | `%s` |\n' "$ext_no_sri"
        printf '| **Cabeceras de seguridad ausentes** | `%s / 8` |\n' "$missing_hdrs"
        printf '| **Cookies con banderas faltantes** | `%s` |\n' "$cookie_risks"
        printf '| **Manifiestos / Archivos extra expuestos** | `%s` |\n' "$extra_found"
        printf '| **Incidencias registradas** | `%s` errores / `%s` advertencias |\n\n' "$err_total" "$warn_total"

        printf '## 1. Estado de Ejecución por Fase\n\n'
        printf '| Fase | Descripción | Estado | Tiempo |\n|---|---|---|---|\n'
        awk -F'\t' 'NR>1 { printf "| `%s` | %s | `%s` | %ss |\n", $1, $2, $3, $4 }' "$OUT_DIR/logs/phases.tsv"

        printf '\n## 2. Evidencia de Inteligencia Estática Recolectada\n\n'
        printf '| Archivo de resultados | Líneas / Hallazgos |\n|---|---|\n'
        local rf
        for rf in "$OUT_DIR/resultados"/*.txt; do
            [ -e "$rf" ] || continue
            printf '| `resultados/%s` | %s |\n' "$(basename "$rf")" "$(wc -l < "$rf" | tr -d ' ')"
        done

        if [ "$extra_found" -gt 0 ]; then
            printf '\n## 3. Archivos Estándar, Estados y Manifiestos Capturados\n\n'
            local ef
            for ef in "$OUT_DIR/resultados"/extra_*; do
                [ -e "$ef" ] || continue
                printf '* `resultados/%s` (%s bytes)\n' "$(basename "$ef")" "$(wc -c < "$ef" | tr -d ' ')"
            done
        fi

        printf '\n## 4. Diagnóstico de Errores, Causas y Cómo Solucionarlos\n\n'
        if [ "$err_total" -eq 0 ] && [ "$warn_total" -eq 0 ]; then
            printf 'No se registraron errores ni advertencias durante toda la ejecución.\n'
        else
            printf '| Severidad | Código | Fase | Ocurrencias | Ejemplo / Detalle | Cómo solucionarlo |\n'
            printf '|---|---|---|---|---|---|\n'
            awk -F'\t' '
                NR > 1 {
                    key = $2 FS $3 FS $4
                    count[key]++
                    if (!(key in sample)) {
                        res = $5; det = $6; fix = $7
                        gsub(/\|/, "/", res); gsub(/\|/, "/", det); gsub(/\|/, "/", fix)
                        if (length(res) > 55) res = substr(res, 1, 52) "..."
                        sample[key] = det " (`" res "`)"
                        remed[key] = fix
                        sev[key] = $2; cod[key] = $3; ph[key] = $4
                        order[++n] = key
                    }
                }
                END {
                    for (i = 1; i <= n; i++) {
                        k = order[i]
                        printf "| **%s** | `%s` | `%s` | %d | %s | %s |\n", sev[k], cod[k], ph[k], count[k], sample[k], remed[k]
                    }
                }
            ' "$OUT_DIR/logs/diagnostics.tsv"
        fi
    } > "$report_md"

    # Generar inventario criptográfico SHA-256 de todos los artefactos recolectados
    log_info "Calculando inventario de integridad SHA-256 de la evidencia..."
    local hash_manifest="$OUT_DIR/evidencia_sha256.txt"
    : > "$hash_manifest"
    while IFS= read -r -d '' art; do
        local rel_art="${art#$OUT_DIR/}"
        [ "$rel_art" = "evidencia_sha256.txt" ] && continue
        local h sz
        h=$(calc_sha256 "$art")
        sz=$(wc -c < "$art" | tr -d ' ')
        printf '%s  %10s bytes  %s\n' "$h" "$sz" "$rel_art" >> "$hash_manifest"
    done < <(find "$OUT_DIR" -type f -print0 2>/dev/null | sort -z)

    return 0
}

# ==============================================================================
# Orquestación secuencial garantizada de las 8 fases
# ==============================================================================
run_phase "FASE_1_TLS"    "Inspección Pasiva de Certificado TLS y SANs"          phase_tls_inspect
run_phase "FASE_2_ROOT"   "Documento Raíz, Redirecciones, Cabeceras y Cookies"   phase_root_and_headers
run_phase "FASE_3_HTML"   "Análisis Profundo HTML, Scripts Inline, SRI y Wave 1" phase_html_deep
run_phase "FASE_4_CHUNKS" "Manifiestos de Build, Service Workers y Lazy Chunks"  phase_manifests_and_chunks
run_phase "FASE_5_SRC"    "Extracción Segura de Código Fuente (Source Maps)"     phase_unpack_sources
run_phase "FASE_6_INTEL"  "Formateo y Extracción Contextualizada de Inteligencia" phase_static_intel
run_phase "FASE_7_EXTRAS" "Archivos Estándar, Well-Known y Configs Runtime"      phase_standard_files
run_phase "FASE_8_REPORT" "Inventario SHA-256, Diagnóstico y Reporte Ejecutivo"  phase_report_and_hashes

# --- Resumen final en consola ---
FINAL_ERRS=$(awk -F'\t' 'NR>1 && $2=="ERROR"{c++} END{print c+0}' "$OUT_DIR/logs/diagnostics.tsv" 2>/dev/null)
FINAL_WARNS=$(awk -F'\t' 'NR>1 && $2=="WARN"{c++} END{print c+0}' "$OUT_DIR/logs/diagnostics.tsv" 2>/dev/null)
FINAL_SRC=$(find "$OUT_DIR/codigo_fuente" -type f ! -path "*/_vendor/*" 2>/dev/null | wc -l | tr -d ' ')

printf '\n' >&2
log_ok "Reconocimiento finalizado de punta a punta."
log_info "Reporte y guía de remediación: $OUT_DIR/reporte_auditoria.md"
log_info "Código fuente reconstruido:    $OUT_DIR/codigo_fuente/ ($FINAL_SRC archivos propios)"
log_info "Inventario de integridad:      $OUT_DIR/evidencia_sha256.txt"
log_info "Bitácora de red / diagnósticos: $OUT_DIR/logs/http_trace.tsv | $OUT_DIR/logs/diagnostics.tsv"

if [ "$FINAL_ERRS" -gt 0 ] || [ "$FINAL_WARNS" -gt 0 ]; then
    printf '%s[!] Resumen de incidencias (%s errores, %s advertencias) — revisa la Sección 4 de reporte_auditoria.md:%s\n' \
        "$C_YLW" "$FINAL_ERRS" "$FINAL_WARNS" "$C_RST" >&2
    awk -F'\t' '
        NR > 1 {
            k = $2 "|" $3
            c[k]++
            if (!(k in fix)) { fix[k] = $7; sev[k] = $2; cod[k] = $3; ord[++n] = k }
        }
        END {
            for (i = 1; i <= n; i++) {
                k = ord[i]
                printf "    - [%s] %s (%dx): %s\n", sev[k], cod[k], c[k], fix[k]
            }
        }
    ' "$OUT_DIR/logs/diagnostics.tsv" >&2
fi

exit 0
