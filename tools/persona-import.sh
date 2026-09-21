#!/usr/bin/env bash
# lucAs · IMPORTAR BINARIOS REALES DE LOS REPOS OFICIALES DE CADA DISTRO
#
# Una persona de deception solo sirve si lo que corre es lo que la distro corre.
# Hasta aca los binarios se traian a mano, con un `podman run` improvisado por
# vez, y el arbol quedaba con cuarenta archivos sin una sola linea que dijera de
# donde salieron.  Eso rompe las tres cosas a la vez:
#
#   TRAZABILIDAD · nadie puede decir de que paquete y version es `debian-ps`,
#     ni reproducir el archivo, ni saber si hay que actualizarlo cuando sale un
#     CVE.  Un binario sin procedencia es un binario que nadie puede auditar.
#   SEGURIDAD · un `curl | cp` no verifica nada.  Aca la descarga la hace el
#     GESTOR DE LA PROPIA DISTRO dentro de su imagen oficial, que valida la
#     firma GPG del indice y del paquete como lo hace en cualquier maquina; y
#     ademas se verifica el archivo instalado contra las sumas del paquete.
#   DECEPTION · un binario de otra distro, o de otra version, es un tell.  La
#     version queda ANOTADA, asi que se puede contrastar con lo que la persona
#     dice ser (`bash 5.2.37` en Debian 13 es coherente; en Leap 15.6 no).
#
# LO QUE SE GUARDA, Y DONDE
#
#   src/test/sotOs-glibc-dyn/bin/<os_id>-<binario>   el ejecutable
#   src/test/sotOs-glibc-dyn/lib/x86_64-linux-gnu/   su cierre de bibliotecas
#   src/test/personas/<os_id>.manifest               LA PROCEDENCIA
#
# El manifiesto NO se empaqueta en la imagen: es un artefacto de construccion.
# Si viajara dentro de la caja seria el tell mas caro de todos — un archivo que
# enumera exactamente que se falsifico.
#
# Uso:
#   tools/persona-import.sh debian ps:procps free:procps df:coreutils
#   tools/persona-import.sh fedora rpm:rpm ls:coreutils
#   tools/persona-import.sh opensuse-leap zypper:zypper
#
#   <binario>[:<paquete>]  · el paquete es opcional si se llama igual
#
# Exit: 0 = importado, 1 = fallo de verificacion, 2 = falta podman/argumentos
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2

OS_ID="${1:-}"; shift || true
[ -n "$OS_ID" ] && [ $# -gt 0 ] || {
    sed -n '/^# Uso:/,/^#$/p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
command -v podman >/dev/null || { echo "[import] falta podman"; exit 2; }

# ── LA IMAGEN OFICIAL DE CADA DISTRO ────────────────────────────────────────
# Esta aqui y no en el catalogo de personas (src/lucas/persona_session.c) a
# proposito: el catalogo describe QUE DICE SER la caja, que es lo que el
# atacante ve.  De donde sacamos los binarios es una decision de construccion y
# no tiene por que coincidir — ni tiene sentido que viaje dentro del sistema.
case "$OS_ID" in
  debian)        IMG="docker.io/library/debian:13-slim";               FAM=deb ;;
  ubuntu)        IMG="docker.io/library/ubuntu:24.04";                 FAM=deb ;;
  fedora)        IMG="quay.io/fedora/fedora:42";                       FAM=rpm ;;
  opensuse-leap) IMG="registry.opensuse.org/opensuse/leap:15.6";       FAM=zyp ;;
  alpine)        IMG="docker.io/library/alpine:3.20";                  FAM=apk ;;
  *) echo "[import] no conozco la imagen oficial de «$OS_ID»"
     echo "[import] agregala al case de $0 · y que el os_id sea el del catalogo"
     exit 2 ;;
esac

OUT_BIN="src/test/sotOs-glibc-dyn/bin"
OUT_LIB="src/test/sotOs-glibc-dyn/lib/x86_64-linux-gnu"
MANIFEST="src/test/personas/${OS_ID}.manifest"
mkdir -p "$OUT_BIN" "$OUT_LIB" "$(dirname "$MANIFEST")"

STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT

echo "[import] persona=$OS_ID · imagen=$IMG · familia=$FAM"
echo "[import] pedidos: $*"

# EL DIGEST DE LA IMAGEN · sin esto «debian:13-slim» es una etiqueta movil y la
# procedencia no sirve para reproducir nada.
DIGEST="$(podman image inspect "$IMG" --format '{{index .RepoDigests 0}}' 2>/dev/null)"
[ -n "$DIGEST" ] && echo "[import] (imagen ya local · $DIGEST)"

# ── EL TRABAJO, DENTRO DE LA IMAGEN DE LA DISTRO ────────────────────────────
#
# Todo pasa adentro: la instalacion la hace el gestor de la distro contra sus
# repos firmados, y de aca solo salen archivos + lineas de texto.  El host no
# descarga nada ni ejecuta nada de lo descargado.
cat > "$STAGE/inside.sh" <<'INNER'
#!/bin/sh
set -u
FAM="$1"; shift
OUT=/out

say(){ printf '%s\n' "$*"; }
prov(){ printf 'PROV\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6"; }

case "$FAM" in
 deb)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1
    pkg_install(){ apt-get install -y --no-install-recommends "$1" >/dev/null 2>&1; }
    # dpkg conoce las rutas con el prefijo /usr (usr-merge) · `ldd` las
    # devuelve sin el, asi que preguntar solo por lo que dio ldd dejaba a TODAS
    # las bibliotecas sin paquete y sin version en el manifiesto — procedencia
    # vacia, que es como no tenerla.
    pkg_of(){ for c in "$1" "/usr${1#/usr}" "$(readlink -f "$1" 2>/dev/null)"; do
                  [ -n "$c" ] || continue
                  # `dpkg -S` puede contestar una linea de DIVERSION —
                  # «diversion by libtirpc3t64 from: /ruta»— para archivos que
                  # otro paquete redirige.  Tomarla como nombre de paquete metia
                  # esa frase entera en el manifiesto y corria las columnas, asi
                  # que el sha256 quedaba en el campo equivocado y el portin de
                  # procedencia reportaba un cambio que no existia.
                  r=$(dpkg -S "$c" 2>/dev/null | grep -av "^diversion by" \
                      | head -1 | cut -d: -f1)
                  [ -n "$r" ] && { echo "$r"; return; }
              done; }
    pkg_ver(){ dpkg-query -W -f='${Version}' "$1" 2>/dev/null; }
    # dpkg -V verifica los archivos INSTALADOS contra las sumas del paquete.
    #
    # SE PREGUNTA POR EL ARCHIVO, NO POR EL PAQUETE.  Preguntar por el paquete
    # daba MISMATCH en TODO: las imagenes `slim` borran documentacion y locales
    # despues de instalar, asi que `dpkg -V` marca esos archivos como ausentes
    # aunque el binario que nos llevamos este intacto.  Un verificador que
    # contesta «mal» para todo no verifica nada — no distingue el caso que
    # importa, que es que ESTE archivo no sea el que el paquete firmo.
    pkg_verify(){ dpkg -V "$2" 2>/dev/null | awk '{print $NF}' | grep -qxF "$1" \
                  && echo MISMATCH || echo OK; }
    pkg_repo(){ apt-cache policy "$1" 2>/dev/null | awk '/\*\*\*/{got=1;next} got&&/http/{print $2; exit}'; }
    ;;
 rpm)
    pkg_install(){ dnf install -y --setopt=install_weak_deps=False "$1" >/dev/null 2>&1; }
    pkg_of(){ for c in "$1" "/usr${1#/usr}" "$(readlink -f "$1" 2>/dev/null)"; do
                  [ -n "$c" ] || continue
                  r=$(rpm -qf --qf '%{NAME}' "$c" 2>/dev/null) || continue
                  case "$r" in *"not owned"*|"") continue;; esac
                  echo "$r"; return
              done; }
    pkg_ver(){ rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}' "$1" 2>/dev/null; }
    # por ARCHIVO, no por paquete · ver el comentario del caso deb
    pkg_verify(){ rpm -V "$2" 2>/dev/null | awk '{print $NF}' | grep -qxF "$1" \
                  && echo MISMATCH || echo OK; }
    pkg_repo(){ rpm -q --qf '%{VENDOR}' "$1" 2>/dev/null; }
    ;;
 zyp)
    pkg_install(){ zypper -n --gpg-auto-import-keys install -y "$1" >/dev/null 2>&1; }
    pkg_of(){ for c in "$1" "/usr${1#/usr}" "$(readlink -f "$1" 2>/dev/null)"; do
                  [ -n "$c" ] || continue
                  r=$(rpm -qf --qf '%{NAME}' "$c" 2>/dev/null) || continue
                  case "$r" in *"not owned"*|"") continue;; esac
                  echo "$r"; return
              done; }
    pkg_ver(){ rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}' "$1" 2>/dev/null; }
    # por ARCHIVO, no por paquete · ver el comentario del caso deb
    pkg_verify(){ rpm -V "$2" 2>/dev/null | awk '{print $NF}' | grep -qxF "$1" \
                  && echo MISMATCH || echo OK; }
    pkg_repo(){ rpm -q --qf '%{VENDOR}' "$1" 2>/dev/null; }
    ;;
 apk)
    pkg_install(){ apk add --no-cache "$1" >/dev/null 2>&1; }
    pkg_of(){ apk info -W "$1" 2>/dev/null | awk '{print $NF}' | sed 's/-[0-9].*//'; }
    pkg_ver(){ apk info -v "$1" 2>/dev/null | head -1; }
    # apk no tiene un verificador por archivo equivalente · se anota como
    # NOVERIF en vez de mentir un OK.  Un «verificado» que no verifico nada es
    # peor que decir que no se pudo.
    pkg_verify(){ echo NOVERIF; }
    pkg_repo(){ echo "alpine"; }
    ;;
esac

command -v sha256sum >/dev/null 2>&1 || pkg_install coreutils >/dev/null 2>&1
LIBS=""

for spec in "$@"; do
    bin="${spec%%:*}"; want="${spec#*:}"
    [ "$want" = "$bin" ] && want="$bin"

    # ── PEDIR UNA BIBLIOTECA SUELTA ──────────────────────────────────────
    #
    # Hasta aca solo se podian pedir BINARIOS, y el cierre traia sus
    # bibliotecas.  Alcanzaba mientras todo lo necesario colgara de algun
    # ejecutable, y dejo de alcanzar con los stubs de compatibilidad de glibc:
    # `libpthread.so.0`, `libdl.so.2` y `librt.so.1` estan vacios desde 2.34, no
    # los pide ningun binario de Debian 13, y sin embargo las bibliotecas de
    # openSUSE (rpm, boost, procps) los nombran en su DT_NEEDED porque se
    # compilaron contra una glibc anterior.
    #
    # Sin ellos, el userland de SUSE no carga; con la glibc de SUSE, tampoco
    # (su libc 2.38 importa simbolos GLIBC_PRIVATE que solo exporta SU ld.so, y
    # el cargador que corre es el de Debian).  La salida correcta es la
    # compatibilidad hacia adelante de glibc: UNA sola glibc, la mas nueva, y
    # los stubs que las distros viejas nombran.
    # El CARGADOR va a bin/, no a lib/ · el binstore se arma con el glob de
    # bin/* y el kernel lo busca por `<os_id>-<nombre base>` (ver lucas_l1.c).
    # Tampoco empieza con «lib», asi que no calzaba en el patron de abajo.
    case "$bin" in
      ld-*.so|ld-*.so.*)
        for d in /lib64 /usr/lib64 /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib /usr/lib; do
            [ -e "$d/$bin" ] || continue
            owner="$(pkg_of "$d/$bin")"; [ -n "$owner" ] || owner="$want"
            ver="$(pkg_ver "$owner")"
            verif="$(pkg_verify "$d/$bin" "$owner")"
            repo="$(pkg_repo "$owner")"; [ -n "$repo" ] || repo="-"
            sum="$(sha256sum "$d/$bin" | cut -d' ' -f1)"
            cp -L "$d/$bin" "$OUT/bin-$bin"
            prov "bin/$bin" "$owner" "${ver:--}" "$verif" "$repo" "$sum"
            break
        done
        [ -e "$OUT/bin-$bin" ] || say "MISS	$bin	(cargador no encontrado)"
        continue ;;
    esac

    case "$bin" in
      lib*.so|lib*.so.*)
        for d in /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib64 /usr/lib64 /lib /usr/lib; do
            [ -e "$d/$bin" ] && { LIBS="$LIBS $d/$bin"; break; }
        done
        [ -e "$d/$bin" ] || { pkg_install "$want"
            for d in /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /lib64 /usr/lib64 /lib /usr/lib; do
                [ -e "$d/$bin" ] && { LIBS="$LIBS $d/$bin"; break; }
            done; }
        [ -e "$d/$bin" ] || say "MISS	$bin	(biblioteca no encontrada en «$want»)"
        continue ;;
    esac

    path="$(command -v "$bin" 2>/dev/null)"
    if [ -z "$path" ]; then
        pkg_install "$want"
        path="$(command -v "$bin" 2>/dev/null)"
    fi
    if [ -z "$path" ]; then say "MISS	$bin	(no se pudo instalar «$want»)"; continue; fi

    owner="$(pkg_of "$path")"; [ -n "$owner" ] || owner="$want"
    ver="$(pkg_ver "$owner")"
    ver="$(pkg_ver "$owner")"
    verif="$(pkg_verify "$path" "$owner")"
    repo="$(pkg_repo "$owner")"; [ -n "$repo" ] || repo="-"
    sum="$(sha256sum "$path" | cut -d' ' -f1)"

    cp -L "$path" "$OUT/bin-$bin"
    prov "bin/$bin" "$owner" "${ver:--}" "$verif" "$repo" "$sum"

    # el cierre · ldd sobre el binario, dos niveles
    for so in $(ldd "$path" 2>/dev/null | awk '/=>/ {print $3}'); do
        [ -f "$so" ] && LIBS="$LIBS $so"
        for so2 in $(ldd "$so" 2>/dev/null | awk '/=>/ {print $3}'); do
            [ -f "$so2" ] && LIBS="$LIBS $so2"
        done
    done
done

for so in $(printf '%s\n' $LIBS | sort -u); do
    b="$(basename "$so")"
    [ -f "$OUT/lib-$b" ] && continue
    owner="$(pkg_of "$so")"; [ -n "$owner" ] || owner="-"
    ver="$(pkg_ver "$owner")"
    verif="$(pkg_verify "$so" "$owner")"
    repo="$(pkg_repo "$owner")"; [ -n "$repo" ] || repo="-"
    sum="$(sha256sum "$so" | cut -d' ' -f1)"
    cp -L "$so" "$OUT/lib-$b"
    prov "lib/$b" "$owner" "${ver:--}" "$verif" "$repo" "$sum"
done
INNER
chmod +x "$STAGE/inside.sh"
mkdir -p "$STAGE/out"

podman run --rm -v "$STAGE:/work:z" -v "$STAGE/out:/out:z" "$IMG" \
    sh /work/inside.sh "$FAM" "$@" > "$STAGE/log" 2>&1
rc=$?
DIGEST="$(podman image inspect "$IMG" --format '{{index .RepoDigests 0}}' 2>/dev/null)"

grep -a '^MISS' "$STAGE/log" | sed 's/^/[import] /' || true
n_prov=$(grep -ac '^PROV' "$STAGE/log" || true)
if [ "$n_prov" -eq 0 ]; then
    echo "[import] NADA IMPORTADO (rc=$rc) · ultimas lineas del contenedor:"
    tail -8 "$STAGE/log" | sed 's/^/        /'
    exit 1
fi

# ── VERIFICACION EN EL HOST · el archivo que salio tiene que ser el que el
# contenedor dijo.  Es la costura entre los dos mundos y es donde una copia se
# puede corromper sin que nadie lo note.
fail=0
{
  echo "# lucAs · procedencia de los binarios de la persona «$OS_ID»"
  echo "# GENERADO por tools/persona-import.sh · no editar a mano"
  echo "#"
  echo "# Cada linea es un archivo que corre DENTRO de la caja y de donde salio."
  echo "# \`verif\` es lo que contesto el verificador del propio gestor de la"
  echo "# distro (dpkg -V / rpm -V) sobre el archivo instalado."
  echo "#"
  echo "# Este archivo NO se empaqueta en la imagen · un inventario de lo que se"
  echo "# falsifico, viajando dentro de la caja, seria el tell mas caro de todos."
  echo "#"
  echo "image	$IMG"
  echo "digest	${DIGEST:-(sin digest · imagen construida localmente)}"
  echo "imported	$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "#"
  printf '# %-50s %-22s %-26s %-7s %s\n' fixture paquete version verif sha256
} > "$MANIFEST.tmp"

# Quien es dueño de `libc.so.6` en esta imagen · ese paquete no se comparte
# entre personas (ver el enrutado mas abajo).  Se deduce, no se escribe.
LIBC_PKG="$(awk -F'\t' '$1=="PROV" && $2 ~ /libc\.so\.6$/ {print $3; exit}' "$STAGE/log")"
[ -n "$LIBC_PKG" ] && echo "[import] paquete de libc en esta imagen: $LIBC_PKG (no se comparte)"

while IFS=$'\t' read -r _tag kind owner ver verif repo sum; do
    case "$kind" in
      bin/*) src="$STAGE/out/bin-${kind#bin/}"; dst="$OUT_BIN/${OS_ID}-${kind#bin/}" ;;
      lib/*) src="$STAGE/out/lib-${kind#lib/}"; dst="$OUT_LIB/${kind#lib/}" ;;
      *) continue ;;
    esac
    [ -f "$src" ] || { echo "[import] FALTA el archivo de $kind"; fail=1; continue; }
    host_sum="$(sha256sum "$src" | cut -d' ' -f1)"
    if [ "$host_sum" != "$sum" ]; then
        echo "[import] SHA256 NO COINCIDE para $kind · el archivo se corrompio al salir"
        fail=1; continue
    fi
    if [ "$verif" = "MISMATCH" ]; then
        echo "[import] $kind · el verificador de la distro dice que el archivo NO"
        echo "[import]   coincide con lo que el paquete firmo · NO se importa"
        fail=1; continue
    fi
    [ "$verif" = "NOVERIF" ] && echo "[import] $kind · sin verificador por archivo en esta distro (anotado)"
    # ── UNA SOLA BIBLIOTECA PARA TODAS LAS PERSONAS ─────────────────────
    #
    # La caja tiene UN sysroot: las personas son por sesion, pero `libc.so.6`
    # es un archivo y solo puede ser uno.  Importar Fedora PISABA el
    # `libc.so.6` de Debian en silencio, y el manifiesto de Debian pasaba a
    # mentir — lo atrapo el portin de procedencia en la primera corrida.
    #
    # Asi que no se pisa.  Si otra persona ya reclamo ese archivo con otro
    # contenido, se conserva el que hay y se ANOTA de quien es: una persona
    # glibc corriendo con la glibc de otra es una aproximacion conocida, y una
    # aproximacion escrita es manejable.  Una silenciosa no.
    case "$kind" in lib/*)
        # ── UNA SOLA GLIBC, LA MAS NUEVA · LAS DEMAS NO SE TRAEN ────────────
        #
        # Primero se intento al reves —dar a cada persona SU glibc en
        # `lib/<os_id>/`— y no arranca ni el shell:
        #
        #   bash: symbol lookup error: /lib/x86_64-linux-gnu/libc.so.6:
        #         undefined symbol: __nptl_change_stack_perm, version GLIBC_PRIVATE
        #
        # Medido: el `libc.so.6` de openSUSE Leap (2.38) IMPORTA ese simbolo y
        # no lo define nadie — lo exporta el `ld.so` de su propia generacion, y
        # el cargador que corre la sesion es el de Debian.  Una glibc sin su
        # ld.so no es una glibc.
        #
        # La salida no es traer tambien el ld.so de cada distro: es que no hace
        # falta.  glibc es compatible HACIA ADELANTE — un binario compilado
        # contra 2.38 corre sobre 2.41.  Lo que no se puede es MEZCLAR piezas de
        # dos generaciones, que es lo que pasaba cuando el libpthread de SUSE
        # caia en el directorio compartido junto al libc de Debian.
        #
        # Asi que del paquete de libc se queda UNA sola version —la de quien
        # reclamo el `libc.so.6` compartido— y las demas no se traen.  Los stubs
        # vacios que las distros viejas nombran (libpthread/libdl/librt) se
        # piden explicitamente a esa misma persona, que es lo que garantiza que
        # sean de la misma generacion.
        if [ -n "${LIBC_PKG:-}" ] && [ "$owner" = "$LIBC_PKG" ]; then
            libc_owner=""
            for om in src/test/personas/*.manifest; do
                [ -f "$om" ] || continue
                grep -qa "^src/test/sotOs-glibc-dyn/lib/x86_64-linux-gnu/libc.so.6 " "$om" \
                    && libc_owner="$(basename "$om" .manifest)"
            done
            if [ "${IMPORT_OWN_LIBC:-0}" = "1" ]; then
                # ── LA PERSONA SE LLEVA SU PROPIA GLIBC ─────────────────────
                #
                # Solo con IMPORT_OWN_LIBC=1, y solo tiene sentido si ADEMAS se
                # trae su `ld-linux-x86-64.so.2`: una glibc sin su cargador no
                # arranca (el libc de Leap 15.6 importa __nptl_change_stack_perm
                # y lo exporta su ld.so, no el de Debian).  El kernel elige el
                # interprete por persona · ver lucas_l1.c.
                priv="src/test/sotOs-glibc-dyn/lib/${OS_ID}/x86_64-linux-gnu"
                mkdir -p "$priv"
                install -m 755 "$src" "$priv/${kind#lib/}"
                echo "[import] $kind es de $LIBC_PKG · va a lib/$OS_ID/ (glibc PROPIA)"
                printf '%-52s %-22s %-26s %-7s %s\n' "$priv/${kind#lib/}" \
                       "$owner" "$ver" "$verif" "$sum" >> "$MANIFEST.tmp"
                continue
            fi
            if [ -n "$libc_owner" ] && [ "$libc_owner" != "$OS_ID" ]; then
                echo "[import] $kind es de $LIBC_PKG · NO se trae (la glibc compartida es de «$libc_owner»)"
                continue
            fi
        fi
        owner_persona=""
        for om in src/test/personas/*.manifest; do
            [ -f "$om" ] || continue
            [ "$om" = "$MANIFEST" ] && continue
            other_sum="$(grep -a "^$dst " "$om" | awk '{print $NF}' | head -1)"
            [ -n "$other_sum" ] || continue
            owner_persona="$(basename "$om" .manifest)"
            if [ "$other_sum" != "$sum" ]; then
                # ── CHOCA · VA AL DIRECTORIO DE ESTA PERSONA ────────────────
                #
                # Antes se conservaba la del otro y se anotaba.  Eso alcanzaba
                # mientras las diferencias fueran cosmeticas, y dejo de alcanzar
                # apenas entraron binarios enlazados a OpenSSL: Debian pide
                # simbolos de 3.4 y la compartida era la 3.2.6 de Fedora, asi
                # que `openssl`, `curl` y `systemctl` de Debian morian con
                # «undefined symbol».
                #
                # Ahora cada persona puede tener SU version de una biblioteca en
                # `lib/<os_id>/x86_64-linux-gnu/`, y el kernel reescribe la ruta
                # a la suya antes de caer a la compartida (lucas_persona_rewrite).
                # La compartida sigue existiendo para todo lo que no choca, que
                # es la mayoria — duplicar el cierre entero de cada distro no
                # entra en la imagen.
                priv="src/test/sotOs-glibc-dyn/lib/${OS_ID}/x86_64-linux-gnu"
                mkdir -p "$priv"
                install -m 755 "$src" "$priv/${kind#lib/}"
                echo "[import] $kind choca con «$owner_persona» · va a lib/$OS_ID/"
                printf '%-52s %-22s %-26s %-7s %s\n' "$priv/${kind#lib/}" \
                       "$owner" "$ver" "$verif" "$sum" >> "$MANIFEST.tmp"
                continue 2
            fi
        done
        ;;
    esac
    install -m 755 "$src" "$dst"
    printf '%-52s %-22s %-26s %-7s %s\n' "$dst" "$owner" "$ver" "$verif" "$sum" >> "$MANIFEST.tmp"
    echo "[import] OK  $dst  ($owner $ver)"
done < <(grep -a '^PROV' "$STAGE/log")

if [ "$fail" -ne 0 ]; then
    echo "[import] hubo fallos de verificacion · el manifiesto NO se escribe"
    rm -f "$MANIFEST.tmp"; exit 1
fi

# se FUSIONA con lo que ya habia, sin duplicar · PERO solo lo que sigue existiendo.
#
# Sin el chequeo de existencia el manifiesto conservaba filas de archivos
# borrados, y eso no es un detalle de contabilidad: la lista de paquetes que
# contesta `rpm -qa` SALE de aqui (scripts/gen-persona-packages.sh).  Medido al
# reimportar openSUSE con el enrutado nuevo: `libdl.so.2`, `libpthread.so.0` y
# `librt.so.1` pasaron al directorio propio de la persona, y el manifiesto
# siguio afirmando que tambien estaban en el compartido — una procedencia
# declarada para un archivo que ya no esta. Una constancia que sobrevive a lo
# que describe es peor que no tenerla: se lee igual de segura.
if [ -f "$MANIFEST" ]; then
    grep -a '^src/' "$MANIFEST" | while read -r line; do
        f="${line%% *}"
        [ -e "$f" ] || continue
        grep -qa "^$f " "$MANIFEST.tmp" || echo "$line" >> "$MANIFEST.tmp"
    done
fi
mv "$MANIFEST.tmp" "$MANIFEST"
echo "[import] procedencia en $MANIFEST · $(grep -ac '^src/' "$MANIFEST") archivo(s)"
echo "[import] recorda: cmake build && just build (el glob de fixtures se evalua al configurar)"
