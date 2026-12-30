# Guía de operación del plano de gestión de sotOs

Para quien instala y opera el host del laboratorio: el daemon `sothostd`, su flota de VM y lo que cuelga de eso. El diseño y sus límites están en [`management-plane.md`](management-plane.md); esto es el **cómo**.
Todo lo que dice «medido» salió de una corrida real en una máquina de 15 GiB con KVM; los números de otra máquina serán otros.

## 1 · Qué hace falta

| Cosa | Para qué | Si falta |
|---|---|---|
| Linux con **KVM** (`/dev/kvm` escribible) | las VM (el perfil de CPU por celda es una función de KVM) | `sudo usermod -aG kvm $USER` y volver a entrar |
| `qemu-system-x86_64`, `qemu-img` | las VM y su overlay | `sudo apt install qemu-system-x86 qemu-utils` |
| `openssl`, `python3` ≥ 3.11 | la PKI (`sothostd-pki`) | `sudo apt install openssl python3` |
| `cargo` (solo para compilar) | el daemon | <https://rustup.rs>, o instalar un binario ya compilado con `--no-build` |
| Las **imágenes del invitado** (`kernel-x86_64-pc99`, `sotOs-root-image-x86_64-pc99`, `sotfs.img`) | lo que corre en la VM | `just build` en el repositorio |

**Memoria (lo que más importa al dimensionar).** Un invitado **no arranca con menos de 4 GiB** (probado: 1 y 2 GiB no levantan el canal de control) y una vez arrancado ocupa **~2,2 GiB reales** del host. En una máquina de 15 GiB caben **tres** a la vez
(con tres corriendo quedaron ~3,5 GiB libres si se lanzan con ~9,8 GB libres). El daemon se niega a arrancar una VM que no cabe (`no hay memoria para otra VM…`): exige que haya libre el `fleet.reserve_pct` % de la RAM del invitado (el perfil del laboratorio usa 60, lo medido; el valor por omisión del código es 100: no sobreasignar nada) más `fleet.min_free_mb` de margen **más lo que las VM ya arrancadas todavía no ocuparon** (lo hace seguro lanzar varias de una vez). Con 8 GB libres entran dos, no tres; el inventario muestra cuánto pueden aún tomar las que ya corren.

## 2 · Instalar

```bash
tools/install-host.sh --dry-run          # mira qué haría, sin tocar nada
tools/install-host.sh --enable           # instala bajo ~/.local/share/sotos-lab, crea la PKI, escribe y habilita la unidad de systemd de usuario
```

Sin root, todo bajo tu HOME. Qué deja (y dónde):

| Ruta | Qué |
|---|---|
| `~/.local/share/sotos-lab/bin/sothostd`, `sothostd-pki` | el daemon y la herramienta de PKI |
| `~/.local/share/sotos-lab/etc/lab.toml` | el perfil de la instancia **por defecto** (y la configuración de la flota) |
| `~/.local/share/sotos-lab/share/templates/*.toml` | las plantillas de la flota (§4) |
| `~/.local/share/sotos-lab/images/` | las imágenes del invitado (la dorada `sotfs.img` se copia con reflink si el sistema de archivos lo admite) |
| `~/.local/state/sothostd/` | **el estado** (§5): PKI, auditoría, una carpeta por instancia |
| `~/.config/systemd/user/sothostd.service` | la unidad |

Al terminar muestra **una sola vez** el `.p12` de tu certificado de administrador y su contraseña. **Importalo en el navegador** y borrá la clave privada del host. Después: `https://127.0.0.1:8480/`.
Para que el daemon arranque sin sesión abierta: `loginctl enable-linger $USER`.

**Las VM sobreviven al daemon.** La unidad usa `KillMode=process` a propósito: `systemctl --user restart sothostd` **no mata** las VM, se readoptan (misma PID, mismos puertos). Con el modo por omisión de systemd (`control-group`) las mataría a todas.
Matar a QEMU a mano: `POST /api/v1/instances/<nombre>/vm/kill` (operator) o `kill <pid>` (el nombre del proceso es `sothostd-<instancia>`).

## 3 · Quién entra: usuarios, roles y certificados

Cada persona tiene un **certificado de cliente** y un rol en el **roster** (`<estado>/auth/roster.toml`): `viewer` (lee), `operator` (+ ciclo de vida, crear y clonar instancias, cambiar persona), `admin` (+ lo destructivo, el egreso, la auditoría, destruir).
El certificado **autentica** y el roster **autoriza**: sacar a alguien del roster lo deja afuera en la siguiente petición, aunque su certificado siga siendo válido.

```bash
S=~/.local/state/sothostd/auth
sothostd-pki issue  --dir $S --name ana --role viewer        # emite el certificado (crea ana.p12 con su contraseña, que se muestra una vez)
sothostd-pki list   --dir $S
sothostd-pki revoke --dir $S --name ana                      # fuera del roster; sus WebSockets abiertos se cierran en ≤ 2 s
sothostd-pki check  --dir $S                                 # permisos, vencimientos, la clave de la CA donde no debe
```

- **La clave de la CA** (`$S/ca/ca.key`) solo sirve para emitir. **Movela fuera del host** cuando termines de emitir (`check` te lo recuerda); si falta, `issue` te lo dice.
- Los certificados de cliente duran 90 días; el del servidor y la CA, más. Renovar = emitir otro (y revocar el viejo). **No hay renovación automática.**
- El roster debe ser **tuyo y `0600`** (y su carpeta `0700`): si otro usuario del host puede escribirlo, el daemon **se niega** a usarlo.
- Para alguien **sin acceso al host** (rol lector): le das su `.p12` y un túnel `ssh -L 8480:127.0.0.1:8480 host` desde una cuenta de túnel sin shell (`authorized_keys`: `restrict,port-forwarding,permitopen="127.0.0.1:8480"`). Esa receta **no se probó** en este laboratorio (no hay `sshd`); probala antes de confiar en ella.

## 4 · La flota: plantillas, lanzar, clonar, destruir

Una **plantilla** es un perfil de VM **sin nombre, sin MAC y con los reenvíos por número**, más una sección `[template]` (`description`, `persona`). Las cura **un admin en disco**; el operador solo elige una y un nombre.
Ya vienen `decoy-alpine`, `decoy-debian`, `decoy-fedora` (cada una aplica su persona al arrancar) y `sensor-aislado` (solo lectura, sin salida y **sin acceso al host**: `restrict`).

**Lo que una plantilla fija y el operador NO puede pedir por la API:** `control.write` (la capacidad de escribir en el guest), `net.egress` (`off` | `guarded` | `on`), `net.restrict`, la memoria y las rutas. Una plantilla con un campo que el daemon no entiende, o con `persona` sin
`control.write`, aparece en la lista **con su error** (no desaparece).

```bash
# desde el panel (sección «Flota»), o por la API:
curl … -X POST https://127.0.0.1:8480/api/v1/fleet/launch -H 'X-CSRF-Token: …' -d '{"template":"decoy-debian","count":3,"prefix":"deb"}'     # tres instancias, arrancadas, en una acción
curl … -X POST …/api/v1/instances/deb-03/clone -d '{"name":"deb-clon","snapshot":"estable","start":true}'                                         # clon desde un snapshot (la origen, DETENIDA)
curl … -X DELETE …/api/v1/instances/deb-clon -d '{"confirm":"deb-clon"}'                                                                       # destruir (admin; detenida; repetir el nombre)
```

- **Cada instancia** tiene su carpeta `<estado>/<nombre>/`, su MAC y sus puertos del pool `fleet.port_base..+port_count` (siempre en `127.0.0.1`), distintos entre sí. Las rutas de siempre (`/api/v1/vm`…) son las de la instancia **por defecto**; para otra:
  `/api/v1/instances/<nombre>/vm`… (la página: `/?instance=<nombre>`).
- **Lanzar es todo o nada en los nombres** (si alguno existe, no se crea ninguno) y respeta `fleet.max_instances`; el arranque puede fallar por instancia (memoria) y se informa en la respuesta.
  Los nombres son `<prefijo>-01`, `-02`…; **con `count` 1 y un prefijo, la instancia se llama exactamente como el prefijo** (sin `-01`). La persona de la plantilla se aplica cuando el invitado ya puede recibir la escritura (hasta `fleet.persona_wait_s`, 120 s por omisión);
  si no llega, queda en la auditoría como `fleet.template_config` con `ok: false` y la instancia sigue con la persona que tenga.
- **Un clon es el MISMO invitado**: mismo hostname (medido) y, por construcción, el mismo estado de disco y de memoria del snapshot, así que cualquier otro identificador que el invitado guarde también se repite (no lo medí uno por uno). Dos clones vivos a la vez son dos máquinas con la misma identidad; si el atacante las compara, es un indicio. Para un señuelo distinto, lanzar desde la plantilla, no clonar.
- **Clonar** copia el overlay (con los snapshots adentro), le da otra identidad de red, y en el **primer arranque** restaura el snapshot elegido: el clon continúa desde ese instante del invitado (mismo hostname, misma persona). La origen tiene que estar detenida.
- **Destruir borra el overlay, los snapshots y la telemetría**; solo borra lo que la flota creó (hay una marca `fleet.json`). La instancia por defecto no se destruye por la API.

## 5 · Dónde está cada cosa (el estado)

```
~/.local/state/sothostd/
├── auth/                  PKI: ca.crt, server.{crt,key}, roster.toml, ca/ca.key (mover afuera), issued/<usuario>/…
├── audit.log              la auditoría de TODA la flota: hash encadenado, cada entrada dice QUIÉN y a qué instancia
├── templates/             plantillas locales (las del perfil pisan a estas si se llaman igual)
└── <instancia>/           overlay.qcow2 · instance.json · profile.toml · fleet.json · control.sock · qmp.sock · console.sock · qemu.log · qemu.pid
                           audit-NNNN.ndjson (uno por arranque) · telemetry.sqlite · export/ · scenarios/
```

- **Verificar la auditoría:** `sothostd audit-verify ~/.local/state/sothostd/audit.log` (y guardá el `head` afuera: una cola truncada no se detecta con la cadena sola).
- **Respaldo:** con las VM **detenidas**, copiar `~/.local/state/sothostd/` entero (preserva permisos: `cp -a`/`tar --preserve-permissions`). Los overlays son qcow2 sobre la imagen dorada: restaurar sin **la misma** dorada no sirve (abajo).

## 6 · Actualizar

- **El daemon:** `tools/install-host.sh` de nuevo (idempotente: actualiza binario, plantillas y unidad; **no** toca la PKI ni el estado) y `systemctl --user restart sothostd` (las VM siguen y se readoptan).
- **Las imágenes del invitado** (después de un `just build`): el daemon **se niega a arrancar** una instancia cuyo overlay se creó sobre otra dorada (`la imagen dorada … CAMBIO…`): un overlay sobre una base distinta es un disco inconsistente. Para esa instancia:
  `POST …/vm/start {"fresh":true}` (admin: recrea el overlay y **pierde snapshots y estado del disco**) o destruirla y relanzarla.

## 7 · Antes de exponerlo a otra persona (lista de verificación)

1. El panel escucha **solo** en `127.0.0.1`; el acceso remoto es un túnel/VPN que termina ahí. No hay un flag para saltearlo.
2. **`ca.key` fuera del host.** `sothostd-pki check` sin observaciones.
3. **Con la salida en `guarded` o `on`, el loopback del host es alcanzable desde el señuelo** (`10.0.2.2` es el `127.0.0.1` del host). Con `off`, que es como nacen las plantillas entregadas, no (S-032; hasta el 2026-12-30 quedaba abierto por `127.0.0.1`, S-060: actualizá los señuelos anteriores). El panel está protegido por mTLS, pero **cualquier otro servicio en el loopback** (OpenSearch, MISP, una base de datos) no. O no corras otros servicios en ese host mientras haya señuelos con
   egreso, o usá `net.restrict = true` (a costa del egreso real: `sensor-aislado`).
4. `net.egress = "on"` deja salir **tráfico real** desde el señuelo: es una decisión, no un valor por defecto. Ninguna plantilla entregada lo hace.
5. La contraseña del operador de la consola (`sotdeception` por omisión, compilada en la imagen) es un default documentado: cambiala con `tools/opcred-gen` y `SOTOS_OP_PW`. La consola con teclado (`console.input`) es solo del admin y nace apagada.
6. Un **pentest** hecho por alguien ajeno al código (paquete en `docs/pentest/`) está pendiente; hasta entonces, tratalo como un laboratorio de confianza.

## 8 · Cuando algo no anda

| Síntoma | Causa más probable | Qué hacer |
|---|---|---|
| El daemon no arranca: `no hay una PKI utilizable` / `falta …/roster.toml` | primera vez, o se movió el estado | `sothostd-pki init --dir <estado>/auth` y `issue` |
| `la clave privada … permisos 640; tiene que ser 0600` / `el roster … otros usuarios pueden escribirlo` | permisos | `chmod 600 <archivo>`, `chmod 700 <carpeta>` |
| Todas las peticiones dan `503 roster_invalid` | `roster.toml` roto (a mano) | corregirlo; mientras esté roto **nadie** entra |
| El navegador no deja entrar / pide certificado y no hay | no se importó el `.p12` | importarlo (contraseña mostrada al emitirlo); `https://127.0.0.1:8480/` (no `http`) |
| `403 unknown_identity` | el certificado es válido pero no está en el roster (o lo revocaron) | `sothostd-pki issue`/`list` |
| `403 forbidden_role` | el rol no alcanza para esa operación (la respuesta dice cuál hace falta) | otro usuario, o cambiar el rol en el roster |
| `no hay memoria para otra VM…` | el host no tiene RAM libre para otra más (el mensaje dice cuánta, y cuánto pueden aún tomar las ya arrancadas) | apagar otra instancia o cerrar otra carga del host; ajustar `fleet.reserve_pct` / `fleet.min_free_mb` solo sabiendo el riesgo: con el swap lleno, una VM más puede hacer que el kernel mate procesos |
| `ya existe una instancia (o un directorio)…` | nombre repetido, o un directorio ajeno con ese nombre en el estado | otro nombre; no se pisa nada |
| `no_capacity` | `fleet.max_instances` o el pool de puertos | destruir alguna; subir el tope |
| La VM arranca y `guest_unresponsive` durante minutos | memoria < 4 GiB en el perfil | `vm.memory_mb` ≥ 4096 |
| `429 rate_limited` | demasiadas escrituras de la misma identidad (20 de ráfaga, 2/s) | esperar el `Retry-After` |
| Un snapshot de otra instancia no está en el clon | se clonó sin pedir `snapshot` | clonar con `{"snapshot":"<tag>"}` |
| `hay 16 snapshots (el tope)` | cada snapshot guarda la RAM de la VM | borrar alguno |

## 9 · Desinstalar

```bash
tools/install-host.sh --uninstall            # quita binario, plantillas y unidad; CONSERVA el estado (PKI, auditoría, instancias)
tools/install-host.sh --uninstall --purge    # además BORRA el estado y las imágenes copiadas
```

## 10 · Lo que esta guía no cubre

Varios hosts (cada uno es un `sothostd` con su PKI; no hay un panel común entre hosts: ver [`libvirt-evaluation.md`](libvirt-evaluation.md)), multi-tenant (fuera de alcance), alta disponibilidad del daemon, y la renovación automática de certificados.
