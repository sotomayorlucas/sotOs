//! Perfil declarativo de la VM (TOML) y armado de la linea de QEMU.
//!
//! El daemon NUNCA arma la linea de QEMU a mano ni acepta argumentos de QEMU del cliente: todo sale de un perfil que
//! pasa por `validate`.  Eso importa porque QEMU es un limite de seguridad (QMP es equivalente a root sobre la VM, y
//! desde ahi al host) y porque la linea de QEMU decide cosas que el engaño tiene que sostener -- por ejemplo, la MAC.
//!
//! Dos reglas que este modulo hace cumplir y que los gates del repo no cumplen:
//!   * `hostfwd` se enlaza SIEMPRE a un loopback salvo `net.expose = true`: QEMU, sin direccion, enlaza 0.0.0.0, y un
//!     `hostfwd=tcp::18022-:22` expone el SSH señuelo a toda la red del host.
//!   * el disco es SIEMPRE un overlay qcow2 por instancia sobre la imagen dorada: habilita los snapshots (QEMU solo los
//!     hace sobre qcow2) y evita que la VM escriba en `build/images/sotfs.img`.

use serde::Deserialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// `sun_path` mide 108 bytes en Linux (107 + NUL); QEMU no avisa claro cuando un socket no entra.
const UNIX_PATH_MAX: usize = 104;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub vm: VmCfg,
    pub boot: BootCfg,
    pub disk: DiskCfg,
    #[serde(default)]
    pub net: NetCfg,
    #[serde(default)]
    pub serial: SerialCfg,
    #[serde(default)]
    pub console: ConsoleCfg,
    #[serde(default)]
    pub control: ControlCfg,
    #[serde(default)]
    pub telemetry: TelemetryCfgProfile,
    /// Fase 7: lo que concierne al listener del panel.
    #[serde(default)]
    pub server: ServerCfg,
    /// Fase 8: la flota (solo se lee del perfil de la instancia POR DEFECTO, el que recibe `serve --profile`).
    #[serde(default)]
    pub fleet: FleetCfg,
    /// El diseñador: la persona, sus señuelos y la politica de las cajas Windows que la instancia lleva desde el arranque.
    #[serde(default)]
    pub deception: DeceptionCfg,
    /// Directorio del perfil: contra el se resuelven las rutas relativas.  No viene del TOML.
    #[serde(skip)]
    pub base_dir: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmCfg {
    pub name: String,
    pub memory_mb: u32,
    #[serde(default = "one")]
    pub cpus: u32,
    #[serde(default = "kvm")]
    pub accel: String,
    #[serde(default = "host")]
    pub cpu: String,
    #[serde(default)]
    pub qemu_bin: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootCfg {
    pub kernel: String,
    pub initrd: String,
    #[serde(default)]
    pub append: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskCfg {
    /// Imagen dorada, raw.  Nunca se escribe: la VM trabaja sobre un overlay.
    pub image: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetCfg {
    #[serde(default = "default_mac")]
    pub mac: String,
    /// Permite enlazar `forward` fuera de loopback.  Un honeypot expuesto a la red es una decision de despliegue,
    /// nunca un valor por defecto.
    #[serde(default)]
    pub expose: bool,
    #[serde(default)]
    pub forward: Vec<Forward>,
    /// `restrict=on` en la red `user` de QEMU: el invitado NO alcanza al host ni a nada de afuera (solo lo que `forward` abre hacia adentro).  En la red `user` sin esto, `10.0.2.2` es
    /// el 127.0.0.1 del host: con el egreso en `guarded` u `on`, el atacante del senuelo llega a cualquier servicio de loopback del host (el panel esta protegido con mTLS, pero OpenSearch, MISP, una base de datos de
    /// desarrollo... no).  Cuesta el egreso REAL (paquetes, DNS real): si el despliegue lo necesita, hay que aislar el loopback del host de otra manera (docs/management-plane.md §12).
    #[serde(default)]
    pub restrict: bool,
    /// La politica de egreso del senuelo como DECISION DE DESPLIEGUE (`off` | `guarded` | `on`): viaja por `-fw_cfg name=opt/sotos/egress` y orch la lee al arrancar (la misma clave que usa `just sensor`).
    /// Sin ella rige el default del arbol (y el asistente de la consola del operador, si alguien lo acepta con Enter, deja `guarded`).  `on` deja salir TRAFICO REAL: es una decision, no un valor por defecto.
    #[serde(default)]
    pub egress: Option<String>,
}

impl Default for NetCfg {
    fn default() -> Self {
        NetCfg { mac: default_mac(), expose: false, forward: vec![], restrict: false, egress: None }
    }
}

/// Fase 8 · la flota.  Los topes existen porque un invitado NO arranca con menos de 4 GiB (medido: 1 y 2 GiB no levantan el canal de control) y ocupa ~2,2 GiB reales del host una vez arrancado.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetCfg {
    /// Instancias como maximo (incluida la por defecto).
    #[serde(default = "fleet_max")]
    pub max_instances: usize,
    /// Rango de puertos del host para los `hostfwd` de las instancias nuevas (`port_base .. port_base + port_count`); siempre en loopback.
    #[serde(default = "fleet_port_base")]
    pub port_base: u16,
    #[serde(default = "fleet_port_count")]
    pub port_count: u16,
    /// Memoria del host que tiene que quedar LIBRE (MemAvailable) despues de reservar `memory_mb` del invitado, para dejar arrancar una instancia.
    #[serde(default = "fleet_min_free")]
    pub min_free_mb: u64,
    /// Que porcentaje de `vm.memory_mb` se reserva al decidir si cabe otra VM (25..=100).  100 = pesimista: el invitado PUEDE tocar toda su RAM, y si el host se queda sin memoria el kernel mata a QEMU.
    /// Medido en una maquina de 15 GiB: un invitado de 4 GiB ocupa ~2,2 GiB reales (55 %) despues de arrancar y de recibir una sesion; bajarlo es apostar a que el invitado no crezca.
    #[serde(default = "fleet_reserve_pct")]
    pub reserve_pct: u32,
    /// Donde estan las plantillas (`*.toml`), relativo al perfil.  Ademas se leen las de `<estado>/templates/`.
    #[serde(default)]
    pub templates: Option<String>,
    /// Cuantos segundos se espera, tras arrancar una instancia con una persona de plantilla, a que el invitado pueda recibir la escritura antes de darse por vencido (queda en la auditoria como fallo).
    #[serde(default = "fleet_persona_wait")]
    pub persona_wait_s: u64,
    /// De que archivo se lee el `MemAvailable` del host (el formato de `/proc/meminfo`).  Existe para las pruebas, que no pueden depender de la memoria libre de la maquina donde corren (S-011: la prueba de la guarda
    /// leia la real y fallaba cuando otra carga la movia); en produccion no se toca.  Como el margen, es del daemon: se inyecta en cada instancia y una plantilla no lo cambia.
    #[serde(default = "fleet_meminfo")]
    pub meminfo: String,
}

impl Default for FleetCfg {
    fn default() -> Self {
        FleetCfg { max_instances: fleet_max(), port_base: fleet_port_base(), port_count: fleet_port_count(), min_free_mb: fleet_min_free(), reserve_pct: fleet_reserve_pct(), templates: None, persona_wait_s: fleet_persona_wait(), meminfo: fleet_meminfo() }
    }
}

fn fleet_max() -> usize { 6 }
fn fleet_port_base() -> u16 { 18100 }
fn fleet_port_count() -> u16 { 400 }
fn fleet_min_free() -> u64 { 1024 }
fn fleet_reserve_pct() -> u32 { 100 }
fn fleet_persona_wait() -> u64 { 120 }
fn fleet_meminfo() -> String { "/proc/meminfo".into() }

/// Nombres que una instancia NO puede llevar: son directorios o rutas del propio estado del daemon (`<estado>/<nombre>` es el directorio de la instancia).
pub const RESERVED_INSTANCE_NAMES: [&str; 8] = ["auth", "templates", "fleet", "instances", "export", "audit", "scenarios", "tmp"];

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerCfg {
    /// Otros `host:puerto` por los que el navegador llega al panel, para cuando un tunel usa OTRO puerto local (`ssh -L 9000:127.0.0.1:8480` → `localhost:9000`).  El listener sigue siendo
    /// SOLO loopback; esto solo amplia los `Host`/`Origin` que se aceptan y el SAN que hay que pedirle a la PKI (`sothostd-pki.py init --host`).
    #[serde(default)]
    pub extra_hosts: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    #[serde(default = "tcp")]
    pub proto: String,
    #[serde(default = "loopback")]
    pub host_addr: String,
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditMode {
    None,
    File,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialCfg {
    /// ¡OJO! Un segundo puerto serie cambia el modo de arranque de sotOs: con COM2 presente `imode` pasa a 2 (login de
    /// operador en lugar de la demo con guion) y el export estructurado se enciende solo.  Es el canal de auditoria.
    #[serde(default = "audit_none")]
    pub audit: AuditMode,
    /// El testimonio (decision 5 del ADR 0013): una UART en `0x2F0` que solo `procd` puede escribir, por donde cada cambio de tier sale de la maquina ANTES de
    /// hacerse.  No es un `-serial`: no cambia el modo de arranque.  Con el disco lleno QEMU tira las lineas sin avisar.
    #[serde(default = "audit_none")]
    pub testimony: AuditMode,
}

impl Default for SerialCfg {
    fn default() -> Self {
        SerialCfg { audit: AuditMode::None, testimony: AuditMode::None }
    }
}

/// La telemetria en vivo (Fase 3): el daemon sigue el NDJSON de COM2, lo sella, lo guarda en SQLite y lo exporta.  Nace apagada.
///
/// Necesita `serial.audit = "file"` (es de ahi de donde se lee), y por lo tanto cambia el modo de arranque del invitado a `imode = 2` (ver `SerialCfg`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryCfgProfile {
    #[serde(default)]
    pub enabled: bool,
    /// Archivos de la instancia, relativos a su directorio.
    #[serde(default = "tel_db")]
    pub db: String,
    #[serde(default = "tel_export_dir")]
    pub export_dir: String,
    /// Tamaño a partir del cual el exportador rota el archivo NDJSON.
    #[serde(default = "tel_rotate")]
    pub rotate_mib: u64,
    /// Cuantos archivos rotados se conservan.
    #[serde(default = "tel_keep")]
    pub export_keep: usize,
    /// `udp://host:puerto` · `tcp://host:puerto` · `unix:///ruta`.  Sin esto no se envia a syslog.
    #[serde(default)]
    pub syslog: Option<String>,
    /// 0 = la base no se poda.  Si no, conserva los N eventos mas nuevos.
    #[serde(default)]
    pub retain_events: u64,
}

impl Default for TelemetryCfgProfile {
    fn default() -> Self {
        TelemetryCfgProfile {
            enabled: false, db: tel_db(), export_dir: tel_export_dir(), rotate_mib: tel_rotate(), export_keep: tel_keep(), syslog: None, retain_events: 0,
        }
    }
}

fn tel_db() -> String { "telemetry.sqlite".into() }
fn tel_export_dir() -> String { "export".into() }
fn tel_rotate() -> u64 { 64 }
fn tel_keep() -> usize { 8 }

/// LA PERSONA DISEÑADA EN EL PANEL · viaja por fw_cfg (como la politica de egreso) y el invitado la lee al arrancar (src/orch/main.c,
/// `orch_persona_from_fwcfg`): `opt/sotos/persona` (TOML), `opt/sotos/decoys` (el contenido de los señuelos) y `opt/sotos/dave_policy`.
/// Los archivos los escribe la flota en la carpeta de la instancia (ver `fleet::Fleet::launch` con `design`); un perfil sin `[deception]`
/// arranca exactamente como antes.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeceptionCfg {
    #[serde(default)]
    pub persona_file: Option<String>,
    #[serde(default)]
    pub decoys_file: Option<String>,
    #[serde(default)]
    pub dave_policy: Option<u8>,
    /// El nombre de la persona diseñada (para el inventario y la verificacion; no viaja al invitado).
    #[serde(default)]
    pub design: Option<String>,
}

/// El canal de control (Fase 2): una UART NUEVA, bidireccional, solo para `mgmtd`.  Nace apagada.
///
/// Se enchufa en COM4 (`0x2E8`) SIN crear un COM3, y no cambia el modo de arranque (a diferencia de COM2, que pasa `imode` a 2):
/// el guest la mira solo para decidir si lanza a `mgmtd`.  Un perfil sin `[control]` arranca la VM exactamente como antes.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ControlCfg {
    #[serde(default)]
    pub enabled: bool,
    /// Fase 6 · la capacidad de ESCRITURA transaccional (persona, politica de egreso, nivel de un sotbox).  Nace apagada, y es una decision de despliegue:
    /// el daemon le pasa al guest `-fw_cfg name=opt/sotos/mgmt_write,string=1` y es orch quien, al arrancar, le da a `mgmtd` el cap de escritura.  Sin esto el
    /// guest no tiene como ejecutar una escritura aunque el daemon (o quien le robe el socket) la pida: la capacidad no existe.
    #[serde(default)]
    pub write: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleCfg {
    /// El contrato (docs/management-plane.md §3.1) pone `console.input` en `admin`: la consola de operador no tiene
    /// roles internos, quien teclea ahi puede todo.  Por eso nace apagada.
    #[serde(default)]
    pub input: bool,
    #[serde(default = "scrollback")]
    pub scrollback_kib: u32,
}

impl Default for ConsoleCfg {
    fn default() -> Self {
        ConsoleCfg { input: false, scrollback_kib: scrollback() }
    }
}

fn one() -> u32 { 1 }
fn kvm() -> String { "kvm".into() }
fn host() -> String { "host".into() }
fn tcp() -> String { "tcp".into() }
fn loopback() -> String { "127.0.0.1".into() }
fn default_mac() -> String { "52:54:00:12:34:56".into() }
fn audit_none() -> AuditMode { AuditMode::None }
fn scrollback() -> u32 { 128 }

/// Rutas de una instancia, todas dentro de su directorio (`0700`).
#[derive(Debug, Clone)]
pub struct InstancePaths {
    pub dir: PathBuf,
    pub overlay: PathBuf,
    pub console_sock: PathBuf,
    pub qmp_sock: PathBuf,
    /// El socket del canal de control: lo CREA QEMU (servidor) y el daemon se conecta.  `0600` por el umask del directorio.
    pub control_sock: PathBuf,
    pub qemu_log: PathBuf,
    pub meta: PathBuf,
    pub pidfile: PathBuf,
}

impl InstancePaths {
    /// El archivo de auditoria (COM2) de UN arranque.  Uno por arranque: QEMU trunca el archivo al abrirlo, y el `uid` de los eventos se reinicia con
    /// cada arranque, asi que un archivo por arranque es lo que mantiene separado lo que no se puede mezclar.
    pub fn audit_file(&self, boot: u64) -> PathBuf {
        self.dir.join(format!("audit-{boot:04}.ndjson"))
    }
    /// El testimonio de `procd` de UN arranque.  Se comprueba con `tools/testimony-verify.py testimony-NNNN.log audit-NNNN.ndjson`.
    pub fn testimony_file(&self, boot: u64) -> PathBuf {
        self.dir.join(format!("testimony-{boot:04}.log"))
    }
    pub fn new(state_dir: &Path, name: &str) -> Self {
        let dir = state_dir.join(name);
        InstancePaths {
            overlay: dir.join("overlay.qcow2"),
            console_sock: dir.join("console.sock"),
            qmp_sock: dir.join("qmp.sock"),
            control_sock: dir.join("control.sock"),
            qemu_log: dir.join("qemu.log"),
            meta: dir.join("instance.json"),
            pidfile: dir.join("qemu.pid"),
            dir,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("no se pudo leer el perfil {0}: {1}")]
    Read(String, String),
    #[error("perfil invalido: {0}")]
    Parse(String),
    #[error("perfil invalido: {0}")]
    Invalid(String),
}

impl Profile {
    pub fn load(path: &Path) -> Result<Profile, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Read(path.display().to_string(), e.to_string()))?;
        let mut p = Profile::parse(&text)?;
        // Absoluto: los argumentos de QEMU y los mensajes de error no deben depender del directorio desde el que se lanzo.
        p.base_dir = path
            .canonicalize()
            .ok()
            .and_then(|c| c.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")));
        Ok(p)
    }

    pub fn parse(text: &str) -> Result<Profile, ConfigError> {
        let mut p: Profile = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        p.base_dir = PathBuf::from(".");
        p.validate()?;
        Ok(p)
    }

    /// Validacion PURA (no toca el disco): cada regla es un test.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError::Invalid(m));
        let n = &self.vm.name;
        let ok_name = !n.is_empty()
            && n.len() <= 32
            && n.starts_with(|c: char| c.is_ascii_lowercase())
            && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !ok_name {
            return bad(format!("vm.name {n:?}: minusculas, digitos y guiones, empieza con letra, hasta 32 (se usa como nombre de directorio)"));
        }
        if RESERVED_INSTANCE_NAMES.contains(&n.as_str()) {
            return bad(format!("vm.name {n:?}: es un nombre reservado del estado del daemon ({})", RESERVED_INSTANCE_NAMES.join(", ")));
        }
        if let Some(e) = &self.net.egress {
            if !matches!(e.as_str(), "off" | "guarded" | "on") {
                return bad(format!("net.egress {e:?}: off | guarded | on"));
            }
            if self.net.restrict && e == "on" {
                return bad("net.egress = \"on\" con net.restrict = true: restrict corta TODA salida del invitado, asi que el egreso real no existiria (elegi uno)".into());
            }
        }
        let f = &self.fleet;
        if f.max_instances == 0 || f.max_instances > 64 {
            return bad(format!("fleet.max_instances {}: 1..=64", f.max_instances));
        }
        if !(25..=100).contains(&f.reserve_pct) {
            return bad(format!("fleet.reserve_pct {}: 25..=100", f.reserve_pct));
        }
        if !(2..=900).contains(&f.persona_wait_s) {
            return bad(format!("fleet.persona_wait_s {}: 2..=900", f.persona_wait_s));
        }
        if f.port_count == 0 || (f.port_base as u32 + f.port_count as u32) > 65_535 || f.port_base < 1024 {
            return bad(format!("fleet.port_base/port_count ({}+{}): puertos no privilegiados y dentro de 65535", f.port_base, f.port_count));
        }
        for h in &self.server.extra_hosts {
            let ok = match h.rsplit_once(':') {
                Some((host, port)) => !host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') && port.parse::<u16>().map(|p| p != 0).unwrap_or(false) && !port.starts_with('0'),
                None => false,
            };
            if !ok {
                return bad(format!("server.extra_hosts {h:?}: nombre:puerto (solo letras, digitos, '.' y '-')"));
            }
        }
        if self.control.write && !self.control.enabled {
            return bad("control.write necesita control.enabled = true: la escritura viaja por el canal de control".into());
        }
        if !(256..=65536).contains(&self.vm.memory_mb) {
            return bad(format!("vm.memory_mb {} fuera de 256..65536", self.vm.memory_mb));
        }
        if !(1..=64).contains(&self.vm.cpus) {
            return bad(format!("vm.cpus {} fuera de 1..64", self.vm.cpus));
        }
        let t = &self.telemetry;
        if t.enabled {
            if self.serial.audit != AuditMode::File {
                return bad("telemetry.enabled necesita serial.audit = \"file\": la telemetria se lee del NDJSON de COM2".into());
            }
            for (k, v) in [("telemetry.db", &t.db), ("telemetry.export_dir", &t.export_dir)] {
                if v.is_empty() || v.starts_with('/') || v.split('/').any(|c| c == ".." || c.is_empty()) || v.contains('\0') {
                    return bad(format!("{k} {v:?}: una ruta relativa al directorio de la instancia, sin «..»"));
                }
            }
            if !(1..=4096).contains(&t.rotate_mib) {
                return bad(format!("telemetry.rotate_mib {} fuera de 1..4096", t.rotate_mib));
            }
            if !(1..=1000).contains(&t.export_keep) {
                return bad(format!("telemetry.export_keep {} fuera de 1..1000", t.export_keep));
            }
            if let Some(s) = &t.syslog {
                crate::telemetry::export::SyslogTarget::parse(s).map_err(ConfigError::Invalid)?;
            }
        }
        if self.vm.accel != "kvm" && self.vm.accel != "tcg" {
            return bad(format!("vm.accel {:?}: kvm o tcg", self.vm.accel));
        }
        let c = &self.vm.cpu;
        if c.is_empty() || c.len() > 64 || !c.chars().all(|ch| ch.is_ascii_alphanumeric() || "_.,=+-".contains(ch)) {
            return bad(format!("vm.cpu {c:?}: caracteres no permitidos"));
        }
        if let Some(b) = &self.vm.qemu_bin {
            if b.is_empty() || b.contains('\0') {
                return bad("vm.qemu_bin vacio o con NUL".into());
            }
        }
        if let Some(a) = &self.boot.append {
            if a.len() > 1024 || a.chars().any(|ch| ch.is_control()) {
                return bad("boot.append: hasta 1024 caracteres y sin caracteres de control".into());
            }
        }
        for (k, v) in [("boot.kernel", &self.boot.kernel), ("boot.initrd", &self.boot.initrd), ("disk.image", &self.disk.image)] {
            if v.is_empty() || v.contains('\0') || v.contains(',') {
                // la coma es el separador de opciones de QEMU: una ruta con coma se partiria en dos opciones
                return bad(format!("{k} {v:?}: vacio, con NUL o con coma (separador de opciones de QEMU)"));
            }
        }
        for (k, v) in [("deception.persona_file", &self.deception.persona_file), ("deception.decoys_file", &self.deception.decoys_file)] {
            if let Some(v) = v {
                if v.is_empty() || v.contains('\0') || v.contains(',') {
                    return bad(format!("{k} {v:?}: vacio, con NUL o con coma (separador de opciones de QEMU)"));
                }
            }
        }
        self.validate_mac()?;
        for f in &self.net.forward {
            if f.proto != "tcp" && f.proto != "udp" {
                return bad(format!("net.forward.proto {:?}: tcp o udp", f.proto));
            }
            if f.host_port == 0 || f.guest_port == 0 {
                return bad("net.forward: los puertos son 1..65535".into());
            }
            let ip: IpAddr = f.host_addr.parse().map_err(|_| ConfigError::Invalid(format!("net.forward.host_addr {:?} no es una IP", f.host_addr)))?;
            if !ip.is_loopback() && !self.net.expose {
                return bad(format!(
                    "net.forward {}:{}: {ip} no es loopback.  Exponer el honeypot a la red es una decision de despliegue: \
                     pone `net.expose = true` a proposito.  (QEMU sin direccion enlaza 0.0.0.0; por eso aca es obligatoria.)",
                    f.host_addr, f.host_port
                ));
            }
        }
        Ok(())
    }

    fn validate_mac(&self) -> Result<(), ConfigError> {
        let parts: Vec<&str> = self.net.mac.split(':').collect();
        let ok = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
        if !ok {
            return Err(ConfigError::Invalid(format!("net.mac {:?}: seis pares hex separados por ':'", self.net.mac)));
        }
        let first = u8::from_str_radix(parts[0], 16).unwrap_or(0xff);
        if first & 1 == 1 {
            return Err(ConfigError::Invalid(format!("net.mac {:?}: es multicast (bit 0 del primer byte)", self.net.mac)));
        }
        Ok(())
    }

    /// Ruta absoluta y normalizada LEXICAMENTE (sin `..` ni `.`), contra el directorio del perfil.  Lexica y no
    /// `canonicalize` porque la ruta puede no existir todavia al validar (y `canonicalize` seguiria symlinks).
    pub fn resolve(&self, p: &str) -> PathBuf {
        use std::path::Component;
        let pb = Path::new(p);
        let joined = if pb.is_absolute() { pb.to_path_buf() } else { self.base_dir.join(pb) };
        let mut out = PathBuf::new();
        for c in joined.components() {
            match c {
                Component::ParentDir => {
                    out.pop();
                }
                Component::CurDir => {}
                other => out.push(other.as_os_str()),
            }
        }
        out
    }

    pub fn qemu_bin(&self) -> String {
        self.vm.qemu_bin.clone().unwrap_or_else(|| "qemu-system-x86_64".into())
    }

    /// Los sockets tienen que caber en `sun_path`.
    pub fn check_socket_paths(&self, paths: &InstancePaths) -> Result<(), ConfigError> {
        for s in [&paths.console_sock, &paths.qmp_sock, &paths.control_sock] {
            let len = s.as_os_str().len();
            if len >= UNIX_PATH_MAX {
                return Err(ConfigError::Invalid(format!(
                    "{} mide {len} bytes y un socket unix admite {UNIX_PATH_MAX}: usa un --state-dir mas corto",
                    s.display()
                )));
            }
        }
        Ok(())
    }

    /// La linea de QEMU, argumento por argumento (no hay shell de por medio, asi que no hay inyeccion de argumentos
    /// por espacios; las comas SI separan opciones de QEMU, y `validate` las rechaza en las rutas).
    pub fn qemu_args(&self, paths: &InstancePaths, boot: u64) -> Result<Vec<String>, ConfigError> {
        let utf8 = |p: &Path| -> Result<String, ConfigError> {
            p.to_str().map(str::to_owned).ok_or_else(|| ConfigError::Invalid(format!("{} no es UTF-8", p.display())))
        };
        for p in [&paths.overlay, &paths.console_sock, &paths.qmp_sock, &paths.control_sock, &paths.audit_file(1), &paths.pidfile] {
            if utf8(p)?.contains(',') {
                return Err(ConfigError::Invalid(format!("{}: la ruta de la instancia tiene una coma", p.display())));
            }
        }
        let a = |s: &str| s.to_string();
        let mut v: Vec<String> = vec![
            a("-name"), format!("{},process=sothostd-{}", self.vm.name, self.vm.name),
            a("-m"), self.vm.memory_mb.to_string(),
            a("-smp"), self.vm.cpus.to_string(),
            a("-display"), a("none"),
            a("-monitor"), a("none"),
            // El pidfile deja READOPTAR la VM si el daemon se reinicia: QEMU corre en su propio grupo de procesos y
            // sobrevive al daemon (R7: una falla del plano de gestion no puede cambiar lo que ve el atacante).
            a("-pidfile"), utf8(&paths.pidfile)?,
        ];
        if self.vm.accel == "kvm" {
            v.extend([a("-enable-kvm"), a("-cpu"), self.vm.cpu.clone()]);
        } else {
            v.extend([a("-accel"), a("tcg"), a("-cpu"), self.vm.cpu.clone()]);
        }
        v.extend([a("-kernel"), utf8(&self.resolve(&self.boot.kernel))?, a("-initrd"), utf8(&self.resolve(&self.boot.initrd))?]);
        if let Some(app) = &self.boot.append {
            if !app.is_empty() {
                v.extend([a("-append"), app.clone()]);
            }
        }
        // El disco: overlay qcow2 con NODOS con nombre.  Los snapshots de QMP (`snapshot-save`) los direccionan por nombre.
        v.extend([
            a("-blockdev"), format!("driver=file,filename={},node-name=f0", utf8(&paths.overlay)?),
            a("-blockdev"), a("driver=qcow2,file=f0,node-name=disk0"),
            a("-device"), a("virtio-blk-pci,drive=disk0"),
        ]);
        let mut netdev = String::from("user,id=net0");
        if self.net.restrict {
            netdev.push_str(",restrict=on");
        }
        for f in &self.net.forward {
            netdev.push_str(&format!(",hostfwd={}:{}:{}-:{}", f.proto, f.host_addr, f.host_port, f.guest_port));
        }
        v.extend([a("-netdev"), netdev, a("-device"), format!("virtio-net-pci,netdev=net0,mac={}", self.net.mac)]);
        // COM1: la consola de operador.  Siempre un socket del daemon, nunca stdio.
        v.extend([a("-serial"), format!("unix:{},server=on,wait=off", utf8(&paths.console_sock)?)]);
        // COM2 SOLO si se pide: su presencia cambia el modo de arranque del invitado (ver SerialCfg).
        if self.serial.audit == AuditMode::File {
            v.extend([a("-serial"), format!("file:{}", utf8(&paths.audit_file(boot))?)]);
        }
        // El testimonio de procd, tambien con `iobase` explicito: entre COM4 y COM2, en puertos que orch no tiene.
        if self.serial.testimony == AuditMode::File {
            v.extend([
                a("-chardev"), format!("file,id=tst0,path={}", utf8(&paths.testimony_file(boot))?),
                a("-device"), a("isa-serial,chardev=tst0,iobase=0x2f0,irq=3"),
            ]);
        }
        // Canal de control: una UART de verdad en COM4 (0x2E8), que el guest ve como hardware y mgmtd usa.  `isa-serial` con
        // iobase explicito NO crea un COM3: el guest sigue viendo los mismos puertos que antes mas este.  Va ANTES de -qmp para
        // que el orden de los -serial (COM1, COM2) no cambie nunca.
        if self.control.enabled {
            v.extend([
                a("-chardev"), format!("socket,id=ctl0,path={},server=on,wait=off", utf8(&paths.control_sock)?),
                a("-device"), a("isa-serial,chardev=ctl0,iobase=0x2e8,irq=3"),
            ]);
            // La capacidad de escritura es una decision de DESPLIEGUE y viaja por fw_cfg (como la politica de egreso): orch la lee al arrancar y mgmtd nace con
            // ella o sin ella.  Sin `write = true` NO se agrega ningun argumento: el guest ni sabe que existe.
            if self.control.write {
                v.extend([a("-fw_cfg"), a("name=opt/sotos/mgmt_write,string=1")]);
            }
        }
        // La politica de egreso del senuelo tambien es una decision de despliegue (la misma clave que usa `just sensor`), con o sin canal de control.
        if let Some(e) = &self.net.egress {
            v.extend([a("-fw_cfg"), format!("name=opt/sotos/egress,string={e}")]);
        }
        // La persona diseñada: archivos de la carpeta de la instancia (escritos por la flota) y la mascara de las cajas Windows.
        if let Some(f) = &self.deception.persona_file {
            v.extend([a("-fw_cfg"), format!("name=opt/sotos/persona,file={}", utf8(&self.resolve(f))?)]);
        }
        if let Some(f) = &self.deception.decoys_file {
            v.extend([a("-fw_cfg"), format!("name=opt/sotos/decoys,file={}", utf8(&self.resolve(f))?)]);
        }
        if let Some(m) = self.deception.dave_policy {
            v.extend([a("-fw_cfg"), format!("name=opt/sotos/dave_policy,string=0x{m:02x}")]);
        }
        // QMP: socket unix, jamas TCP.
        v.extend([a("-qmp"), format!("unix:{},server=on,wait=off", utf8(&paths.qmp_sock)?)]);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
[vm]
name = "lab-01"
memory_mb = 4096
cpus = 2
[boot]
kernel = "k"
initrd = "i"
[disk]
image = "d.img"
"#;

    fn with(extra: &str) -> Result<Profile, ConfigError> {
        Profile::parse(&format!("{OK}\n{extra}"))
    }

    fn paths() -> InstancePaths {
        InstancePaths::new(Path::new("/s"), "lab-01")
    }

    #[test]
    fn perfil_minimo_valido_y_valores_por_defecto_seguros() {
        let p = Profile::parse(OK).unwrap();
        assert_eq!(p.vm.accel, "kvm");
        assert!(!p.console.input, "la entrada de consola nace apagada (contrato: console.input es admin)");
        assert_eq!(p.serial.audit, AuditMode::None, "COM2 cambia el modo de arranque: no se enciende solo");
        assert!(p.net.forward.is_empty());
        assert!(!p.net.expose);
    }

    #[test]
    fn campos_desconocidos_se_rechazan() {
        // un typo (`memory = ..`) no puede degradarse a «usar el valor por defecto» en silencio
        assert!(Profile::parse(&OK.replace("memory_mb", "memory")).is_err());
        assert!(with("[extra]\nx = 1").is_err());
    }

    #[test]
    fn el_nombre_se_usa_como_directorio_y_no_puede_salirse() {
        for mal in ["", "../x", "A", "a b", "a/b", "1abc", &"a".repeat(33), "a_b"] {
            let t = OK.replace("lab-01", mal);
            assert!(Profile::parse(&t).is_err(), "{mal:?} deberia rechazarse");
        }
    }

    #[test]
    fn rangos() {
        assert!(Profile::parse(&OK.replace("4096", "64")).is_err());
        assert!(Profile::parse(&OK.replace("cpus = 2", "cpus = 0")).is_err());
        assert!(Profile::parse(&OK.replace("cpus = 2", "cpus = 65")).is_err());
        assert!(with("").is_ok());
    }

    #[test]
    fn hostfwd_sin_loopback_se_rechaza_salvo_expose() {
        let f = |addr: &str| format!("[[net.forward]]\nhost_addr = \"{addr}\"\nhost_port = 18022\nguest_port = 22\n");
        assert!(with(&f("127.0.0.1")).is_ok());
        assert!(with(&f("::1")).is_ok());
        assert!(with(&f("0.0.0.0")).is_err(), "0.0.0.0 expone el señuelo a toda la red del host");
        assert!(with(&f("192.168.1.10")).is_err());
        assert!(with(&f("no-es-una-ip")).is_err());
        let expuesto = format!("[net]\nexpose = true\n[[net.forward]]\nhost_addr = \"0.0.0.0\"\nhost_port = 18022\nguest_port = 22\n");
        assert!(with(&expuesto).is_ok(), "con expose = true a proposito, si");
    }

    #[test]
    fn forward_sin_direccion_toma_loopback_nunca_0000() {
        let p = with("[[net.forward]]\nhost_port = 18022\nguest_port = 22\n").unwrap();
        let args = p.qemu_args(&paths(), 1).unwrap();
        let nd = args.iter().find(|a| a.starts_with("user,id=net0")).unwrap();
        assert_eq!(nd, "user,id=net0,hostfwd=tcp:127.0.0.1:18022-:22");
        assert!(!nd.contains("hostfwd=tcp::"), "sin direccion QEMU enlaza 0.0.0.0");
    }

    #[test]
    fn mac_valida_y_unicast() {
        assert!(with("[net]\nmac = \"52:54:00:12:34:56\"").is_ok());
        assert!(with("[net]\nmac = \"52:54:00:12:34\"").is_err());
        assert!(with("[net]\nmac = \"zz:54:00:12:34:56\"").is_err());
        assert!(with("[net]\nmac = \"53:54:00:12:34:56\"").is_err(), "el bit 0 del primer byte es multicast");
    }

    #[test]
    fn rutas_con_coma_se_rechazan() {
        // la coma es el separador de opciones de QEMU: `filename=a,b` se partiria y `b` seria una opcion nueva
        assert!(Profile::parse(&OK.replace("d.img", "d,x=y.img")).is_err());
    }

    #[test]
    fn append_sin_caracteres_de_control() {
        assert!(with("").is_ok());
        let t = OK.replace("[boot]", "[boot]\nappend = \"a\\nb\"");
        assert!(Profile::parse(&t).is_err());
    }

    #[test]
    fn la_linea_de_qemu_es_la_esperada() {
        let p = with("[serial]\naudit = \"file\"").unwrap();
        let a = p.qemu_args(&paths(), 1).unwrap();
        let j = a.join(" ");
        assert!(j.contains("-enable-kvm -cpu host"));
        assert!(j.contains("-m 4096 -smp 2"));
        assert!(j.contains("-blockdev driver=file,filename=/s/lab-01/overlay.qcow2,node-name=f0"));
        assert!(j.contains("-blockdev driver=qcow2,file=f0,node-name=disk0"));
        assert!(j.contains("-device virtio-blk-pci,drive=disk0"));
        assert!(j.contains("-serial unix:/s/lab-01/console.sock,server=on,wait=off"));
        assert!(j.contains("-serial file:/s/lab-01/audit-0001.ndjson"));
        assert!(j.contains("-qmp unix:/s/lab-01/qmp.sock,server=on,wait=off"));
        assert!(j.contains("-monitor none"));
        assert!(j.contains("-pidfile /s/lab-01/qemu.pid"), "sin pidfile no se puede readoptar la VM");
        // el orden de los -serial IMPORTA: el primero es COM1 (consola), el segundo COM2 (auditoria)
        let i_con = j.find("console.sock").unwrap();
        let i_aud = j.find("audit-0001.ndjson").unwrap();
        assert!(i_con < i_aud, "COM1 tiene que ser la consola");
    }

    #[test]
    fn sin_audit_no_hay_segundo_serial() {
        let a = Profile::parse(OK).unwrap().qemu_args(&paths(), 1).unwrap();
        assert_eq!(a.iter().filter(|x| *x == "-serial").count(), 1, "COM2 cambia el modo de arranque del invitado");
    }

    #[test]
    fn el_testimonio_es_una_uart_aparte_con_un_archivo_por_arranque() {
        let sin = Profile::parse(OK).unwrap().qemu_args(&paths(), 7).unwrap();
        assert!(!sin.join(" ").contains("tst0"), "nace apagado: un perfil que no lo pide no agrega hardware");
        let con = with("[serial]\ntestimony = \"file\"").unwrap().qemu_args(&paths(), 7).unwrap();
        let agregado: Vec<&String> = con.iter().filter(|x| !sin.contains(x)).collect();
        assert_eq!(agregado, ["-chardev", "file,id=tst0,path=/s/lab-01/testimony-0007.log", "-device", "isa-serial,chardev=tst0,iobase=0x2f0,irq=3"]
            .iter().filter(|x| !sin.contains(&x.to_string())).collect::<Vec<_>>());
        assert_eq!(con.iter().filter(|x| *x == "-serial").count(), 1, "no es un -serial: no puede cambiar el modo de arranque");
    }

    #[test]
    fn el_canal_de_control_nace_apagado_y_no_toca_la_linea_de_qemu() {
        let apagado = Profile::parse(OK).unwrap();
        assert!(!apagado.control.enabled, "un perfil sin [control] no agrega hardware a la VM");
        let j = apagado.qemu_args(&paths(), 1).unwrap().join(" ");
        assert!(!j.contains("isa-serial") && !j.contains("0x2e8") && !j.contains("control.sock"));
    }

    #[test]
    fn la_escritura_nace_apagada_y_sin_ella_no_se_agrega_ningun_argumento() {
        let ro = with("[control]\nenabled = true").unwrap();
        assert!(!ro.control.write, "habilitar el canal de control NO habilita la escritura");
        assert!(!ro.qemu_args(&paths(), 1).unwrap().join(" ").contains("mgmt_write"), "sin write = true el guest no recibe el fw_cfg");
        let rw = with("[control]\nenabled = true\nwrite = true").unwrap();
        let (a, b) = (rw.qemu_args(&paths(), 1).unwrap(), ro.qemu_args(&paths(), 1).unwrap());
        assert!(a.join(" ").contains("-fw_cfg name=opt/sotos/mgmt_write,string=1"));
        let sin_fw: Vec<&String> = a.iter().filter(|x| !x.contains("mgmt_write") && *x != "-fw_cfg").collect();
        assert_eq!(sin_fw, b.iter().collect::<Vec<_>>(), "pedir la escritura agrega SOLO el fw_cfg");
        assert!(with("[control]\nwrite = true").is_err(), "write sin enabled es un perfil invalido: la escritura viaja por el canal");
    }

    #[test]
    fn el_canal_de_control_es_una_uart_en_com4_y_no_cambia_los_serial() {
        let con = with("[control]\nenabled = true").unwrap().qemu_args(&paths(), 1).unwrap();
        let sin = Profile::parse(OK).unwrap().qemu_args(&paths(), 1).unwrap();
        let j = con.join(" ");
        assert!(j.contains("-chardev socket,id=ctl0,path=/s/lab-01/control.sock,server=on,wait=off"));
        assert!(j.contains("-device isa-serial,chardev=ctl0,iobase=0x2e8,irq=3"));
        // NO es un -serial: no ocupa un lugar en el orden COM1/COM2/COM3, y no puede cambiar `imode`
        assert_eq!(con.iter().filter(|x| *x == "-serial").count(), sin.iter().filter(|x| *x == "-serial").count());
        // el resto de la linea es identica: solo se AGREGAN los dos argumentos
        let mut resto: Vec<String> = Vec::new();
        let mut i = 0;
        while i < con.len() {
            let es_nuestro = i + 1 < con.len() && (con[i + 1].contains("ctl0") || con[i + 1].starts_with("isa-serial"));
            if es_nuestro {
                i += 2;          // la bandera y su valor
            } else {
                resto.push(con[i].clone());
                i += 1;
            }
        }
        assert_eq!(resto, sin, "habilitar el canal de control no puede tocar nada mas de la VM");
    }

    #[test]
    fn control_rechaza_campos_desconocidos() {
        assert!(with("[control]\nenabled = true\ntranspot = 1").is_err());
        assert!(with("[control]\nenabled = \"si\"").is_err());
    }

    #[test]
    fn nunca_hay_stdio_ni_qmp_por_tcp() {
        let j = with("[serial]\naudit = \"file\"").unwrap().qemu_args(&paths(), 1).unwrap().join(" ");
        assert!(!j.contains("stdio"));
        assert!(!j.contains("tcp:") || j.contains("hostfwd"), "QMP jamas por TCP");
        assert!(!j.contains("-qmp tcp"));
    }

    #[test]
    fn tcg_no_pasa_enable_kvm() {
        let t = OK.replace("cpus = 2", "cpus = 2\naccel = \"tcg\"\ncpu = \"max\"");
        let j = Profile::parse(&t).unwrap().qemu_args(&paths(), 1).unwrap().join(" ");
        assert!(!j.contains("-enable-kvm") && j.contains("-accel tcg -cpu max"));
    }

    #[test]
    fn socket_demasiado_largo_se_detecta() {
        let p = Profile::parse(OK).unwrap();
        let largo = InstancePaths::new(Path::new(&format!("/{}", "x".repeat(120))), "lab-01");
        assert!(p.check_socket_paths(&largo).is_err());
        assert!(p.check_socket_paths(&paths()).is_ok());
    }

    #[test]
    fn las_rutas_relativas_se_resuelven_contra_el_perfil() {
        let mut p = Profile::parse(OK).unwrap();
        p.base_dir = PathBuf::from("/etc/sot");
        assert_eq!(p.resolve("k"), PathBuf::from("/etc/sot/k"));
        assert_eq!(p.resolve("/abs/k"), PathBuf::from("/abs/k"));
        assert_eq!(p.resolve("../../build/x"), PathBuf::from("/build/x"), "sube por encima del perfil y se normaliza");
        assert_eq!(p.resolve("./a/../b"), PathBuf::from("/etc/sot/b"));
    }

    #[test]
    fn restrict_aisla_al_invitado_del_host_y_nace_apagado() {
        let base = "[vm]\nname = \"t\"\nmemory_mb = 256\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        let paths = InstancePaths::new(Path::new("/tmp/x"), "t");
        let nd = |p: &Profile| p.qemu_args(&paths, 1).unwrap().into_iter().find(|a| a.starts_with("user,id=net0")).unwrap();
        assert_eq!(nd(&Profile::parse(base).unwrap()), "user,id=net0", "por omision NO restringe: el egreso real es una decision de despliegue");
        let r = Profile::parse(&format!("{base}[net]\nrestrict = true\n")).unwrap();
        assert_eq!(nd(&r), "user,id=net0,restrict=on");
    }

    #[test]
    fn extra_hosts_solo_acepta_nombre_y_puerto() {
        let base = "[vm]\nname = \"t\"\nmemory_mb = 256\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        assert!(Profile::parse(&format!("{base}[server]\nextra_hosts = [\"localhost:9000\", \"panel.lab:8443\"]\n")).is_ok());
        for malo in ["localhost", "localhost:0", "localhost:70000", ":9000", "a b:9000", "http://x:1", "x@y:1", "x/y:1", "x:09"] {
            assert!(Profile::parse(&format!("{base}[server]\nextra_hosts = [{malo:?}]\n")).is_err(), "{malo:?} deberia rechazarse");
        }
    }

    #[test]
    fn el_egreso_es_una_decision_de_despliegue_y_viaja_por_fw_cfg() {
        let base = "[vm]\nname = \"t\"\nmemory_mb = 4096\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        let paths = InstancePaths::new(Path::new("/tmp/x"), "t");
        let sin = Profile::parse(base).unwrap();
        assert!(!sin.qemu_args(&paths, 1).unwrap().join(" ").contains("opt/sotos/egress"), "sin net.egress el guest no recibe nada: manda el default del arbol");
        for modo in ["off", "guarded", "on"] {
            let p = Profile::parse(&format!("{base}[net]\negress = \"{modo}\"\n")).unwrap();
            let a = p.qemu_args(&paths, 1).unwrap();
            assert!(a.join(" ").contains(&format!("-fw_cfg name=opt/sotos/egress,string={modo}")), "{modo}");
            let sin_fw: Vec<&String> = a.iter().filter(|x| !x.contains("opt/sotos/egress") && *x != "-fw_cfg").collect();
            assert_eq!(sin_fw, sin.qemu_args(&paths, 1).unwrap().iter().collect::<Vec<_>>(), "pedir el egreso agrega SOLO el fw_cfg");
        }
        assert!(Profile::parse(&format!("{base}[net]\negress = \"open\"\n")).is_err(), "`open` no existe: solo off | guarded | on");
        assert!(Profile::parse(&format!("{base}[net]\negress = \"on\"\nrestrict = true\n")).is_err(), "egreso real con restrict: se contradicen");
        assert!(Profile::parse(&format!("{base}[net]\negress = \"guarded\"\nrestrict = true\n")).is_ok());
    }

    #[test]
    fn la_flota_tiene_topes_y_nombres_reservados() {
        let base = "[vm]\nname = \"{n}\"\nmemory_mb = 4096\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        for n in ["auth", "templates", "fleet", "instances", "export", "audit", "scenarios", "tmp"] {
            assert!(Profile::parse(&base.replace("{n}", n)).is_err(), "{n} es un directorio del estado del daemon: una instancia con ese nombre lo pisaria");
        }
        assert!(Profile::parse(&base.replace("{n}", "lab-01")).is_ok());
        let ok = |extra: &str| Profile::parse(&format!("{}{extra}", base.replace("{n}", "t"))).is_ok();
        assert!(ok("[fleet]\nmax_instances = 3\nport_base = 19000\nport_count = 100\n"));
        assert!(!ok("[fleet]\nmax_instances = 0\n"));
        assert!(!ok("[fleet]\nmax_instances = 65\n"));
        assert!(!ok("[fleet]\nport_base = 80\n"), "puertos privilegiados no");
        assert!(ok("[fleet]\npersona_wait_s = 2\n") && ok("[fleet]\npersona_wait_s = 900\n"));
        assert!(!ok("[fleet]\npersona_wait_s = 1\n") && !ok("[fleet]\npersona_wait_s = 901\n"), "la espera de la persona: 2..=900 s");
        assert!(!ok("[fleet]\nport_base = 65000\nport_count = 1000\n"), "se pasa de 65535");
    }
}
