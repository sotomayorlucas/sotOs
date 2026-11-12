//! El diseñador de personas · la persona del señuelo se arma en el panel, ANTES de generar la instancia que la viste.
//!
//! Una persona diseñada es un modelo (JSON, lo que edita la pagina) que se guarda en `<estado>/personas/<nombre>.json`.  Al lanzar una
//! instancia con ella se RINDE en los dos archivos que el invitado lee por fw_cfg (src/orch/main.c, `orch_persona_from_fwcfg`):
//!
//! * `opt/sotos/persona` · el TOML que entiende `persona/persona.c`, con los instantes absolutos calculados en ESE momento (el modelo
//!   guarda duraciones: «arranco hace 9 dias», no «arranco el 30 de septiembre», que el dia del lanzamiento ya seria otra cosa);
//! * `opt/sotos/decoys` · el contenido de cada señuelo (`SDCY1\n` + registros), que lucAs sirve como cualquier otro archivo.
//!
//! La validacion es la del invitado (`persona/invariants.c`) MAS lo que el invitado rechazaria por otra via (un nombre de maquina que no
//! cabe en la fila de su distro, una distro que no existe, un señuelo sin contenido) y lo que su parser no puede representar (comillas,
//! saltos de linea, cadenas de 96 bytes o mas).  El invitado vuelve a validar al arrancar: si alguna vez discrepan, el arranque lo dice y
//! la instancia queda con su persona por defecto (y el host lo anota, ver `fleet::spawn_design_watch`).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// Los topes del invitado (persona/persona.h) · si cambian alla, cambian aca: lo comprueba `just test-sothostd` contra el encabezado.
pub const STR_MAX: usize = 96;
pub const MAX_IFACES: usize = 2;
pub const MAX_PROCS: usize = 12;
pub const MAX_FILES: usize = 8;
pub const MAX_DECOYS: usize = 8;
/// La fila de distro guarda el nombre de maquina en 24 bytes (include/lucas/persona_session.h, LUCAS_PERSONA_HOST_MAX).
pub const LINUX_HOST_MAX: usize = 23;
/// NetBIOS: 15 caracteres.
pub const WINDOWS_HOST_MAX: usize = 15;
/// EL PERFIL DEL ARBOL DE WINDOWS · el arbol de daVE es una MEDIDA de una instalacion real, con el perfil `C:\Users\<este>`; una persona
/// Windows con otro usuario le daria a una muestra un %USERPROFILE% que no existe.  Sale de la persona Windows del arbol, al compilar.
pub fn windows_profile_user() -> &'static str {
    const T: &str = include_str!("../../../persona/win-desk-01.toml");
    T.lines().find_map(|l| l.strip_prefix("user").map(str::trim_start).and_then(|r| r.strip_prefix('=')).map(str::trim).and_then(|v| v.split('"').nth(1))).unwrap_or("")
}
/// Los buffers de fw_cfg del invitado (src/orch/main.c): el TOML y los señuelos.
pub const TOML_MAX: usize = 16 * 1024 - 2;
pub const DECOYS_MAX: usize = 64 * 1024 - 2;

pub const DISTROS: &[(&str, &str)] =
    &[("alpine", "Alpine Linux 3.20"), ("debian", "Debian GNU/Linux 13"), ("fedora", "Fedora Linux 42"), ("opensuse-leap", "openSUSE Leap 15.6")];
/// Las zonas horarias que la caja Windows sabe contestar (dave/nt/tz.h, la clave de `Time Zones`) · un test exige que esten las mismas.
pub const TIMEZONES: &[&str] = &[
    "UTC", "Central Standard Time (Mexico)", "Pacific Standard Time", "Central Standard Time", "Eastern Standard Time",
    "Argentina Standard Time", "SA Pacific Standard Time", "Romance Standard Time",
];
pub const SHELLS: &[&str] = &["/bin/bash", "/bin/sh", "/bin/ash", "/bin/zsh", "/usr/bin/bash", "/usr/bin/zsh"];

/// Las caracteristicas de engaño de las cajas Windows (dave/deception/features.c) · bit, nombre, grupo exclusivo (255 = ninguno: en el
/// invitado `group = -1`; solo depurador y maquina se excluyen), que hace.
pub const DAVE_FEATURES: &[(u8, &str, u8, &str)] = &[
    (0, "sin-depurador", 0, "PEB y las consultas de proceso dicen que no hay depurador"),
    (1, "con-depurador", 0, "honey: dice que SI hay depurador"),
    (2, "maquina-normal", 1, "la informacion del sistema parece la de un usuario comun"),
    (3, "maquina-analista", 1, "honey: muestra Wireshark y artefactos de VM"),
    (4, "relojes-con-ruido", 255, "QPC y tick con ruido"),
    (5, "relojes-coherentes", 255, "QPC, tick y hora del sistema concuerdan"),
    (6, "sin-claves-de-vm", 255, "las claves de registro del hipervisor no existen"),
    (7, "sin-archivos-de-vm", 255, "los archivos de las herramientas del hipervisor no existen"),
];

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Iface {
    pub name: String,
    pub ip: String,
    pub netmask: String,
    #[serde(default)]
    pub gw: String,
    #[serde(default)]
    pub dns: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Proc {
    pub pid: i32,
    pub ppid: i32,
    /// Hace cuanto arranco, en segundos (≤ el tiempo encendida).
    pub age_s: i64,
    pub cmd: String,
    pub owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileDecl {
    pub path: String,
    pub owner: String,
    /// Hace cuantos dias se modifico.
    pub age_days: f64,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Decoy {
    pub path: String,
    pub owner: String,
    pub age_days: f64,
    /// De que tipo es (para generar su contenido): ver `DECOY_KINDS`.  «texto» = el contenido es el que se escribe.
    pub kind: String,
    /// Permisos (octal en texto, «600»); vacio = el de su tipo.
    #[serde(default)]
    pub mode: String,
    /// El contenido.  Vacio al guardar = se genera uno con valores sinteticos (y queda guardado: el señuelo es el mismo en cada lanzamiento).
    #[serde(default)]
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Deception {
    /// La mascara de engaño de las cajas Windows (8 bits); `None` = la de la consola de operador.
    #[serde(default)]
    pub dave_policy: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Model {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// «linux» o «windows».
    pub os: String,
    /// La distro de base (solo Linux): de ella salen el kernel, /etc/os-release, el gestor de paquetes y el arbol de archivos.
    #[serde(default)]
    pub distro: String,
    /// La zona horaria (solo Windows), por su clave de `Time Zones` · vacia = UTC.  Un idioma de America en UTC es el sello de una sandbox.
    #[serde(default)]
    pub timezone: String,
    pub hostname: String,
    pub user: String,
    pub uid: i32,
    pub gid: i32,
    #[serde(default)]
    pub home: String,
    #[serde(default)]
    pub shell: String,
    /// Cuanto hace que la maquina esta encendida, en segundos.
    pub uptime_s: i64,
    pub ncpu: i32,
    pub ram_gib: u32,
    #[serde(default)]
    pub interfaces: Vec<Iface>,
    #[serde(default)]
    pub processes: Vec<Proc>,
    #[serde(default)]
    pub files: Vec<FileDecl>,
    #[serde(default)]
    pub decoys: Vec<Decoy>,
    #[serde(default)]
    pub deception: Deception,
}

pub const DECOY_KINDS: &[(&str, &str, &str)] = &[
    ("aws", "Credenciales de AWS (~/.aws/credentials)", "600"),
    ("ssh-key", "Clave privada SSH (~/.ssh/id_ed25519)", "600"),
    ("pgpass", "Contraseñas de PostgreSQL (~/.pgpass)", "600"),
    ("netrc", "Credenciales de repositorios (~/.netrc)", "600"),
    ("env", "Variables de entorno de una aplicacion (.env)", "640"),
    ("git-credentials", "Tokens de Git (~/.git-credentials)", "600"),
    ("kubeconfig", "Acceso a Kubernetes (~/.kube/config)", "600"),
    ("text", "Texto libre (el contenido que escribas)", "644"),
];

/// Un error de validacion · `field` es la ruta en el modelo («decoys[1].path»), para que la pagina lo marque donde va.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Issue {
    pub field: String,
    pub message: String,
}

fn issue(v: &mut Vec<Issue>, field: impl Into<String>, msg: impl Into<String>) {
    v.push(Issue { field: field.into(), message: msg.into() });
}

pub fn valid_design_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.starts_with(|c: char| c.is_ascii_lowercase()) && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Una cadena que el parser del invitado lee tal cual: menos de 96 bytes, sin comillas (corta en la primera) ni saltos de linea.
fn guest_str(v: &mut Vec<Issue>, field: &str, s: &str, required: bool) {
    if required && s.is_empty() {
        issue(v, field, "no puede estar vacio");
    }
    if s.len() >= STR_MAX {
        issue(v, field, format!("{} bytes: el invitado guarda hasta {}", s.len(), STR_MAX - 1));
    }
    if s.contains('"') || s.contains('\n') || s.contains('\r') {
        issue(v, field, "no puede llevar comillas ni saltos de linea");
    }
    if s.chars().any(|c| c.is_control()) {
        issue(v, field, "no puede llevar caracteres de control");
    }
}

fn unix_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn abs_clean_path(p: &str) -> bool {
    p.starts_with('/') && !p.split('/').any(|c| c == ".." || c == ".") && !p.contains("//") && !p.ends_with('/')
}

fn parse_mode(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 4 || !s.chars().all(|c| ('0'..='7').contains(&c)) {
        return None;
    }
    u32::from_str_radix(s, 8).ok()
}

pub fn kind_mode(kind: &str) -> Option<u32> {
    DECOY_KINDS.iter().find(|k| k.0 == kind).and_then(|k| parse_mode(k.2))
}

/// LA VALIDACION · las invariantes del invitado (persona/invariants.c) y lo que el invitado rechazaria por otra via.
pub fn validate(m: &Model) -> Vec<Issue> {
    let mut v = vec![];
    if !valid_design_name(&m.name) {
        issue(&mut v, "name", "minusculas, digitos y guiones; empieza con letra; hasta 32");
    }
    if m.description.len() > 200 {
        issue(&mut v, "description", "hasta 200 caracteres");
    }
    let windows = match m.os.as_str() {
        "linux" => false,
        "windows" => true,
        _ => {
            issue(&mut v, "os", "linux o windows");
            false
        }
    };
    // la maquina
    if windows {
        if m.hostname.is_empty() || m.hostname.len() > WINDOWS_HOST_MAX || !m.hostname.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            issue(&mut v, "hostname", format!("un nombre NetBIOS: letras, digitos y guiones, hasta {WINDOWS_HOST_MAX}"));
        }
        if !m.timezone.is_empty() && !TIMEZONES.contains(&m.timezone.as_str()) {
            issue(&mut v, "timezone", format!("una de: {}", TIMEZONES.join(", ")));
        }
    } else {
        if !DISTROS.iter().any(|d| d.0 == m.distro) {
            issue(&mut v, "distro", format!("una de: {}", DISTROS.iter().map(|d| d.0).collect::<Vec<_>>().join(", ")));
        }
        let ok = !m.hostname.is_empty()
            && m.hostname.len() <= LINUX_HOST_MAX
            && m.hostname.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !m.hostname.starts_with('-')
            && !m.hostname.ends_with('-');
        if !ok {
            issue(&mut v, "hostname", format!("minusculas, digitos y guiones (no al principio ni al final), hasta {LINUX_HOST_MAX}"));
        }
    }
    // el usuario
    if windows {
        if m.user != windows_profile_user() {
            issue(&mut v, "user", format!("el arbol de Windows es una medida con el perfil C:\\Users\\{}: el usuario tiene que ser ese (renombrar el perfil no esta hecho)", windows_profile_user()));
        }
        if !(1000..=60000).contains(&m.uid) {
            issue(&mut v, "uid", "el RID de una cuenta local: 1000..60000");
        }
        if m.home != format!("C:\\Users\\{}", m.user) {
            issue(&mut v, "home", format!("tiene que ser C:\\Users\\{}", m.user));
        }
        if !m.decoys.is_empty() || !m.files.is_empty() {
            issue(&mut v, "decoys", "los señuelos y archivos de una persona Windows todavia no se sirven (el arbol de daVE es otro almacen)");
        }
    } else {
        if !unix_name(&m.user) || m.user == "root" {
            issue(&mut v, "user", "un nombre de usuario de Unix que no sea root (minusculas, digitos, _ y -)");
        }
        if !(1000..=60000).contains(&m.uid) {
            issue(&mut v, "uid", "1000..60000 (un usuario comun)");
        }
        if !(1000..=60000).contains(&m.gid) {
            issue(&mut v, "gid", "1000..60000");
        }
        if m.home != format!("/home/{}", m.user) {
            issue(&mut v, "home", format!("tiene que ser /home/{}", m.user));
        }
        if !SHELLS.contains(&m.shell.as_str()) {
            issue(&mut v, "shell", format!("una de: {}", SHELLS.join(", ")));
        }
    }
    for (f, s) in [("hostname", &m.hostname), ("user", &m.user), ("home", &m.home), ("shell", &m.shell)] {
        guest_str(&mut v, f, s, false);
    }
    // el tiempo y la maquina · CLOCK_ORDER y CPU_MASK del invitado
    if !(60..=3 * 365 * 86400).contains(&m.uptime_s) {
        issue(&mut v, "uptime_s", "entre un minuto y tres años");
    }
    if !(1..=64).contains(&m.ncpu) {
        issue(&mut v, "ncpu", "1..64");
    }
    if !(1..=1024).contains(&m.ram_gib) {
        issue(&mut v, "ram_gib", "1..1024 GiB");
    }
    // la red · NET_SPLIT
    if m.interfaces.len() > MAX_IFACES {
        issue(&mut v, "interfaces", format!("hasta {MAX_IFACES}"));
    }
    for (i, f) in m.interfaces.iter().enumerate() {
        let p = |k: &str| format!("interfaces[{i}].{k}");
        guest_str(&mut v, &p("name"), &f.name, true);
        let ip = f.ip.parse::<Ipv4Addr>();
        let mask = f.netmask.parse::<Ipv4Addr>();
        if ip.is_err() {
            issue(&mut v, p("ip"), "una IPv4");
        }
        match mask {
            Ok(mk) => {
                let b = u32::from(mk);
                if b.leading_ones() + b.trailing_zeros() != 32 || b == 0 {
                    issue(&mut v, p("netmask"), "una mascara contigua (255.255.255.0)");
                }
                if let Ok(ip) = ip {
                    for (k, s) in [("gw", &f.gw), ("dns", &f.dns)] {
                        if s.is_empty() {
                            continue;
                        }
                        match s.parse::<Ipv4Addr>() {
                            Ok(x) if u32::from(x) & b == u32::from(ip) & b => {}
                            Ok(_) => issue(&mut v, p(k), "fuera de la propia red (el invitado lo rechaza: NET_SPLIT)"),
                            Err(_) => issue(&mut v, p(k), "una IPv4"),
                        }
                    }
                }
            }
            Err(_) => issue(&mut v, p("netmask"), "una IPv4"),
        }
    }
    // los procesos · PROC_BEFORE_BOOT
    if m.processes.len() > MAX_PROCS {
        issue(&mut v, "processes", format!("hasta {MAX_PROCS}"));
    }
    let mut pids = std::collections::BTreeSet::new();
    for (i, p) in m.processes.iter().enumerate() {
        let f = |k: &str| format!("processes[{i}].{k}");
        if p.pid < 2 || p.pid > 4_194_304 || !pids.insert(p.pid) {
            issue(&mut v, f("pid"), "2..4194304 y sin repetir");
        }
        if p.ppid < 1 {
            issue(&mut v, f("ppid"), "≥ 1");
        }
        if p.age_s < 0 || p.age_s > m.uptime_s {
            issue(&mut v, f("age_s"), "no puede haber arrancado antes que la maquina");
        }
        guest_str(&mut v, &f("cmd"), &p.cmd, true);
        guest_str(&mut v, &f("owner"), &p.owner, true);
    }
    // archivos y señuelos · FILE_IN_FUTURE y OWNER_MISMATCH
    if m.files.len() > MAX_FILES {
        issue(&mut v, "files", format!("hasta {MAX_FILES}"));
    }
    if m.decoys.len() > MAX_DECOYS {
        issue(&mut v, "decoys", format!("hasta {MAX_DECOYS}"));
    }
    let home_pfx = format!("{}/", m.home);
    let mut paths = std::collections::BTreeSet::new();
    for (i, f) in m.files.iter().enumerate() {
        let k = |x: &str| format!("files[{i}].{x}");
        if !abs_clean_path(&f.path) {
            issue(&mut v, k("path"), "una ruta absoluta sin . ni ..");
        }
        guest_str(&mut v, &k("path"), &f.path, true);
        guest_str(&mut v, &k("owner"), &f.owner, true);
        if !(0.0..=3650.0).contains(&f.age_days) {
            issue(&mut v, k("age_days"), "0..3650 dias (no puede estar en el futuro)");
        }
        if f.size < 0 {
            issue(&mut v, k("size"), "≥ 0");
        }
        if !m.home.is_empty() && f.path.starts_with(&home_pfx) && f.owner != m.user {
            issue(&mut v, k("owner"), format!("lo que esta en {} es de {} (OWNER_MISMATCH)", m.home, m.user));
        }
        paths.insert(f.path.clone());
    }
    let mut blob = 6usize;
    for (i, d) in m.decoys.iter().enumerate() {
        let k = |x: &str| format!("decoys[{i}].{x}");
        if !abs_clean_path(&d.path) {
            issue(&mut v, k("path"), "una ruta absoluta sin . ni ..");
        }
        guest_str(&mut v, &k("path"), &d.path, true);
        guest_str(&mut v, &k("owner"), &d.owner, true);
        if !paths.insert(d.path.clone()) {
            issue(&mut v, k("path"), "repetida");
        }
        if !(0.0..=3650.0).contains(&d.age_days) {
            issue(&mut v, k("age_days"), "0..3650 dias (no puede estar en el futuro)");
        }
        if !DECOY_KINDS.iter().any(|x| x.0 == d.kind) {
            issue(&mut v, k("kind"), format!("uno de: {}", DECOY_KINDS.iter().map(|x| x.0).collect::<Vec<_>>().join(", ")));
        }
        if !d.mode.is_empty() && parse_mode(&d.mode).is_none() {
            issue(&mut v, k("mode"), "octal: 600, 640, 644…");
        }
        if !m.home.is_empty() && d.path.starts_with(&home_pfx) && d.owner != m.user {
            issue(&mut v, k("owner"), format!("lo que esta en {} es de {} (OWNER_MISMATCH)", m.home, m.user));
        }
        if !windows && !d.path.starts_with(&home_pfx) && !d.path.starts_with("/etc/") && !d.path.starts_with("/opt/") && !d.path.starts_with("/srv/") && !d.path.starts_with("/root/") && !d.path.starts_with("/var/") {
            issue(&mut v, k("path"), "un señuelo vive en el hogar del usuario, /root, /etc, /opt, /srv o /var");
        }
        if d.kind == "text" && d.content.is_empty() {
            issue(&mut v, k("content"), "un señuelo de texto libre necesita su contenido");
        }
        if d.content.len() > 16 * 1024 {
            issue(&mut v, k("content"), "hasta 16 KiB por señuelo");
        }
        blob += 2 + d.path.len() + 8 + d.content.len().max(512);
    }
    if blob > DECOYS_MAX {
        issue(&mut v, "decoys", format!("el contenido de todos los señuelos pasa de {} KiB", DECOYS_MAX / 1024));
    }
    if let Some(p) = m.deception.dave_policy {
        for g in 0..2u8 {
            let on: Vec<&str> = DAVE_FEATURES.iter().filter(|f| f.2 == g && p & (1 << f.0) != 0).map(|f| f.1).collect();
            if on.len() > 1 {
                issue(&mut v, "deception.dave_policy", format!("{} se excluyen entre si", on.join(" y ")));
            }
        }
    }
    v
}

// ───────────────────────────── el contenido de los señuelos ─────────────────────────────

fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    let mut got = 0;
    while got < n {
        // SAFETY: el buffer es nuestro y del largo pedido.
        let r = unsafe { libc::getrandom(b[got..].as_mut_ptr().cast(), n - got, 0) };
        if r <= 0 {
            break;
        }
        got += r as usize;
    }
    b
}

fn rand_from(alpha: &[u8], n: usize) -> String {
    rand_bytes(n).iter().map(|x| alpha[*x as usize % alpha.len()] as char).collect()
}

const UPPER_DIG: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn b64(data: &[u8]) -> String {
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for k in 0..4 {
            if k <= c.len() {
                s.push(B64[((n >> (18 - 6 * k)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// Un contenido CREIBLE y SINTETICO para el tipo de señuelo · los secretos son aleatorios (no sirven en ningun lado: son trampas), con la
/// forma exacta del de verdad (AKIA + 16 de base32, 40 de base64, la cabecera de OpenSSH…) porque una forma rara es un aviso.
pub fn generate(kind: &str, m: &Model) -> String {
    let host = if m.hostname.is_empty() { "srv" } else { m.hostname.as_str() };
    let dom = "internal.example.net";
    let net = m.interfaces.first().map(|i| i.ip.rsplit_once('.').map(|(a, _)| a.to_string()).unwrap_or_default()).unwrap_or_else(|| "10.20.4".into());
    match kind {
        "aws" => format!(
            "[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\nregion = us-east-1\n\n[deploy]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n",
            rand_from(UPPER_DIG, 16), rand_from(&B64[..62], 40), rand_from(UPPER_DIG, 16), rand_from(&B64[..62], 40)
        ),
        "ssh-key" => {
            let body = rand_bytes(300);
            let enc = b64(&body);
            let mut s = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACD");
            let mut first = true;
            for chunk in enc.as_bytes().chunks(70) {
                if first {
                    s.push_str(&String::from_utf8_lossy(&chunk[..chunk.len().min(55)]));
                    s.push('\n');
                    first = false;
                    continue;
                }
                s.push_str(&String::from_utf8_lossy(chunk));
                s.push('\n');
            }
            s.push_str("-----END OPENSSH PRIVATE KEY-----\n");
            s
        }
        "pgpass" => format!(
            "# host:port:database:user:password\n{net}.12:5432:finanzas:app_rw:{}\n{net}.12:5432:*:postgres:{}\nlocalhost:5432:*:{}:{}\n",
            rand_from(ALNUM, 18), rand_from(ALNUM, 20), m.user, rand_from(ALNUM, 14)
        ),
        "netrc" => format!(
            "machine git.{dom}\n  login {}\n  password {}\n\nmachine registry.{dom}\n  login ci-{}\n  password {}\n",
            m.user, rand_from(ALNUM, 24), host, rand_from(ALNUM, 32)
        ),
        "env" => format!(
            "APP_ENV=production\nDATABASE_URL=postgres://app_rw:{}@{net}.12:5432/app\nREDIS_URL=redis://:{}@{net}.13:6379/0\nJWT_SECRET={}\nSMTP_PASSWORD={}\n",
            rand_from(ALNUM, 16), rand_from(ALNUM, 16), rand_from(ALNUM, 48), rand_from(ALNUM, 14)
        ),
        "git-credentials" => format!("https://{}:ghp_{}@github.com\nhttps://oauth2:glpat-{}@git.{dom}\n", m.user, rand_from(ALNUM, 36), rand_from(ALNUM, 20)),
        "kubeconfig" => format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority-data: {}\n    server: https://{net}.20:6443\n  name: prod\ncontexts:\n- context:\n    cluster: prod\n    user: {}\n  name: prod\ncurrent-context: prod\nusers:\n- name: {}\n  user:\n    token: eyJhbGciOiJSUzI1NiIsImtpZCI6Ij{}\n",
            b64(&rand_bytes(48)), m.user, m.user, rand_from(ALNUM, 120)
        ),
        _ => String::new(),
    }
}

/// Completa lo que el modelo deja implicito ANTES de guardarlo: el contenido de los señuelos generados (una vez: queda guardado), el
/// hogar y la shell por omision.
pub fn complete(m: &mut Model) {
    if m.os == "windows" {
        if m.user.is_empty() {
            m.user = windows_profile_user().to_string();
        }
        m.home = format!("C:\\Users\\{}", m.user);
        m.shell = "C:\\Windows\\explorer.exe".into();
        m.gid = 513;                                            // «Ninguno» · el grupo primario de una cuenta local
    }
    if m.os == "linux" {
        if m.home.is_empty() && !m.user.is_empty() {
            m.home = format!("/home/{}", m.user);
        }
        if m.shell.is_empty() {
            m.shell = if m.distro == "alpine" { "/bin/ash".into() } else { "/bin/bash".into() };
        }
        if m.gid == 0 {
            m.gid = m.uid;
        }
    }
    let snapshot = m.clone();
    for d in &mut m.decoys {
        if d.content.is_empty() && d.kind != "text" {
            d.content = generate(&d.kind, &snapshot);
        }
        if d.mode.is_empty() {
            d.mode = DECOY_KINDS.iter().find(|k| k.0 == d.kind).map(|k| k.2.to_string()).unwrap_or_else(|| "644".into());
        }
        if d.owner.is_empty() {
            d.owner = snapshot.user.clone();
        }
    }
}

// ───────────────────────────── lo que viaja por fw_cfg ─────────────────────────────

/// El TOML de `persona/persona.c`, con los instantes absolutos calculados contra `now` (segundos desde la epoca).
pub fn render_toml(m: &Model, now: i64) -> String {
    let boot = now - m.uptime_s;
    let mut s = String::new();
    let q = |k: &str, v: &str| format!("{k} = \"{v}\"\n");
    s.push_str(&format!("# generado por el diseñador de sothostd · {}\n", m.name));
    s.push_str(&q("name", &m.name));
    if m.os == "windows" {
        s.push_str(&q("os", "windows"));
        if !m.timezone.is_empty() {
            s.push_str(&q("timezone", &m.timezone));
        }
    } else {
        s.push_str(&q("distro", &m.distro));
    }
    s.push_str(&q("hostname", &m.hostname));
    s.push_str(&q("user", &m.user));
    s.push_str(&format!("uid = {}\ngid = {}\n", m.uid, m.gid));
    if !m.home.is_empty() {
        s.push_str(&q("home", &m.home));
    }
    if !m.shell.is_empty() {
        s.push_str(&q("shell", &m.shell));
    }
    s.push_str(&format!("boot_time = {boot}\nwall_clock = {now}\n"));
    let mask: u64 = if m.ncpu >= 64 { u64::MAX } else { (1u64 << m.ncpu) - 1 };
    s.push_str(&format!("ncpu = {}\naffinity_mask = {}\nram_bytes = {}\n", m.ncpu, mask, u64::from(m.ram_gib) << 30));
    for f in &m.interfaces {
        s.push_str("\n[[interfaces]]\n");
        s.push_str(&q("name", &f.name));
        s.push_str(&q("ip", &f.ip));
        if !f.gw.is_empty() {
            s.push_str(&q("gw", &f.gw));
        }
        if !f.dns.is_empty() {
            s.push_str(&q("dns", &f.dns));
        }
        s.push_str(&q("netmask", &f.netmask));
    }
    for p in &m.processes {
        s.push_str(&format!("\n[[processes]]\npid = {}\nppid = {}\nstart_time = {}\n", p.pid, p.ppid, now - p.age_s));
        s.push_str(&q("cmd", &p.cmd));
        s.push_str(&q("owner", &p.owner));
    }
    let mt = |d: f64| now - (d * 86400.0) as i64;
    for f in &m.files {
        s.push_str("\n[[files]]\n");
        s.push_str(&q("path", &f.path));
        s.push_str(&q("owner", &f.owner));
        s.push_str(&format!("mtime = {}\nsize = {}\n", mt(f.age_days), f.size));
    }
    for d in &m.decoys {
        s.push_str("\n[[decoys]]\n");
        s.push_str(&q("path", &d.path));
        s.push_str(&q("owner", &d.owner));
        s.push_str(&format!("mtime = {}\nsize = {}\n", mt(d.age_days), d.content.len()));
    }
    s
}

/// `SDCY1\n` + registros { u16 largo_ruta; ruta; u32 modo; u32 largo; datos } (little endian) · lo lee `ov_build` en backends_static.c.
pub fn render_decoys(m: &Model) -> Vec<u8> {
    let mut out = b"SDCY1\n".to_vec();
    for d in &m.decoys {
        let mode = parse_mode(&d.mode).or_else(|| kind_mode(&d.kind)).unwrap_or(0o644);
        out.extend_from_slice(&(d.path.len() as u16).to_le_bytes());
        out.extend_from_slice(d.path.as_bytes());
        out.extend_from_slice(&mode.to_le_bytes());
        out.extend_from_slice(&(d.content.len() as u32).to_le_bytes());
        out.extend_from_slice(d.content.as_bytes());
    }
    out
}

// ───────────────────────────── el almacen ─────────────────────────────

pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn new(state: &Path) -> Self {
        Store { dir: state.join("personas") }
    }
    fn path(&self, name: &str) -> Option<PathBuf> {
        valid_design_name(name).then(|| self.dir.join(format!("{name}.json")))
    }
    pub fn list(&self) -> Vec<Value> {
        let mut out = vec![];
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return out };
        let mut names: Vec<String> = rd.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".json")).map(str::to_owned)).filter(|n| valid_design_name(n)).collect();
        names.sort();
        for n in names {
            match self.get(&n) {
                Ok(m) => out.push(json!({"name": m.name, "description": m.description, "os": m.os, "distro": m.distro, "hostname": m.hostname, "user": m.user,
                                         "decoys": m.decoys.len(), "dave_policy": m.deception.dave_policy, "valid": validate(&m).is_empty()})),
                Err(e) => out.push(json!({"name": n, "error": e})),
            }
        }
        out
    }
    pub fn get(&self, name: &str) -> Result<Model, String> {
        let p = self.path(name).ok_or("nombre invalido")?;
        let t = std::fs::read_to_string(&p).map_err(|_| format!("no existe la persona {name:?}"))?;
        serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))
    }
    pub fn exists(&self, name: &str) -> bool {
        self.path(name).map(|p| p.exists()).unwrap_or(false)
    }
    /// Guarda (crear o reemplazar).  El modelo ya viene completado y validado.
    pub fn put(&self, m: &Model) -> std::io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
        let p = self.path(&m.name).ok_or_else(|| std::io::Error::other("nombre invalido"))?;
        let tmp = p.with_extension("json.tmp");
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(serde_json::to_string_pretty(m).unwrap_or_default().as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(tmp, p)
    }
    pub fn delete(&self, name: &str) -> std::io::Result<bool> {
        let Some(p) = self.path(name) else { return Ok(false) };
        match std::fs::remove_file(p) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

/// Lo que la pagina necesita para armar el formulario: distros, shells, tipos de señuelo, caracteristicas de engaño y topes.
pub fn catalog() -> Value {
    json!({
        "distros": DISTROS.iter().map(|d| json!({"id": d.0, "label": d.1})).collect::<Vec<_>>(),
        "shells": SHELLS,
        "timezones": TIMEZONES,
        "decoy_kinds": DECOY_KINDS.iter().map(|k| json!({"id": k.0, "label": k.1, "mode": k.2})).collect::<Vec<_>>(),
        "dave_features": DAVE_FEATURES.iter().map(|f| json!({"bit": f.0, "name": f.1, "group": f.2, "what": f.3})).collect::<Vec<_>>(),
        "limits": {"interfaces": MAX_IFACES, "processes": MAX_PROCS, "files": MAX_FILES, "decoys": MAX_DECOYS,
                   "linux_hostname": LINUX_HOST_MAX, "windows_hostname": WINDOWS_HOST_MAX, "string": STR_MAX - 1},
    })
}

/// Una persona de ejemplo para empezar (la pagina la ofrece como «nueva»).
pub fn example() -> Model {
    let mut m = Model {
        name: "fin-ws-07".into(),
        description: "Estacion de trabajo de finanzas".into(),
        os: "linux".into(),
        distro: "debian".into(),
        timezone: String::new(),
        hostname: "fin-ws-07".into(),
        user: "carla".into(),
        uid: 1002,
        gid: 1002,
        uptime_s: 9 * 86400 + 3 * 3600,
        ncpu: 4,
        ram_gib: 16,
        interfaces: vec![Iface { name: "eth0".into(), ip: "10.20.4.37".into(), netmask: "255.255.255.0".into(), gw: "10.20.4.1".into(), dns: "10.20.4.1".into() }],
        processes: vec![
            Proc { pid: 812, ppid: 1, age_s: 9 * 86400, cmd: "/usr/sbin/cron -f".into(), owner: "root".into() },
            Proc { pid: 1490, ppid: 1, age_s: 9 * 86400, cmd: "/usr/sbin/sshd -D".into(), owner: "root".into() },
        ],
        decoys: vec![
            Decoy { path: "/home/carla/.aws/credentials".into(), owner: "carla".into(), age_days: 41.0, kind: "aws".into(), ..Default::default() },
            Decoy { path: "/home/carla/finanzas/.env".into(), owner: "carla".into(), age_days: 12.5, kind: "env".into(), ..Default::default() },
        ],
        ..Default::default()
    };
    m.deception.dave_policy = Some(0xF5);
    complete(&mut m);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_ejemplo_es_valido_y_rinde_lo_que_el_invitado_lee() {
        let m = example();
        assert_eq!(validate(&m), vec![], "el ejemplo tiene que pasar");
        let t = render_toml(&m, 1_760_000_000);
        assert!(t.contains("distro = \"debian\"") && t.contains("hostname = \"fin-ws-07\"") && t.contains("affinity_mask = 15"));
        assert!(t.contains(&format!("boot_time = {}", 1_760_000_000 - m.uptime_s)));
        for line in t.lines() {
            assert!(line.len() < 512, "el parser del invitado lee hasta 511 por linea");
        }
        let b = render_decoys(&m);
        assert!(b.starts_with(b"SDCY1\n"));
        assert!(m.decoys.iter().all(|d| !d.content.is_empty() && t.contains(&format!("size = {}", d.content.len()))), "el tamaño declarado es el del contenido");
    }

    #[test]
    fn las_zonas_son_las_que_la_caja_sabe_contestar() {
        // dave/nt/tz.h es la tabla del invitado: una zona que el diseñador ofrece y la caja no conoce caeria a UTC sin aviso
        const TZ: &str = include_str!("../../../dave/nt/tz.h");
        let a = TZ.find("DAVE_TZ[] = {").expect("tabla DAVE_TZ");
        let keys: Vec<&str> = TZ[a..].lines().filter_map(|l| l.trim().strip_prefix("{ \"")).map(|l| &l[..l.find('"').unwrap()]).collect();
        assert_eq!(keys, TIMEZONES, "TIMEZONES (designer.rs) y DAVE_TZ (dave/nt/tz.h) tienen que ser la misma lista, en el mismo orden");
        let mut m = example();
        m.os = "windows".into();
        m.timezone = "Hora de Marte".into();
        assert!(validate(&m).iter().any(|i| i.field == "timezone"));
        m.timezone = "Central Standard Time (Mexico)".into();
        assert!(!validate(&m).iter().any(|i| i.field == "timezone"));
        assert!(render_toml(&m, 1_789_646_986).contains("timezone = \"Central Standard Time (Mexico)\""));
    }

    #[test]
    fn las_invariantes_del_invitado_se_rechazan_aca() {
        let base = example();
        let bad = |f: &dyn Fn(&mut Model), field: &str| {
            let mut m = base.clone();
            f(&mut m);
            let v = validate(&m);
            assert!(v.iter().any(|i| i.field.starts_with(field)), "se esperaba un error en {field}: {v:?}");
        };
        bad(&|m| m.processes[0].age_s = m.uptime_s + 1, "processes[0].age_s"); // PROC_BEFORE_BOOT
        bad(&|m| m.decoys[0].age_days = -1.0, "decoys[0].age_days"); // FILE_IN_FUTURE
        bad(&|m| m.decoys[0].owner = "root".into(), "decoys[0].owner"); // OWNER_MISMATCH
        bad(&|m| m.interfaces[0].gw = "192.168.1.1".into(), "interfaces[0].gw"); // NET_SPLIT
        bad(&|m| m.ncpu = 0, "ncpu"); // CPU_MASK
        bad(&|m| m.hostname = "un-nombre-de-maquina-muy-largo".into(), "hostname"); // no cabe en la fila de la distro
        bad(&|m| m.distro = "gentoo".into(), "distro");
        bad(&|m| m.user = "root".into(), "user");
        bad(&|m| m.decoys[0].path = "/home/carla/../etc/shadow".into(), "decoys[0].path");
        bad(&|m| m.processes[0].cmd = "cron \"x\"".into(), "processes[0].cmd"); // …pero no en una cadena del TOML
        bad(&|m| m.deception.dave_policy = Some(0b11), "deception.dave_policy"); // sin-depurador y con-depurador
    }

    #[test]
    fn un_contenido_con_comillas_si_vale_porque_no_pasa_por_el_toml() {
        let mut m = example();
        m.decoys[1].kind = "text".into();
        m.decoys[1].content = "clave=\"x\"\n".into();
        assert!(validate(&m).iter().all(|i| !i.field.starts_with("decoys[1].content")));
    }

    #[test]
    fn los_generados_tienen_la_forma_de_los_de_verdad() {
        let m = example();
        let aws = generate("aws", &m);
        let id = aws.lines().find(|l| l.starts_with("aws_access_key_id")).unwrap().rsplit(' ').next().unwrap();
        assert!(id.starts_with("AKIA") && id.len() == 20);
        assert!(generate("ssh-key", &m).starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert_ne!(generate("aws", &m), aws, "aleatorio: dos señuelos no comparten secreto");
    }

    #[test]
    fn los_topes_son_los_del_invitado() {
        let h = std::fs::read_to_string(format!("{}/../../persona/persona.h", env!("CARGO_MANIFEST_DIR"))).unwrap();
        for (k, v) in [("PERSONA_STR_MAX", STR_MAX), ("PERSONA_MAX_IFACES", MAX_IFACES), ("PERSONA_MAX_PROCS", MAX_PROCS), ("PERSONA_MAX_FILES", MAX_FILES), ("PERSONA_MAX_DECOYS", MAX_DECOYS)] {
            let l = h.lines().find(|l| l.starts_with(&format!("#define {k} "))).unwrap_or_else(|| panic!("{k} no esta en persona.h"));
            assert_eq!(l.split_whitespace().nth(2).unwrap().parse::<usize>().unwrap(), v, "{k}");
        }
        let s = std::fs::read_to_string(format!("{}/../../include/lucas/persona_session.h", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let l = s.lines().find(|l| l.starts_with("#define LUCAS_PERSONA_HOST_MAX")).unwrap();
        assert_eq!(l.split_whitespace().nth(2).unwrap().parse::<usize>().unwrap(), LINUX_HOST_MAX + 1);
    }
}
