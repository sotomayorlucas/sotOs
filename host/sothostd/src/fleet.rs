//! Fase 8 · la flota del laboratorio: varias instancias en un host, cada una con su perfil, su canal de control, su telemetria y su directorio de estado.
//!
//! UN solo daemon las gestiona (un panel, una auditoria, un roster).  Las rutas de siempre (`/api/v1/vm/...`) siguen apuntando a la instancia POR DEFECTO —la que recibe `serve --profile`—, asi que
//! nada de lo que ya existe cambia; `/api/v1/instances/{nombre}/...` llega a cualquiera con las MISMAS rutas y la MISMA tabla de roles (`rbac::rule_for` mira la operacion de adentro), y
//! `/api/v1/fleet...` es el inventario y la creacion.  La guarda (identidad, rol, CSRF, ritmo, auditoria) se aplica UNA vez en la entrada.
//!
//! LAS PLANTILLAS SON LA FRONTERA DE CONFIANZA.  Una plantilla es un perfil de VM (un `*.toml`, sin nombre, sin puertos y sin MAC) mas una seccion `[template]`.  La cura un admin en disco.  Quien
//! crea instancias por la API (operator) elige UNA plantilla y un nombre: `control.write`, `net.egress`, `net.restrict`, la memoria y las rutas salen de la plantilla y no se pueden pedir desde afuera.
//!
//! Que comparte y que no: cada instancia tiene SU directorio `<estado>/<nombre>/` (overlay qcow2, sockets, telemetria, escenarios, `profile.toml`, `fleet.json`); comparten la auditoria
//! (cada entrada dice a que instancia se refiere), el roster y la PKI.  Los puertos del host (`hostfwd`, siempre en loopback) y la MAC salen de un pool y NO se repiten entre instancias.
//!
//! Lo que se midio y manda los topes: un invitado NO arranca con menos de 4 GiB (1 y 2 GiB no levantan el canal de control) y ocupa ~2,2 GiB reales del host una vez arrancado.

use crate::api::{self, ApiError, App};
use crate::audit::Audit;
use crate::auth::{AuthState, Ident};
use crate::cfgtx::{ApplyReq, ChangeReq};
use crate::config::{FleetCfg, Profile};
use crate::rbac;
use crate::vm::{host_available_mb, now_ms, Vm, VmError};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tower::ServiceExt;

#[derive(Debug, thiserror::Error)]
pub enum FleetError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NoCapacity(String),
    #[error("{0}")]
    Io(String),
    #[error(transparent)]
    Vm(#[from] VmError),
}

fn io(what: &str) -> impl Fn(std::io::Error) -> FleetError + '_ {
    move |e| FleetError::Io(format!("{what}: {e}"))
}

// ───────────────────────────── plantillas ─────────────────────────────

#[derive(Debug, Clone)]
pub struct Template {
    pub name: String,
    pub description: String,
    /// La persona del senuelo que se aplica (por el gestor de configuracion) cuando el invitado esta listo.  Exige `control.enabled` y `control.write`.
    pub persona: Option<u32>,
    /// Contra este directorio se resuelven las rutas relativas del perfil.
    pub base_dir: PathBuf,
    /// El perfil, SIN la seccion `[template]`.
    pub table: toml::Table,
    /// Una plantilla rota se lista igual, con su error (para que se vea que falta arreglar).
    pub error: Option<String>,
    pub path: PathBuf,
}

pub fn valid_template_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.starts_with(|c: char| c.is_ascii_lowercase()) && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Normaliza LEXICAMENTE (sin `..` ni `.`) una ruta contra `base` (igual que `Profile::resolve`).
fn abs_path(base: &Path, p: &str) -> PathBuf {
    let pb = Path::new(p);
    let joined = if pb.is_absolute() { pb.to_path_buf() } else { base.join(pb) };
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

fn forwards_in(t: &toml::Table) -> usize {
    t.get("net").and_then(|n| n.get("forward")).and_then(|f| f.as_array()).map(Vec::len).unwrap_or(0)
}

/// Arma el texto del perfil de una instancia: el nombre, la MAC y los puertos del pool; las rutas, absolutas.  Lo demas es de la plantilla, tal cual.
pub fn materialize(base_dir: &Path, table: &toml::Table, name: &str, mac: &str, ports: &[u16]) -> Result<String, FleetError> {
    let mut t = table.clone();
    let bad = |m: &str| FleetError::Invalid(format!("plantilla: {m}"));
    let vm = t.entry("vm").or_insert_with(|| toml::Value::Table(Default::default())).as_table_mut().ok_or_else(|| bad("[vm] no es una tabla"))?;
    vm.insert("name".into(), toml::Value::String(name.into()));
    let net = t.entry("net").or_insert_with(|| toml::Value::Table(Default::default())).as_table_mut().ok_or_else(|| bad("[net] no es una tabla"))?;
    net.insert("mac".into(), toml::Value::String(mac.into()));
    if let Some(fw) = net.get_mut("forward") {
        let arr = fw.as_array_mut().ok_or_else(|| bad("[[net.forward]] no es una lista"))?;
        if arr.len() > ports.len() {
            return Err(bad("hay mas [[net.forward]] que puertos asignados"));
        }
        for (i, f) in arr.iter_mut().enumerate() {
            let ft = f.as_table_mut().ok_or_else(|| bad("[[net.forward]] no es una tabla"))?;
            ft.insert("host_port".into(), toml::Value::Integer(i64::from(ports[i])));
        }
    }
    for (sec, key) in [("boot", "kernel"), ("boot", "initrd"), ("disk", "image")] {
        if let Some(v) = t.get_mut(sec).and_then(|s| s.as_table_mut()).and_then(|s| s.get_mut(key)) {
            if let Some(p) = v.as_str() {
                *v = toml::Value::String(abs_path(base_dir, p).to_string_lossy().into_owned());
            }
        }
    }
    toml::to_string(&toml::Value::Table(t)).map_err(|e| FleetError::Invalid(format!("no se pudo escribir el perfil: {e}")))
}

/// Lee una plantilla; las que no sirven vuelven con `error` en lugar de desaparecer.
pub fn load_template(path: &Path) -> Template {
    let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
    let base_dir = path.canonicalize().ok().and_then(|c| c.parent().map(Path::to_path_buf)).unwrap_or_else(|| PathBuf::from("."));
    let mut t = Template { name: name.clone(), description: String::new(), persona: None, base_dir, table: Default::default(), error: None, path: path.to_path_buf() };
    let res = (|| -> Result<(), String> {
        if !valid_template_name(&name) {
            return Err("el nombre del archivo: minusculas, digitos y guiones, empieza con letra".into());
        }
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut table: toml::Table = toml::from_str(&text).map_err(|e| e.to_string())?;
        if let Some(meta) = table.remove("template") {
            let m = meta.as_table().ok_or("[template] no es una tabla")?;
            for k in m.keys() {
                if !matches!(k.as_str(), "description" | "persona") {
                    return Err(format!("[template] {k:?}: solo description y persona"));
                }
            }
            t.description = m.get("description").and_then(|d| d.as_str()).unwrap_or("").chars().take(200).collect();
            t.persona = match m.get("persona") {
                None => None,
                Some(v) => Some(v.as_integer().filter(|n| (0..=63).contains(n)).ok_or("[template] persona: un indice del catalogo (0..63)")? as u32),
            };
        }
        t.table = table;
        // la prueba de fuego: con un nombre, una MAC y puertos de mentira tiene que dar un perfil que el daemon acepte
        let probe_ports: Vec<u16> = (0..forwards_in(&t.table)).map(|i| 20_000 + i as u16).collect();
        let probe = materialize(&t.base_dir, &t.table, "probe", "da:3f:8b:00:00:01", &probe_ports).map_err(|e| e.to_string())?;
        let p = Profile::parse(&probe).map_err(|e| e.to_string())?;
        if t.persona.is_some() && !(p.control.enabled && p.control.write) {
            return Err("[template] persona necesita control.enabled y control.write (la persona se aplica por el canal de escritura)".into());
        }
        Ok(())
    })();
    if let Err(e) = res {
        t.error = Some(e);
    }
    t
}

pub fn load_templates(dirs: &[PathBuf]) -> Vec<Template> {
    let mut out: BTreeMap<String, Template> = BTreeMap::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else { continue };
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().map(|x| x == "toml").unwrap_or(false)).collect();
        files.sort();
        for f in files {
            let t = load_template(&f);
            out.entry(t.name.clone()).or_insert(t);          // la primera que aparece gana: el directorio del perfil antes que el del estado
        }
    }
    out.into_values().collect()
}

// ───────────────────────────── instancias ─────────────────────────────

/// Lo que la flota recuerda de cada instancia (`<estado>/<nombre>/fleet.json`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FleetMeta {
    pub template: Option<String>,
    pub created_ms: u64,
    pub created_by: String,
    /// `cli` (la instancia por defecto) | `template` | `clone`
    pub origin: String,
    pub cloned_from: Option<String>,
    pub snapshot: Option<String>,
}

pub struct Entry {
    pub name: String,
    pub app: Arc<App>,
    pub router: Router,
    pub meta: FleetMeta,
    pub is_default: bool,
    /// El texto del perfil con que se creo (para clonar).
    pub profile_text: String,
    pub profile_dir: PathBuf,
}

pub struct Fleet {
    pub state: PathBuf,
    listen: SocketAddr,
    csrf: String,
    auth: Arc<AuthState>,
    audit: Arc<Audit>,
    pub cfg: FleetCfg,
    template_dirs: Vec<PathBuf>,
    default: String,
    entries: RwLock<BTreeMap<String, Arc<Entry>>>,
    op: Mutex<()>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CreateReq {
    pub name: String,
    pub template: String,
    #[serde(default)]
    pub start: bool,
    /// Una persona del diseñador (`<estado>/personas/<design>.json`): la instancia arranca con ella (fw_cfg) en vez de la persona de la plantilla.
    #[serde(default)]
    pub design: Option<String>,
    /// La mascara de engaño de las cajas Windows; por omision, la de la persona diseñada (o ninguna).
    #[serde(default)]
    pub dave_policy: Option<u8>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LaunchReq {
    pub template: String,
    #[serde(default = "one")]
    pub count: usize,
    /// El prefijo de los nombres (`<prefijo>-01`, `-02`...); por omision, el de la plantilla.
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default = "yes")]
    pub start: bool,
    #[serde(default)]
    pub design: Option<String>,
    #[serde(default)]
    pub dave_policy: Option<u8>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CloneReq {
    pub name: String,
    /// Un snapshot de la instancia de origen: el clon lo restaura en su primer arranque.
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub start: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DestroyReq {
    /// Hay que repetir el nombre: destruir borra el overlay, los snapshots y la telemetria.
    #[serde(default)]
    pub confirm: String,
}

fn one() -> usize { 1 }
fn yes() -> bool { true }

fn mkdir_private(p: &Path) -> Result<(), FleetError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(p).map_err(io(&p.display().to_string()))
}

fn write_private(p: &Path, text: &str) -> Result<(), FleetError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p).map_err(io(&p.display().to_string()))?;
    f.write_all(text.as_bytes()).map_err(io(&p.display().to_string()))
}

impl Fleet {
    /// Abre la flota: la instancia por defecto (la del perfil de la linea de comandos) mas las que el estado recuerda (`<estado>/*/profile.toml` + `fleet.json`), readoptando las VM que sobrevivieron.
    pub async fn open(default_vm: Arc<Vm>, default_profile: &Path, state: &Path, listen: SocketAddr, csrf: String, auth: Arc<AuthState>) -> Arc<Fleet> {
        let cfg = default_vm.profile.fleet.clone();
        let mut template_dirs = vec![];
        if let Some(t) = &cfg.templates {
            template_dirs.push(default_vm.profile.resolve(t));
        }
        template_dirs.push(state.join("templates"));
        let default = default_vm.profile.vm.name.clone();
        let audit = default_vm.audit.clone();
        let fleet = Arc::new(Fleet {
            state: state.to_path_buf(),
            listen,
            csrf,
            auth,
            audit,
            cfg,
            template_dirs,
            default: default.clone(),
            entries: RwLock::new(BTreeMap::new()),
            op: Mutex::new(()),
        });
        let default_meta = std::fs::read_to_string(default_vm.paths.dir.join("fleet.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(FleetMeta { origin: "cli".into(), created_ms: now_ms(), created_by: "local".into(), ..Default::default() });
        let text = std::fs::read_to_string(default_profile).unwrap_or_default();
        let pdir = default_vm.profile.base_dir.clone();
        let e = fleet.make_entry(default_vm, default_meta, true, text, pdir);
        fleet.entries.write().await.insert(default.clone(), e);
        // las que el estado recuerda
        if let Ok(rd) = std::fs::read_dir(state) {
            let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
            dirs.sort();
            for d in dirs {
                let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
                if name == default || !rbac::valid_instance_name(&name) || !d.join("profile.toml").is_file() || !d.join("fleet.json").is_file() {
                    continue;
                }
                match fleet.load_one(&name).await {
                    Ok(e) => {
                        if e.app.vm.adopt().await {
                            tracing::info!("flota: readopte la VM de {name}");
                        }
                        fleet.entries.write().await.insert(name, e);
                    }
                    Err(err) => tracing::error!("flota: no pude cargar la instancia {name}: {err}"),
                }
            }
        }
        fleet
    }

    fn make_entry(&self, vm: Arc<Vm>, meta: FleetMeta, is_default: bool, profile_text: String, profile_dir: PathBuf) -> Arc<Entry> {
        let name = vm.profile.vm.name.clone();
        let app = App::new(vm, self.listen, self.csrf.clone(), self.auth.clone());
        let router = api::inner_router(app.clone());
        Arc::new(Entry { name, app, router, meta, is_default, profile_text, profile_dir })
    }

    async fn load_one(&self, name: &str) -> Result<Arc<Entry>, FleetError> {
        let dir = self.state.join(name);
        let text = std::fs::read_to_string(dir.join("profile.toml")).map_err(io("profile.toml"))?;
        let meta: FleetMeta = serde_json::from_str(&std::fs::read_to_string(dir.join("fleet.json")).map_err(io("fleet.json"))?).map_err(|e| FleetError::Invalid(format!("fleet.json: {e}")))?;
        let profile = Profile::load(&dir.join("profile.toml")).map_err(|e| FleetError::Invalid(e.to_string()))?;
        if profile.vm.name != name {
            return Err(FleetError::Invalid(format!("profile.toml dice {:?} y el directorio es {name:?}", profile.vm.name)));
        }
        let vm = Vm::new(profile, &self.state, self.audit.clone())?;
        if let Some(t) = &vm.telemetry {
            t.ensure_exporter();
        }
        Ok(self.make_entry(vm, meta, false, text, dir))
    }

    pub async fn get(&self, name: &str) -> Option<Arc<Entry>> {
        self.entries.read().await.get(name).cloned()
    }

    pub async fn default_entry(&self) -> Arc<Entry> {
        self.get(&self.default).await.expect("la instancia por defecto siempre existe")
    }

    pub async fn names(&self) -> Vec<String> {
        self.entries.read().await.keys().cloned().collect()
    }

    pub fn templates(&self) -> Vec<Template> {
        load_templates(&self.template_dirs)
    }

    pub fn find_template(&self, name: &str) -> Result<Template, FleetError> {
        let t = self.templates().into_iter().find(|t| t.name == name).ok_or_else(|| FleetError::NotFound(format!("no existe la plantilla {name:?}")))?;
        match &t.error {
            Some(e) => Err(FleetError::Invalid(format!("la plantilla {name:?} no es utilizable: {e}"))),
            None => Ok(t),
        }
    }

    // ── asignacion de recursos ──

    async fn used(&self) -> (HashSet<u16>, HashSet<String>) {
        let mut ports = HashSet::new();
        let mut macs = HashSet::new();
        for e in self.entries.read().await.values() {
            for f in &e.app.vm.profile.net.forward {
                ports.insert(f.host_port);
            }
            macs.insert(e.app.vm.profile.net.mac.to_ascii_lowercase());
        }
        (ports, macs)
    }

    fn alloc_ports(&self, n: usize, used: &HashSet<u16>) -> Result<Vec<u16>, FleetError> {
        let mut out = vec![];
        for p in self.cfg.port_base..self.cfg.port_base.saturating_add(self.cfg.port_count) {
            if out.len() == n {
                break;
            }
            if used.contains(&p) || out.contains(&p) {
                continue;
            }
            // libre de verdad en el host (otra cosa puede estar escuchando ahi)
            if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
                out.push(p);
            }
        }
        if out.len() < n {
            return Err(FleetError::NoCapacity(format!("no hay {n} puertos libres en {}..{} (fleet.port_base/port_count)", self.cfg.port_base, self.cfg.port_base + self.cfg.port_count)));
        }
        Ok(out)
    }

    pub async fn capacity_left(&self) -> usize {
        self.cfg.max_instances.saturating_sub(self.entries.read().await.len())
    }

    // ── crear ──

    fn dir_of(&self, name: &str) -> PathBuf {
        self.state.join(name)
    }

    async fn check_new_name(&self, name: &str) -> Result<(), FleetError> {
        if !rbac::valid_instance_name(name) {
            return Err(FleetError::Invalid(format!("nombre {name:?}: minusculas, digitos y guiones, empieza con letra, hasta 32, y no uno reservado ({})", crate::config::RESERVED_INSTANCE_NAMES.join(", "))));
        }
        if self.entries.read().await.contains_key(name) || self.dir_of(name).exists() {
            return Err(FleetError::Conflict(format!("ya existe una instancia (o un directorio) llamada {name:?}")));
        }
        Ok(())
    }

    /// Crea (sin arrancar) una instancia a partir del texto de un perfil-plantilla.
    async fn create_from(&self, who: &Ident, name: &str, base_dir: &Path, table: &toml::Table, meta_template: Option<String>, origin: &str, extra: impl FnOnce(&Path) -> Result<(), FleetError>, cloned: Option<(String, Option<String>)>) -> Result<Arc<Entry>, FleetError> {
        self.check_new_name(name).await?;
        if self.capacity_left().await == 0 {
            return Err(FleetError::NoCapacity(format!("hay {} instancias (fleet.max_instances): destrui alguna antes de crear otra", self.cfg.max_instances)));
        }
        // El margen de memoria del host es de TODO el daemon (el del perfil por defecto): cada instancia lleva ese valor en su perfil, venga de donde venga la plantilla.
        let mut table = table.clone();
        let mut fl = toml::Table::new();
        fl.insert("min_free_mb".into(), toml::Value::Integer(i64::try_from(self.cfg.min_free_mb).unwrap_or(i64::MAX)));
        fl.insert("reserve_pct".into(), toml::Value::Integer(i64::from(self.cfg.reserve_pct)));
        fl.insert("meminfo".into(), toml::Value::String(self.cfg.meminfo.clone()));
        table.insert("fleet".into(), toml::Value::Table(fl));
        let table = &table;
        let (used_ports, used_macs) = self.used().await;
        let ports = self.alloc_ports(forwards_in(table), &used_ports)?;
        let mac = Self::alloc_mac(table, name, &used_macs);
        let text = materialize(base_dir, table, name, &mac, &ports)?;
        let dir = self.dir_of(name);
        mkdir_private(&dir)?;
        let built = (|| -> Result<(), FleetError> {
            extra(&dir)?;
            write_private(&dir.join("profile.toml"), &text)?;
            let meta = FleetMeta { template: meta_template.clone(), created_ms: now_ms(), created_by: who.name.clone(), origin: origin.into(), cloned_from: cloned.as_ref().map(|c| c.0.clone()), snapshot: cloned.as_ref().and_then(|c| c.1.clone()) };
            write_private(&dir.join("fleet.json"), &serde_json::to_string_pretty(&meta).unwrap())?;
            Ok(())
        })();
        if let Err(e) = built {
            let _ = std::fs::remove_dir_all(&dir);              // a medio crear: no deja un directorio huerfano
            return Err(e);
        }
        let entry = match self.load_one(name).await {
            Ok(e) => e,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        self.entries.write().await.insert(name.to_string(), entry.clone());
        let _ = self.audit.append(&who.name, "fleet.create", json!({"instance": name, "template": meta_template, "origin": origin, "mac": mac, "ports": ports, "cloned_from": cloned.map(|c| c.0)}), true, "");
        Ok(entry)
    }

    /// La MAC: el prefijo (OUI) de la plantilla —o uno administrado localmente por omision— y 3 bytes que salen del nombre; si choca con otra instancia, se corre hasta que no.
    fn alloc_mac(table: &toml::Table, name: &str, used: &HashSet<String>) -> String {
        let prefix: Vec<u8> = table
            .get("net")
            .and_then(|n| n.get("mac"))
            .and_then(|m| m.as_str())
            .map(|m| m.split(':').filter_map(|p| u8::from_str_radix(p, 16).ok()).collect::<Vec<u8>>())
            .filter(|v| v.len() == 6)
            .map(|v| v[..3].to_vec())
            .unwrap_or_else(|| vec![0xda, 0x3f, 0x8b]);
        let h = Sha256::digest(name.as_bytes());
        let mut tail = [h[0], h[1], h[2]];
        loop {
            let mac = format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", prefix[0], prefix[1], prefix[2], tail[0], tail[1], tail[2]);
            if !used.contains(&mac) {
                return mac;
            }
            let n = (u32::from(tail[0]) << 16 | u32::from(tail[1]) << 8 | u32::from(tail[2])).wrapping_add(1);
            tail = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        }
    }

    pub async fn create(&self, who: &Ident, req: CreateReq) -> Result<Value, FleetError> {
        let _g = self.op.lock().await;
        let t = self.find_template(&req.template)?;
        let pack = design_pack(&self.state, req.design.as_deref(), req.dave_policy)?;
        let table = match &pack { Some(p) => with_design(&t.table, &self.dir_of(&req.name), p), None => t.table.clone() };
        let e = self.create_from(who, &req.name, &t.base_dir, &table, Some(t.name.clone()), "template", |dir| pack.as_ref().map_or(Ok(()), |p| write_design_files(dir, p)), None).await?;
        let persona = if pack.as_ref().is_some_and(|p| !p.toml.is_empty()) { None } else { t.persona };
        let started = if req.start { Some(self.start_entry(who, &e, persona).await) } else { None };
        if let (Some(p), true) = (&pack, req.start) {
            if !p.toml.is_empty() {
                spawn_design_watch(e.clone(), p.name.clone(), p.hostname.clone(), who.clone(), self.audit.clone(), self.cfg.persona_wait_s);
            }
        }
        Ok(json!({"instance": describe(&e).await, "started": started, "design": pack.as_ref().map(|p| p.name.clone())}))
    }

    /// Arranca una instancia; si la plantilla trae una persona, la aplica cuando el invitado este listo.
    async fn start_entry(&self, who: &Ident, e: &Arc<Entry>, persona: Option<u32>) -> Value {
        e.app.vm.console.clear_designed();
        match e.app.vm.start(false).await {
            Ok(_) => {
                if let Some(p) = persona {
                    spawn_persona(e.clone(), p, who.clone(), self.audit.clone(), self.cfg.persona_wait_s);
                }
                json!({"ok": true})
            }
            Err(err) => json!({"ok": false, "error": err.to_string()}),
        }
    }

    /// Varias instancias de UNA plantilla en una sola accion.  Se validan TODOS los nombres y la capacidad antes de crear la primera; el arranque puede fallar por instancia (memoria del host) y se informa.
    pub async fn launch(&self, who: &Ident, req: LaunchReq) -> Result<Value, FleetError> {
        let _g = self.op.lock().await;
        let t = self.find_template(&req.template)?;
        if req.count == 0 || req.count > self.cfg.max_instances {
            return Err(FleetError::Invalid(format!("count {}: 1..={}", req.count, self.cfg.max_instances)));
        }
        let prefix = req.prefix.clone().unwrap_or_else(|| t.name.clone());
        let names: Vec<String> = if req.count == 1 && req.prefix.is_some() { vec![prefix.clone()] } else { (1..=req.count).map(|i| format!("{prefix}-{i:02}")).collect() };
        for n in &names {
            self.check_new_name(n).await?;
        }
        if self.capacity_left().await < names.len() {
            return Err(FleetError::NoCapacity(format!("quedan {} lugares (fleet.max_instances = {}) y se piden {}", self.capacity_left().await, self.cfg.max_instances, names.len())));
        }
        let pack = design_pack(&self.state, req.design.as_deref(), req.dave_policy)?;
        let designed = pack.as_ref().is_some_and(|p| !p.toml.is_empty());
        let mut out = vec![];
        for n in &names {
            let table = match &pack { Some(p) => with_design(&t.table, &self.dir_of(n), p), None => t.table.clone() };
            let e = self.create_from(who, n, &t.base_dir, &table, Some(t.name.clone()), "template", |dir| pack.as_ref().map_or(Ok(()), |p| write_design_files(dir, p)), None).await?;
            // la persona diseñada gana sobre la de la plantilla: aplicar las dos seria pisar la que se eligio con la que traia la plantilla
            let started = if req.start { Some(self.start_entry(who, &e, if designed { None } else { t.persona }).await) } else { None };
            if let (Some(p), true, true) = (&pack, req.start, designed) {
                spawn_design_watch(e.clone(), p.name.clone(), p.hostname.clone(), who.clone(), self.audit.clone(), self.cfg.persona_wait_s);
            }
            out.push(json!({"name": n, "created": true, "started": started}));
        }
        let _ = self.audit.append(&who.name, "fleet.launch", json!({"template": t.name, "count": names.len(), "names": names, "start": req.start,
            "design": pack.as_ref().filter(|p| !p.name.is_empty()).map(|p| p.name.clone()), "dave_policy": pack.as_ref().and_then(|p| p.dave_policy)}), true, "");
        Ok(json!({"template": t.name, "instances": out, "design": pack.as_ref().filter(|p| !p.name.is_empty()).map(|p| p.name.clone())}))
    }

    // ── clonar ──

    pub async fn clone_instance(&self, who: &Ident, src: &str, req: CloneReq) -> Result<Value, FleetError> {
        let _g = self.op.lock().await;
        let s = self.get(src).await.ok_or_else(|| FleetError::NotFound(format!("no existe la instancia {src:?}")))?;
        let st = s.app.vm.status().await;
        if !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {
            return Err(FleetError::Conflict(format!("{src:?} esta {:?}: se clona una instancia DETENIDA (el overlay tiene que estar quieto)", st["state"].as_str().unwrap_or("?"))));
        }
        if let Some(tag) = &req.snapshot {
            let snaps = s.app.vm.snapshots().await?;
            if !snaps.as_array().map(|a| a.iter().any(|x| x["tag"] == *tag)).unwrap_or(false) {
                return Err(FleetError::NotFound(format!("{src:?} no tiene un snapshot {tag:?}")));
            }
        }
        let src_dir = s.app.vm.paths.dir.clone();
        if !src_dir.join("overlay.qcow2").is_file() {
            return Err(FleetError::Conflict(format!("{src:?} nunca arranco: no tiene overlay que clonar (crea una instancia desde una plantilla)")));
        }
        let mut table: toml::Table = toml::from_str(&s.profile_text).map_err(|e| FleetError::Invalid(format!("el perfil de {src:?}: {e}")))?;
        // la persona diseñada del origen: el clon se lleva SU copia (si el origen se destruye, el clon sigue arrancando con ella)
        let new_dir = self.dir_of(&req.name);
        if let Some(d) = table.get_mut("deception").and_then(|d| d.as_table_mut()) {
            for (k, f) in [("persona_file", "persona.toml"), ("decoys_file", "decoys.bin")] {
                if d.contains_key(k) {
                    d.insert(k.into(), toml::Value::String(new_dir.join(f).to_string_lossy().into_owned()));
                }
            }
        }
        let tag = req.snapshot.clone();
        let src_dir2 = src_dir.clone();
        let e = self
            .create_from(
                who,
                &req.name,
                &s.profile_dir,
                &table,
                s.meta.template.clone(),
                "clone",
                move |dir| {
                    std::fs::copy(src_dir2.join("overlay.qcow2"), dir.join("overlay.qcow2")).map_err(io("copiando el overlay"))?;
                    for f in ["persona.toml", "decoys.bin"] {
                        if src_dir2.join(f).is_file() {
                            std::fs::copy(src_dir2.join(f), dir.join(f)).map_err(io("copiando la persona diseñada"))?;
                        }
                    }
                    // la huella de la imagen dorada viaja con el overlay; el contador de arranques empieza de cero y, si se pidio, el snapshot se restaura en el primer arranque
                    let mut meta: Value = std::fs::read_to_string(src_dir2.join("instance.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({}));
                    meta["boots"] = json!(0);
                    meta["pending_restore"] = tag.clone().map(Value::from).unwrap_or(Value::Null);
                    write_private(&dir.join("instance.json"), &serde_json::to_string_pretty(&meta).unwrap())
                },
                Some((src.to_string(), req.snapshot.clone())),
            )
            .await?;
        let started = if req.start { Some(self.start_entry(who, &e, None).await) } else { None };
        Ok(json!({"instance": describe(&e).await, "cloned_from": src, "snapshot": req.snapshot, "started": started}))
    }

    // ── destruir ──

    pub async fn destroy(&self, who: &Ident, name: &str, req: DestroyReq) -> Result<Value, FleetError> {
        let _g = self.op.lock().await;
        if name == self.default {
            return Err(FleetError::Conflict("la instancia por defecto es la del perfil de la linea de comandos: no se destruye desde la API".into()));
        }
        let e = self.get(name).await.ok_or_else(|| FleetError::NotFound(format!("no existe la instancia {name:?}")))?;
        if req.confirm != name {
            return Err(FleetError::Invalid(format!("destruir borra el overlay, los snapshots y la telemetria de {name:?}: repetir el nombre en `confirm`")));
        }
        let st = e.app.vm.status().await;
        if !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {
            return Err(FleetError::Conflict(format!("{name:?} esta {:?}: se destruye una instancia DETENIDA", st["state"].as_str().unwrap_or("?"))));
        }
        let dir = self.dir_of(name);
        // solo se borra lo que la flota creo: un directorio con su marca y con el nombre exacto
        if !dir.join("fleet.json").is_file() || !dir.join("profile.toml").is_file() || dir.file_name().and_then(|n| n.to_str()) != Some(name) {
            return Err(FleetError::Conflict(format!("{} no es un directorio de la flota (falta fleet.json o profile.toml): no se borra", dir.display())));
        }
        self.entries.write().await.remove(name);
        if let Some(t) = &e.app.vm.telemetry {
            t.shutdown();
        }
        std::fs::remove_dir_all(&dir).map_err(io("borrando el directorio de la instancia"))?;
        let _ = self.audit.append(&who.name, "fleet.destroy", json!({"instance": name, "template": e.meta.template}), true, "borro overlay, snapshots y telemetria");
        Ok(json!({"destroyed": name}))
    }

    // ── inventario ──

    pub async fn inventory(&self) -> Value {
        let entries: Vec<Arc<Entry>> = self.entries.read().await.values().cloned().collect();
        let mut set = tokio::task::JoinSet::new();
        for (i, e) in entries.iter().cloned().enumerate() {
            set.spawn(async move { (i, describe(&e).await) });
        }
        let mut rows: Vec<(usize, Value)> = vec![];
        while let Some(r) = set.join_next().await {
            if let Ok(x) = r {
                rows.push(x);
            }
        }
        rows.sort_by_key(|r| r.0);
        let items: Vec<Value> = rows.into_iter().map(|r| r.1).collect();
        let running = items.iter().filter(|i| matches!(i["state"].as_str(), Some("running" | "paused" | "unresponsive"))).count();
        let reserved: u64 = items.iter().filter(|i| matches!(i["state"].as_str(), Some("running" | "paused" | "unresponsive"))).map(|i| i["memory_mb"].as_u64().unwrap_or(0)).sum();
        json!({
            "default": self.default,
            "instances": items,
            "totals": {"instances": entries.len(), "running": running, "max_instances": self.cfg.max_instances, "memory_reserved_mb": reserved, "host_available_mb": host_available_mb(Path::new(&self.cfg.meminfo)), "memory_pending_mb": crate::vm::pending_in_state(&self.state), "min_free_mb": self.cfg.min_free_mb, "reserve_pct": self.cfg.reserve_pct},
        })
    }
}

/// Una instancia, como la ve el inventario.  Lo del invitado (persona, egreso, sesiones) se consulta con un plazo corto y es `null` si no responde: un invitado lento no frena el panel.
pub async fn describe(e: &Arc<Entry>) -> Value {
    let vm = &e.app.vm;
    let st = vm.status().await;
    let live = matches!(st["state"].as_str(), Some("running" | "paused"));
    let guest = if live && vm.ctl.is_some() {
        match tokio::time::timeout(Duration::from_millis(700), e.app.cfg.state()).await {
            Ok(Ok(c)) => json!({"persona": c["persona"], "egress": c["egress"], "sessions": c["sessions"], "write_available": c["write_available"], "pending": c["pending"]}),
            _ => Value::Null,
        }
    } else {
        Value::Null
    };
    let events = match &vm.telemetry {
        Some(t) => json!(t.max_seq().await),
        None => Value::Null,
    };
    let p = &vm.profile;
    let design = p.deception.design.as_ref().map(|d| {
        let verified: Value = std::fs::read_to_string(vm.paths.dir.join("design.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
        json!({"name": d, "dave_policy": p.deception.dave_policy, "verified": verified})
    });
    json!({
        "design": design,
        "name": e.name,
        "default": e.is_default,
        "template": e.meta.template,
        "origin": e.meta.origin,
        "cloned_from": e.meta.cloned_from,
        "created_ms": e.meta.created_ms,
        "created_by": e.meta.created_by,
        "state": st["state"],
        "pid": st["pid"],
        "boot": st["boot"],
        "uptime_s": st["uptime_s"],
        "adopted": st["adopted"],
        "memory_mb": p.vm.memory_mb,
        "cpus": p.vm.cpus,
        "mac": p.net.mac,
        "forwards": p.net.forward.iter().map(|f| json!({"host": f.host_port, "guest": f.guest_port})).collect::<Vec<_>>(),
        "egress_profile": p.net.egress,
        "restrict": p.net.restrict,
        "write_enabled": p.control.write,
        "control_enabled": p.control.enabled,
        "guest": guest,
        "link": vm.ctl.as_ref().map(|c| { let s = c.status_json(); json!({"connected": s["connected"], "write": s["write"], "boot_id": s["boot_id"]}) }),
        "events": events,
    })
}

/// Cuando el invitado esta listo, aplica la persona de la plantilla por el gestor de configuracion (el mismo camino, con el mismo rol y la misma auditoria que un cambio manual).
fn spawn_persona(e: Arc<Entry>, persona: u32, who: Ident, audit: Arc<Audit>, wait_s: u64) {
    tokio::spawn(async move {
        let mut ready = false;
        for _ in 0..(wait_s / 2).max(1) {
            if let Ok(st) = e.app.cfg.state().await {
                if st["write_available"] == true {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let name = e.name.clone();
        if !ready {
            let _ = audit.append(&who.name, "fleet.template_config", json!({"instance": name, "persona": persona}), false, &format!("el invitado no estuvo listo en {wait_s} s"));
            return;
        }
        let req = ApplyReq { changes: vec![ChangeReq { param: "persona".into(), key: None, value: json!(persona), expect: None }], confirm: true, ttl_ms: None, preflight: false, digest: None };
        let r = e.app.cfg.apply(&who, req, None).await;
        let _ = audit.append(&who.name, "fleet.template_config", json!({"instance": name, "persona": persona}), r.is_ok(), &r.err().map(|x| x.to_string()).unwrap_or_default());
    });
}

// ───────────────────────────── la persona diseñada ─────────────────────────────

/// Lo que se le escribe a cada instancia que se lanza con una persona del diseñador.
pub struct DesignPack {
    pub name: String,
    pub hostname: String,
    pub toml: String,
    pub decoys: Vec<u8>,
    pub dave_policy: Option<u8>,
}

fn now_s() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Carga, valida y rinde una persona del diseñador · la mascara pedida gana sobre la de la persona.
pub fn design_pack(state: &Path, design: Option<&str>, dave_policy: Option<u8>) -> Result<Option<DesignPack>, FleetError> {
    if let Some(p) = dave_policy {
        let probe = crate::designer::Model { deception: crate::designer::Deception { dave_policy: Some(p) }, ..Default::default() };
        if let Some(i) = crate::designer::validate(&probe).into_iter().find(|i| i.field == "deception.dave_policy") {
            return Err(FleetError::Invalid(format!("dave_policy: {}", i.message)));
        }
    }
    let Some(d) = design else {
        return Ok(dave_policy.map(|p| DesignPack { name: String::new(), hostname: String::new(), toml: String::new(), decoys: vec![], dave_policy: Some(p) }));
    };
    let store = crate::designer::Store::new(state);
    let m = store.get(d).map_err(FleetError::NotFound)?;
    let issues = crate::designer::validate(&m);
    if let Some(i) = issues.first() {
        return Err(FleetError::Invalid(format!("la persona {d:?} no es valida ({} problema(s)); el primero, {}: {}", issues.len(), i.field, i.message)));
    }
    let toml = crate::designer::render_toml(&m, now_s());
    let decoys = crate::designer::render_decoys(&m);
    if toml.len() > crate::designer::TOML_MAX || decoys.len() > crate::designer::DECOYS_MAX {
        return Err(FleetError::Invalid(format!("la persona {d:?} no entra en los buffers del invitado")));
    }
    Ok(Some(DesignPack { name: m.name.clone(), hostname: m.hostname.clone(), toml, decoys, dave_policy: dave_policy.or(m.deception.dave_policy) }))
}

/// La seccion `[deception]` del perfil de la instancia: los archivos van en SU carpeta (un clon se lleva su copia).
fn with_design(table: &toml::Table, dir: &Path, pack: &DesignPack) -> toml::Table {
    let mut t = table.clone();
    let mut d = toml::Table::new();
    if !pack.toml.is_empty() {
        d.insert("persona_file".into(), toml::Value::String(dir.join("persona.toml").to_string_lossy().into_owned()));
        d.insert("decoys_file".into(), toml::Value::String(dir.join("decoys.bin").to_string_lossy().into_owned()));
        d.insert("design".into(), toml::Value::String(pack.name.clone()));
    }
    if let Some(p) = pack.dave_policy {
        d.insert("dave_policy".into(), toml::Value::Integer(i64::from(p)));
    }
    t.insert("deception".into(), toml::Value::Table(d));
    t
}

fn write_design_files(dir: &Path, pack: &DesignPack) -> Result<(), FleetError> {
    if pack.toml.is_empty() {
        return Ok(());
    }
    write_private(&dir.join("persona.toml"), &pack.toml)?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(dir.join("decoys.bin")).map_err(io("decoys.bin"))?;
    std::io::Write::write_all(&mut f, &pack.decoys).map_err(io("decoys.bin"))
}

/// LA VERIFICACION POR OTRA VIA · el invitado dice en su consola si la persona quedo puesta o por que la rechazo
/// (`[persona-designed] …`, src/orch/main.c, capturada al pasar por la consola: `Console::designed`).  Se espera esa linea, se guarda en `design.json` de la instancia (el inventario
/// la muestra) y se asienta en la auditoria.  Sin la linea en el plazo, se dice eso: no se supone que entro.
fn spawn_design_watch(e: Arc<Entry>, design: String, hostname: String, who: Ident, audit: Arc<Audit>, wait_s: u64) {
    tokio::spawn(async move {
        let mut said: Option<String> = None;
        for _ in 0..wait_s.max(1) {
            if let Some(l) = e.app.vm.console.designed() {
                said = Some(l);
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let ok = said.as_deref().map(|s| s.starts_with("puesta") && s.contains(&hostname)).unwrap_or(false);
        let state = said.clone().unwrap_or_else(|| format!("sin respuesta del invitado en {wait_s} s"));
        let rec = json!({"design": design, "hostname": hostname, "ok": ok, "guest_says": state, "at_ms": now_ms()});
        let _ = write_private(&e.app.vm.paths.dir.join("design.json"), &serde_json::to_string_pretty(&rec).unwrap_or_default());
        let _ = audit.append(&who.name, "fleet.design_verify", json!({"instance": e.name, "design": design, "guest_says": state}), ok, if ok { "" } else { "el invitado no confirmo la persona" });
    });
}

// ───────────────────────────── HTTP ─────────────────────────────

fn err_response(e: FleetError) -> Response {
    let (code, err) = match &e {
        FleetError::Invalid(_) => (StatusCode::BAD_REQUEST, "bad_request"),
        FleetError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        FleetError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        FleetError::NoCapacity(_) => (StatusCode::CONFLICT, "no_capacity"),
        FleetError::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "io"),
        FleetError::Vm(v) => return ApiError::from(clone_vm_err(v)).into_response(),
    };
    ApiError(code, err, e.to_string()).into_response()
}

fn clone_vm_err(v: &VmError) -> VmError {
    match v {
        VmError::Busy => VmError::Busy,
        VmError::AlreadyRunning => VmError::AlreadyRunning,
        VmError::NotRunning => VmError::NotRunning,
        VmError::Invalid(m) => VmError::Invalid(m.clone()),
        VmError::SnapshotExists(m) => VmError::SnapshotExists(m.clone()),
        VmError::SnapshotMissing(m) => VmError::SnapshotMissing(m.clone()),
        VmError::Qmp(m) => VmError::Failed(m.to_string()),
        VmError::Failed(m) => VmError::Failed(m.clone()),
    }
}

fn respond(r: Result<Value, FleetError>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_response(e),
    }
}

async fn inventory_h(State(f): State<Arc<Fleet>>) -> Response {
    Json(f.inventory().await).into_response()
}

async fn templates_h(State(f): State<Arc<Fleet>>) -> Response {
    let ts: Vec<Value> = f
        .templates()
        .iter()
        .map(|t| {
            let p = materialize(&t.base_dir, &t.table, "probe", "da:3f:8b:00:00:01", &(0..forwards_in(&t.table)).map(|i| 20_000 + i as u16).collect::<Vec<_>>()).ok().and_then(|x| Profile::parse(&x).ok());
            json!({"name": t.name, "description": t.description, "persona": t.persona, "error": t.error,
                   "memory_mb": p.as_ref().map(|p| p.vm.memory_mb), "egress": p.as_ref().and_then(|p| p.net.egress.clone()), "restrict": p.as_ref().map(|p| p.net.restrict),
                   "write": p.as_ref().map(|p| p.control.write), "forwards": p.as_ref().map(|p| p.net.forward.len())})
        })
        .collect();
    Json(json!({"templates": ts, "dirs": f.template_dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>()})).into_response()
}

async fn create_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, b: Bytes) -> Response {
    match api::body::<CreateReq>(&b) {
        Ok(r) => respond(f.create(&who, r).await),
        Err(e) => e.into_response(),
    }
}

async fn launch_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, b: Bytes) -> Response {
    match api::body::<LaunchReq>(&b) {
        Ok(r) => respond(f.launch(&who, r).await),
        Err(e) => e.into_response(),
    }
}

// ── el diseñador de personas (`designer.rs`): el almacen vive en `<estado>/personas/` ──

async fn designer_h(State(f): State<Arc<Fleet>>) -> Response {
    let store = crate::designer::Store::new(&f.state);
    Json(json!({"catalog": crate::designer::catalog(), "personas": store.list(), "example": crate::designer::example(),
                "windows_profile_user": crate::designer::windows_profile_user()})).into_response()
}

fn design_view(m: &crate::designer::Model) -> Value {
    let issues = crate::designer::validate(m);
    let ok = issues.is_empty();
    json!({"model": m, "issues": issues, "valid": ok,
           "toml": if ok { crate::designer::render_toml(m, now_s()) } else { String::new() },
           "decoys_bytes": crate::designer::render_decoys(m).len()})
}

async fn design_get_h(State(f): State<Arc<Fleet>>, axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    match crate::designer::Store::new(&f.state).get(&name) {
        Ok(m) => Json(design_view(&m)).into_response(),
        Err(e) => err_response(FleetError::NotFound(e)),
    }
}

/// Validar SIN guardar · completa lo implicito (genera el contenido de los señuelos) y devuelve el TOML que viajaria.
async fn design_validate_h(b: Bytes) -> Response {
    match api::body::<crate::designer::Model>(&b) {
        Ok(mut m) => {
            crate::designer::complete(&mut m);
            Json(design_view(&m)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

async fn design_put_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, axum::extract::Path(name): axum::extract::Path<String>, b: Bytes) -> Response {
    let mut m = match api::body::<crate::designer::Model>(&b) {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    if m.name != name {
        return err_response(FleetError::Invalid(format!("el nombre del cuerpo ({:?}) no es el de la ruta ({name:?})", m.name)));
    }
    crate::designer::complete(&mut m);
    let issues = crate::designer::validate(&m);
    if !issues.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid", "message": format!("{} problema(s)", issues.len()), "issues": issues}))).into_response();
    }
    let store = crate::designer::Store::new(&f.state);
    let existed = store.exists(&name);
    let r = store.put(&m);
    let _ = f.audit.append(&who.name, "designer.save", json!({"design": name, "replaced": existed, "os": m.os, "distro": m.distro, "hostname": m.hostname, "decoys": m.decoys.len()}), r.is_ok(), &r.as_ref().err().map(|e| e.to_string()).unwrap_or_default());
    match r {
        Ok(()) => Json(design_view(&m)).into_response(),
        Err(e) => err_response(FleetError::Io(format!("guardando la persona: {e}"))),
    }
}

async fn design_delete_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    let r = crate::designer::Store::new(&f.state).delete(&name);
    let _ = f.audit.append(&who.name, "designer.delete", json!({"design": name}), matches!(r, Ok(true)), &match &r { Ok(false) => "no existia".into(), Err(e) => e.to_string(), _ => String::new() });
    match r {
        Ok(true) => Json(json!({"deleted": name})).into_response(),
        Ok(false) => err_response(FleetError::NotFound(format!("no existe la persona {name:?}"))),
        Err(e) => err_response(FleetError::Io(e.to_string())),
    }
}

/// El nombre, del path CRUDO (el mismo que miro la guarda).
fn name_of(req: &Request) -> Option<String> {
    rbac::instance_prefix(req.uri().path()).map(|(n, _)| n.to_string())
}

async fn one_h(State(f): State<Arc<Fleet>>, req: Request) -> Response {
    let Some(name) = name_of(&req) else { return ApiError(StatusCode::NOT_FOUND, "not_found", "no existe".into()).into_response() };
    match f.get(&name).await {
        Some(e) => Json(describe(&e).await).into_response(),
        None => err_response(FleetError::NotFound(format!("no existe la instancia {name:?}"))),
    }
}

async fn clone_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, req: Request) -> Response {
    let Some(name) = name_of(&req) else { return ApiError(StatusCode::NOT_FOUND, "not_found", "no existe".into()).into_response() };
    let b = match axum::body::to_bytes(req.into_body(), api::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "el cuerpo es demasiado grande".into()).into_response(),
    };
    match api::body::<CloneReq>(&b) {
        Ok(r) => respond(f.clone_instance(&who, &name, r).await),
        Err(e) => e.into_response(),
    }
}

async fn destroy_h(State(f): State<Arc<Fleet>>, Extension(who): Extension<Ident>, req: Request) -> Response {
    let Some(name) = name_of(&req) else { return ApiError(StatusCode::NOT_FOUND, "not_found", "no existe".into()).into_response() };
    let b = match axum::body::to_bytes(req.into_body(), api::MAX_BODY).await {
        Ok(b) => b,
        Err(_) => return ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "el cuerpo es demasiado grande".into()).into_response(),
    };
    match api::body::<DestroyReq>(&b) {
        Ok(r) => respond(f.destroy(&who, &name, r).await),
        Err(e) => e.into_response(),
    }
}

/// Todo lo que las rutas de la flota no atendieron: `/api/v1/instances/{n}/{resto}` → la instancia `n` con la ruta `/api/v1/{resto}`; lo demas (`/`, `/static/*`, `/api/v1/vm...`) → la instancia por defecto.
/// Se despacha aca, por el path CRUDO (el mismo que miro la guarda) y NO con una ruta de captura (`/{n}/{*resto}`): axum ACUMULA los parametros de la ruta de entrada y los de la ruta de
/// adentro, y un `Path<String>` de un manejador de la instancia (`/guest/{what}`, `/snapshots/{tag}/load`) veria tres parametros y se negaria.
async fn dispatch_h(State(f): State<Arc<Fleet>>, mut req: Request) -> Response {
    let Some((name, tail)) = rbac::instance_prefix(req.uri().path()).map(|(n, t)| (n.to_string(), t.to_string())) else {
        if req.uri().path().starts_with("/api/v1/instances") {
            return ApiError(StatusCode::NOT_FOUND, "not_found", "no existe".into()).into_response();
        }
        let e = f.default_entry().await;
        return e.router.clone().oneshot(req).await.into_response();
    };
    let Some(e) = f.get(&name).await else { return err_response(FleetError::NotFound(format!("no existe la instancia {name:?}"))) };
    let q = req.uri().query().map(|q| format!("?{q}")).unwrap_or_default();
    match format!("/api/v1/{tail}{q}").parse() {
        Ok(u) => *req.uri_mut() = u,
        Err(_) => return ApiError(StatusCode::BAD_REQUEST, "bad_request", "ruta invalida".into()).into_response(),
    }
    e.router.clone().oneshot(req).await.into_response()
}

/// El router de entrada: la guarda UNA vez (con el estado de la instancia por defecto: el `Host`, el `Origin`, el token CSRF y la identidad son los mismos para toda la flota).
pub async fn router(fleet: Arc<Fleet>) -> Router {
    let guard_app = fleet.default_entry().await.app.clone();
    // El diseñador lleva el contenido de los señuelos (hasta 64 KiB en total): su propio tope de cuerpo, mas alto que el del resto.
    let designer = Router::new()
        .route("/api/v1/designer", get(designer_h))
        .route("/api/v1/designer/validate", post(design_validate_h))
        .route("/api/v1/designer/personas/{name}", get(design_get_h).put(design_put_h).delete(design_delete_h))
        .layer(axum::extract::DefaultBodyLimit::max(160 * 1024));
    Router::new()
        .merge(designer)
        .route("/api/v1/fleet", get(inventory_h))
        .route("/api/v1/fleet/templates", get(templates_h))
        .route("/api/v1/fleet/instances", post(create_h))
        .route("/api/v1/fleet/launch", post(launch_h))
        .route("/api/v1/instances/{name}", get(one_h).delete(destroy_h))
        .route("/api/v1/instances/{name}/clone", post(clone_h))
        .fallback(dispatch_h)
        .with_state(fleet)
        .layer(axum::extract::DefaultBodyLimit::max(api::MAX_BODY * 4))
        .layer(axum::middleware::from_fn_with_state(guard_app, api::guard))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(extra: &str) -> toml::Table {
        toml::from_str(&format!("[vm]\nmemory_mb = 4096\n[boot]\nkernel = \"../k\"\ninitrd = \"/abs/i\"\n[disk]\nimage = \"d.img\"\n[net]\nmac = \"da:3f:8b:00:00:00\"\n[[net.forward]]\nhost_port = 1\nguest_port = 22\n[[net.forward]]\nhost_port = 2\nguest_port = 80\n{extra}")).unwrap()
    }

    #[test]
    fn materializar_pone_nombre_mac_y_puertos_y_deja_las_rutas_absolutas() {
        let t = table("");
        let txt = materialize(Path::new("/lab/host/templates"), &t, "dec-01", "da:3f:8b:11:22:33", &[18100, 18101]).unwrap();
        let p = Profile::parse(&txt).unwrap();
        assert_eq!(p.vm.name, "dec-01");
        assert_eq!(p.net.mac, "da:3f:8b:11:22:33");
        assert_eq!(p.net.forward.iter().map(|f| (f.host_port, f.guest_port)).collect::<Vec<_>>(), vec![(18100, 22), (18101, 80)], "el puerto del host sale del pool; el del invitado es de la plantilla");
        assert_eq!(p.boot.kernel, "/lab/host/k", "relativa a la plantilla, normalizada");
        assert_eq!(p.boot.initrd, "/abs/i");
        assert_eq!(p.disk.image, "/lab/host/templates/d.img");
        assert!(materialize(Path::new("/x"), &t, "dec-01", "da:3f:8b:11:22:33", &[18100]).is_err(), "menos puertos que reenvios");
    }

    #[test]
    fn una_plantilla_rota_se_lista_con_su_error_y_no_desaparece() {
        let d = tempfile::tempdir().unwrap();
        let w = |n: &str, t: &str| std::fs::write(d.path().join(n), t).unwrap();
        let base = "[vm]\nmemory_mb = 4096\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        w("bien.toml", &format!("{base}[template]\ndescription = \"x\"\n"));
        w("persona-sin-write.toml", &format!("{base}[template]\npersona = 1\n"));
        w("persona-con-write.toml", &format!("{base}[control]\nenabled = true\nwrite = true\n[template]\npersona = 1\n"));
        w("campo-raro.toml", &format!("{base}[template]\negress = \"on\"\n"));
        w("Mal-Nombre.toml", base);
        w("no-toml.toml", "esto no es toml [");
        w("memoria-mala.toml", &base.replace("memory_mb = 4096", "memory_mb = 4096\ncpus = 1\nbasura = 1"));
        let ts = load_templates(&[d.path().to_path_buf()]);
        let por: std::collections::BTreeMap<_, _> = ts.iter().map(|t| (t.name.as_str(), t)).collect();
        assert!(por["bien"].error.is_none());
        assert_eq!(por["persona-con-write"].persona, Some(1));
        assert!(por["persona-sin-write"].error.as_ref().unwrap().contains("control.write"));
        assert!(por["campo-raro"].error.as_ref().unwrap().contains("solo description y persona"), "una plantilla NO puede traer el egreso por ese camino: es del perfil, que cura un admin");
        assert!(por["Mal-Nombre"].error.is_some() || !por.contains_key("Mal-Nombre"));
        assert!(por["no-toml"].error.is_some());
        assert!(por["memoria-mala"].error.is_some(), "un campo desconocido del perfil lo rechaza el mismo analizador del daemon");
    }

    #[test]
    fn la_primera_plantilla_que_aparece_gana() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let base = "[vm]\nmemory_mb = 4096\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n";
        std::fs::write(a.path().join("x.toml"), format!("{base}[template]\ndescription = \"del perfil\"\n")).unwrap();
        std::fs::write(b.path().join("x.toml"), format!("{base}[template]\ndescription = \"del estado\"\n")).unwrap();
        let ts = load_templates(&[a.path().to_path_buf(), b.path().to_path_buf()]);
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0].description, "del perfil", "el directorio del perfil (curado por un admin) pisa al del estado");
    }

    #[test]
    fn la_mac_sale_del_nombre_conserva_el_oui_y_si_colisiona_se_corre() {
        let t = table("");
        let none = HashSet::new();
        let a = Fleet::alloc_mac(&t, "web-01", &none);
        assert!(a.starts_with("da:3f:8b:"), "el prefijo (OUI) es el de la plantilla: {a}");
        assert_eq!(a, Fleet::alloc_mac(&t, "web-01", &none), "determinista: el mismo nombre da la misma MAC");
        assert_ne!(a, Fleet::alloc_mac(&t, "web-02", &none), "otro nombre, otra MAC");
        // el hash colisiona con una MAC en uso: se toma la siguiente libre, y siempre es otra
        let mut used = HashSet::from([a.clone()]);
        let b = Fleet::alloc_mac(&t, "web-01", &used);
        assert_ne!(a, b);
        used.insert(b.clone());
        let c = Fleet::alloc_mac(&t, "web-01", &used);
        assert!(!used.contains(&c), "{c} ya estaba en uso");
        assert!(c.starts_with("da:3f:8b:"));
    }

    #[test]
    fn nombres_de_plantilla() {
        assert!(valid_template_name("debian-lab") && valid_template_name("a1"));
        for mal in ["", "Debian", "1a", "a_b", "a.b", "../x", &"a".repeat(33)] {
            assert!(!valid_template_name(mal), "{mal:?}");
        }
    }
}
