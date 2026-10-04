//! Fase 7 · autenticacion (mTLS), roster, y los limites del listener.
//!
//! QUIEN AUTENTICA Y QUIEN AUTORIZA.  El certificado de cliente AUTENTICA: lo valida rustls contra la CA del laboratorio (TLS 1.3, certificado de cliente OBLIGATORIO: un cliente sin
//! certificado no llega a mandar una sola peticion HTTP).  El ROSTER (`auth/roster.toml`) autoriza: mapea la huella SHA-256 del certificado a un nombre y un rol.  El rol no viaja en el
//! certificado, asi que un certificado valido que no esta en el roster no entra, y revocar es sacar una linea.  El roster se relee en CADA peticion: la revocacion rige ya.
//!
//! POR QUE EXISTE (el hallazgo de esta fase).  El invitado del senuelo alcanza el loopback del host: con la red `user` de QEMU, `10.0.2.2` ES el 127.0.0.1 del host, tambien con el
//! egreso en `guarded`.  Hasta la Fase 6 el panel era HTTP sin autenticacion con el token anti-CSRF en el HTML de `/`: un atacante dentro del engano podia leerlo y mandar `vm.kill`.
//! Ahora lo unico que alcanza desde esa red es un apreton de manos TLS que termina sin certificado de cliente valido.
//!
//! Antes de autenticar el atacante puede abrir conexiones, asi que ahi hay topes (apretones simultaneos, plazo del apreton y de los encabezados) y los rechazos se CUENTAN y se auditan
//! agregados (un `auth.rejected` por minuto con los totales), no uno por intento: un atacante no puede llenar la auditoria.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Apretones de manos TLS en curso, a lo sumo, de gente que todavia no se autentico.  Al llegar un apreton nuevo con la cola llena se EXPULSA al mas viejo (§12.4: antes se rechazaba al nuevo, y
/// quien dejaba 16 conexiones colgadas bloqueaba a todos, incluido un admin con certificado valido).
pub const MAX_HANDSHAKES: usize = 16;
/// Conexiones autenticadas simultaneas (pestanas, WebSockets, scripts), en total y POR IDENTIDAD: un certificado de lector no puede ocupar el cupo del admin.
pub const MAX_CONNS: usize = 64;
pub const MAX_CONNS_PER_ID: usize = 24;
/// Un cliente TLS manda el ClientHello en cuanto conecta: quien no manda ni un byte en este plazo no es un cliente.
pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(2);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("{0}")]
    Config(String),
    #[error("roster invalido: {0}")]
    Roster(String),
}

// ───────────────────────────── roles ─────────────────────────────

#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer = 1,
    Operator = 2,
    Admin = 3,
}

impl Role {
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Quien hace la peticion, ya autenticado y autorizado por el roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub role: Role,
}

impl Ident {
    /// El propio daemon (hilos internos, arranque) y los tests: siempre admin.
    pub fn local() -> Ident {
        Ident { name: "local".into(), role: Role::Admin }
    }
}

/// Lo que la capa TLS sabe de la conexion: la huella del certificado de cliente que la CA acepto.  La inserta SOLO el listener TLS.
#[derive(Clone, Debug)]
pub struct Peer {
    pub fp: String,
}

tokio::task_local! {
    /// El nombre de quien hace la peticion en curso: lo lee `Vm::audit` para que cada entrada diga QUIEN fue (y no «local»).
    pub static ACTOR: String;
}

pub fn current_actor() -> String {
    ACTOR.try_with(|a| a.clone()).unwrap_or_else(|_| "local".into())
}

// ───────────────────────────── roster ─────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RosterFile {
    #[serde(default)]
    user: Vec<UserEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserEntry {
    name: String,
    role: String,
    fingerprint: String,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    #[allow(dead_code)]
    note: String,
}

/// Los nombres con los que el propio daemon firma la auditoria: nadie puede llamarse asi (suplantaria al sistema en el log).
pub const RESERVED_NAMES: [&str; 2] = ["local", "unknown"];

pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !RESERVED_NAMES.contains(&n)
        && !b.is_empty() && b.len() <= 32 && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn fingerprint(der: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

fn valid_fp(f: &str) -> bool {
    f.len() == 71 && f.starts_with("sha256:") && f[7..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Parsea y valida el roster.  Cualquier defecto es un error: un roster a medias no se interpreta (falla CERRADO).
pub fn parse_roster(text: &str) -> Result<HashMap<String, Ident>, AuthError> {
    let f: RosterFile = toml::from_str(text).map_err(|e| AuthError::Roster(e.to_string()))?;
    let mut by_fp = HashMap::new();
    let mut names = std::collections::HashSet::new();
    for u in f.user {
        if !valid_name(&u.name) {
            return Err(AuthError::Roster(format!("nombre {:?} invalido ([a-z0-9][a-z0-9._-]{{0,31}})", u.name)));
        }
        let role = Role::parse(&u.role).ok_or_else(|| AuthError::Roster(format!("{}: rol {:?} desconocido (viewer|operator|admin)", u.name, u.role)))?;
        let fp = u.fingerprint.to_ascii_lowercase();
        if !valid_fp(&fp) {
            return Err(AuthError::Roster(format!("{}: huella invalida (sha256:<64 hex>)", u.name)));
        }
        if !names.insert(u.name.clone()) {
            return Err(AuthError::Roster(format!("nombre repetido: {}", u.name)));
        }
        if by_fp.contains_key(&fp) {
            return Err(AuthError::Roster(format!("{}: huella repetida", u.name)));
        }
        if !u.disabled {
            by_fp.insert(fp, Ident { name: u.name, role });
        }
    }
    Ok(by_fp)
}

pub struct Roster {
    path: PathBuf,
}

impl Roster {
    pub fn new(path: PathBuf) -> Roster {
        Roster { path }
    }
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// La comprobacion de ARRANQUE: el archivo existe, lo puede escribir solo su dueño y parsea.  Falla antes de abrir el puerto.
    pub fn check(&self) -> Result<usize, AuthError> {
        self.check_perms()?;
        let text = std::fs::read_to_string(&self.path).map_err(|e| AuthError::Roster(format!("{}: {e}", self.path.display())))?;
        Ok(parse_roster(&text)?.len())
    }

    /// El roster DECIDE quien entra y con que rol: si otro usuario del host puede escribirlo (o reemplazar el directorio que lo contiene) puede darse de alta a si mismo.  Se mira en cada
    /// consulta y falla cerrado (A3 del paquete del pentest: otro usuario local).
    fn check_perms(&self) -> Result<(), AuthError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let me = unsafe { libc::geteuid() };
        let bad = |p: &Path, why: String| Err(AuthError::Roster(format!("{}: {why}", p.display())));
        let md = std::fs::metadata(&self.path).map_err(|e| AuthError::Roster(format!("{}: {e}", self.path.display())))?;
        if md.permissions().mode() & 0o022 != 0 {
            return bad(&self.path, format!("permisos {:o}: otros usuarios pueden escribirlo (chmod 600)", md.permissions().mode() & 0o777));
        }
        if md.uid() != me {
            return bad(&self.path, "no es de este usuario".into());
        }
        if let Some(dir) = self.path.parent() {
            let dm = std::fs::metadata(dir).map_err(|e| AuthError::Roster(format!("{}: {e}", dir.display())))?;
            if dm.permissions().mode() & 0o022 != 0 && dm.permissions().mode() & 0o1000 == 0 {
                return bad(dir, format!("permisos {:o}: otros usuarios pueden reemplazar el roster (chmod 700)", dm.permissions().mode() & 0o777));
            }
        }
        Ok(())
    }
    /// Quien es la huella `fp` ahora mismo.  Lee el archivo cada vez (es chico): revocar o cambiar un rol rige en la proxima peticion.
    /// `Ok(None)`: el certificado es valido pero NO esta autorizado.  `Err`: el roster esta roto y NADIE entra hasta que se arregle.
    pub fn lookup(&self, fp: &str) -> Result<Option<Ident>, AuthError> {
        self.check_perms()?;
        let text = std::fs::read_to_string(&self.path).map_err(|e| AuthError::Roster(format!("{}: {e}", self.path.display())))?;
        Ok(parse_roster(&text)?.get(fp).cloned())
    }
}

// ───────────────────────────── limite de tasa ─────────────────────────────

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Cubeta de fichas por clave (la identidad): `cap` de rafaga y `per_sec` de recarga.  `check_at` recibe la hora para que se pueda probar sin dormir.
pub struct Limiter {
    cap: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl Limiter {
    pub fn new(cap: f64, per_sec: f64) -> Limiter {
        Limiter { cap, per_sec, buckets: Mutex::new(HashMap::new()) }
    }
    pub fn check(&self, key: &str) -> Result<(), Duration> {
        self.check_at(key, Instant::now())
    }
    /// `Ok` si hay ficha (y la gasta); `Err(espera)` con cuanto falta para la proxima.
    pub fn check_at(&self, key: &str, now: Instant) -> Result<(), Duration> {
        let mut m = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > 4096 && !m.contains_key(key) {
            m.retain(|_, b| now.duration_since(b.last).as_secs_f64() * self.per_sec < self.cap);       // las cubetas ya llenas no guardan nada: se tiran
        }
        let b = m.entry(key.to_string()).or_insert(Bucket { tokens: self.cap, last: now });
        let dt = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + dt * self.per_sec).min(self.cap);
        b.last = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64(((1.0 - b.tokens) / self.per_sec).max(0.001)))
        }
    }
}

// ───────────────────────────── estado compartido ─────────────────────────────

#[derive(Default)]
pub struct TlsStats {
    /// apretones que terminaron mal: sin certificado de cliente, de otra CA, TLS < 1.3, plazo vencido
    pub handshake_failed: AtomicU64,
    /// conexiones autenticadas tiradas por el tope (total o de la identidad)
    pub refused_busy: AtomicU64,
    /// apretones EXPULSADOS por uno mas nuevo (la cola de apretones estaba llena)
    pub evicted: AtomicU64,
}

/// Los apretones de manos en curso, del mas viejo al mas nuevo.  Con la cola llena, el que llega expulsa al mas viejo (que casi seguro es una conexion colgada: un apreton real dura milisegundos).
pub struct Pending {
    q: Mutex<std::collections::VecDeque<(u64, Arc<tokio::sync::Notify>)>>,
    seq: AtomicU64,
}

pub struct PendingGuard {
    p: Arc<Pending>,
    id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.p.q.lock().unwrap_or_else(|e| e.into_inner()).retain(|(i, _)| *i != self.id);
    }
}

impl Pending {
    pub fn new() -> Arc<Pending> {
        Arc::new(Pending { q: Mutex::new(Default::default()), seq: AtomicU64::new(0) })
    }
    /// Entra un apreton.  Devuelve su guardia (al soltarla sale de la cola) y la senal con la que otro mas nuevo lo expulsa.
    pub fn enter(self: &Arc<Self>, cap: usize) -> (PendingGuard, Arc<tokio::sync::Notify>) {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let me = Arc::new(tokio::sync::Notify::new());
        let mut q = self.q.lock().unwrap_or_else(|e| e.into_inner());
        while q.len() >= cap {
            if let Some((_, old)) = q.pop_front() {
                old.notify_one();
            }
        }
        q.push_back((id, me.clone()));
        (PendingGuard { p: self.clone(), id }, me)
    }
    pub fn len(&self) -> usize {
        self.q.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Las conexiones AUTENTICADAS abiertas: un tope total y otro por identidad (la huella del certificado).
pub struct ConnTable {
    total: usize,
    per_id: usize,
    inner: Mutex<(usize, HashMap<String, usize>)>,
}

pub struct ConnPermit {
    t: Arc<ConnTable>,
    key: String,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut g = self.t.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.saturating_sub(1);
        if let Some(n) = g.1.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                g.1.remove(&self.key);
            }
        }
    }
}

impl ConnTable {
    pub fn new(total: usize, per_id: usize) -> Arc<ConnTable> {
        Arc::new(ConnTable { total, per_id, inner: Mutex::new((0, HashMap::new())) })
    }
    pub fn acquire(self: &Arc<Self>, key: &str) -> Option<ConnPermit> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 >= self.total || g.1.get(key).copied().unwrap_or(0) >= self.per_id {
            return None;
        }
        g.0 += 1;
        *g.1.entry(key.to_string()).or_insert(0) += 1;
        Some(ConnPermit { t: self.clone(), key: key.to_string() })
    }
}

pub struct AuthState {
    pub roster: Roster,
    /// escrituras (todo lo que no es GET/HEAD) por identidad
    pub writes: Limiter,
    /// auditoria de los rechazos de una identidad ya conocida: a lo sumo unos pocos por minuto
    pub deny_audit: Limiter,
    pub stats: Arc<TlsStats>,
}

impl AuthState {
    pub fn new(roster_path: PathBuf) -> Arc<AuthState> {
        Arc::new(AuthState {
            roster: Roster::new(roster_path),
            writes: Limiter::new(20.0, 2.0),
            deny_audit: Limiter::new(5.0, 5.0 / 60.0),
            stats: Arc::new(TlsStats::default()),
        })
    }
}

// ───────────────────────────── TLS ─────────────────────────────

pub struct TlsPaths {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl TlsPaths {
    pub fn in_dir(dir: &Path) -> TlsPaths {
        TlsPaths { ca: dir.join("ca.crt"), cert: dir.join("server.crt"), key: dir.join("server.key") }
    }
}

/// Una clave privada que otros usuarios del host pueden leer es una clave ya robada: el daemon se niega a arrancar.
fn check_private(p: &Path) -> Result<(), AuthError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let md = std::fs::metadata(p).map_err(|e| AuthError::Config(format!("{}: {e}", p.display())))?;
    if md.permissions().mode() & 0o077 != 0 {
        return Err(AuthError::Config(format!("{}: permisos {:o}; una clave privada tiene que ser 0600 (chmod 600)", p.display(), md.permissions().mode() & 0o777)));
    }
    if md.uid() != unsafe { libc::geteuid() } {
        return Err(AuthError::Config(format!("{}: no es de este usuario", p.display())));
    }
    Ok(())
}

fn cfgerr<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> AuthError + '_ {
    move |e| AuthError::Config(format!("{what}: {e}"))
}

/// TLS 1.3 solamente, certificado de cliente OBLIGATORIO y firmado por la CA del laboratorio, ALPN http/1.1.
pub fn server_config(p: &TlsPaths) -> Result<Arc<ServerConfig>, AuthError> {
    check_private(&p.key)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&p.ca).map_err(cfgerr(&format!("{}", p.ca.display())))? {
        roots.add(c.map_err(cfgerr("CA"))?).map_err(cfgerr("CA"))?;
    }
    if roots.is_empty() {
        return Err(AuthError::Config(format!("{}: no hay ningun certificado de CA", p.ca.display())));
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(cfgerr("verificador de clientes"))?;
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(&p.cert).map_err(cfgerr(&format!("{}", p.cert.display())))?.collect::<Result<_, _>>().map_err(cfgerr("certificado del servidor"))?;
    let key = PrivateKeyDer::from_pem_file(&p.key).map_err(cfgerr(&format!("{}", p.key.display())))?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(cfgerr("version de TLS"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(cfgerr("certificado/clave del servidor"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// El listener TLS.  Cada conexion: apreton con plazo y tope de concurrencia → huella del certificado → HTTP/1.1 con `Peer` en cada peticion.  Cierra cuando `shutdown` se resuelve.
pub async fn serve<F>(listener: TcpListener, tls: Arc<ServerConfig>, router: axum::Router, stats: Arc<TlsStats>, shutdown: F)
where
    F: Future<Output = ()>,
{
    let acceptor = TlsAcceptor::from(tls);
    let pending = Pending::new();
    let conns = ConnTable::new(MAX_CONNS, MAX_CONNS_PER_ID);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            r = listener.accept() => {
                let tcp = match r {
                    Ok((t, _)) => t,
                    Err(_) => { tokio::time::sleep(Duration::from_millis(50)).await; continue; }       // EMFILE y compania: no girar en vacio
                };
                // Entra a la cola de apretones; si estaba llena, el mas viejo (casi seguro una conexion colgada) sale expulsado.
                let (guard, kicked) = pending.enter(MAX_HANDSHAKES);
                let (acceptor, router, stats, conns) = (acceptor.clone(), router.clone(), stats.clone(), conns.clone());
                tokio::spawn(async move {
                    let _ = tcp.set_nodelay(true);
                    let handshake = async {
                        let mut b = [0u8; 1];
                        match tokio::time::timeout(FIRST_BYTE_TIMEOUT, tcp.peek(&mut b)).await {
                            Ok(Ok(n)) if n > 0 => {}
                            _ => return None,                                                      // no mando ni un byte: no es un cliente TLS
                        }
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                            Ok(Ok(t)) => Some(t),
                            _ => None,
                        }
                    };
                    let tls = tokio::select! {
                        r = handshake => r,
                        _ = kicked.notified() => { stats.evicted.fetch_add(1, Ordering::Relaxed); drop(guard); return }
                    };
                    drop(guard);
                    let Some(tls) = tls else { stats.handshake_failed.fetch_add(1, Ordering::Relaxed); return };
                    let Some(fp) = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| fingerprint(c.as_ref())) else {
                        stats.handshake_failed.fetch_add(1, Ordering::Relaxed);                          // no deberia pasar: el verificador exige certificado
                        return
                    };
                    let Some(_slot) = conns.acquire(&fp) else { stats.refused_busy.fetch_add(1, Ordering::Relaxed); return };
                    serve_conn(tls, router, Peer { fp }).await;
                });
            }
        }
    }
}

/// Sirve UNA conexion ya autenticada.  Pública para las pruebas que arman su propio apreton.
pub async fn serve_conn<S>(io: S, router: axum::Router, peer: Peer)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use hyper_util::rt::{TokioIo, TokioTimer};
    use hyper_util::service::TowerToHyperService;
    let svc = TowerToHyperService::new(router.layer(axum::Extension(peer)));
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades()
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP_A: &str = "sha256:23cdad6429a49cd099cc53ede650ebc7c3239c8ecfbcf9bc0da6ef3b7acb3df2";
    const FP_B: &str = "sha256:875cc41ab28720121ac8cd0a9d636988f1732b685159e9c920670277db1428aa";

    /// Escribe el roster con los permisos que el daemon exige (0600): con el umask 002 de algunas maquinas un `fs::write` nace 0664.
    fn put(p: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, text).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(p.parent().unwrap(), std::fs::Permissions::from_mode(0o700)).unwrap();      // tempfile crea 0775 con este umask
    }

    fn roster(extra: &str) -> String {
        format!("[[user]]\nname = \"ana\"\nrole = \"viewer\"\nfingerprint = \"{FP_A}\"\n\n[[user]]\nname = \"lucas\"\nrole = \"admin\"\nfingerprint = \"{FP_B}\"\n{extra}")
    }

    #[test]
    fn los_roles_se_ordenan_y_se_parsean() {
        assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
        for r in [Role::Viewer, Role::Operator, Role::Admin] {
            assert_eq!(Role::parse(r.name()), Some(r));
        }
        assert_eq!(Role::parse("root"), None);
        assert_eq!(Role::parse("Admin"), None, "no se normaliza: un rol mal escrito no se adivina");
        assert_eq!(Role::parse(""), None);
    }

    #[test]
    fn el_roster_valido_mapea_huella_a_identidad() {
        let m = parse_roster(&roster("")).unwrap();
        assert_eq!(m.get(FP_A), Some(&Ident { name: "ana".into(), role: Role::Viewer }));
        assert_eq!(m.get(FP_B).unwrap().role, Role::Admin);
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn un_roster_roto_falla_cerrado_con_su_razon() {
        let casos: &[(&str, &str)] = &[
            ("[[user]]\nname = \"x\"\nrole = \"root\"\nfingerprint = \"{FP}\"\n", "rol"),
            ("[[user]]\nname = \"X\"\nrole = \"viewer\"\nfingerprint = \"{FP}\"\n", "nombre"),
            ("[[user]]\nname = \"../x\"\nrole = \"viewer\"\nfingerprint = \"{FP}\"\n", "nombre"),
            ("[[user]]\nname = \"x\"\nrole = \"viewer\"\nfingerprint = \"sha256:abc\"\n", "huella"),
            ("[[user]]\nname = \"x\"\nrole = \"viewer\"\nfingerprint = \"md5:{FPHEX}\"\n", "huella"),
            ("[[user]]\nname = \"x\"\nrole = \"viewer\"\nfingerprint = \"{FP}\"\nsuperuser = true\n", "unknown field"),
            ("[[user]]\nname = \"x\"\nrole = \"viewer\"\n", "fingerprint"),
            ("esto no es toml", ""),
        ];
        for (t, why) in casos {
            let t = t.replace("{FP}", FP_A).replace("{FPHEX}", &FP_A[7..]);
            let e = parse_roster(&t).err().unwrap_or_else(|| panic!("debio rechazar: {t}")).to_string();
            assert!(e.contains(why), "{e:?} no menciona {why:?}");
        }
        // repetidos: nombre y huella
        let dup_name = format!("{}\n[[user]]\nname = \"ana\"\nrole = \"admin\"\nfingerprint = \"sha256:{}\"\n", roster(""), "1".repeat(64));
        assert!(parse_roster(&dup_name).unwrap_err().to_string().contains("repetido"));
        let dup_fp = format!("{}\n[[user]]\nname = \"otro\"\nrole = \"admin\"\nfingerprint = \"{FP_A}\"\n", roster(""));
        assert!(parse_roster(&dup_fp).unwrap_err().to_string().contains("repetida"));
    }

    #[test]
    fn un_usuario_deshabilitado_no_entra() {
        let t = format!("[[user]]\nname = \"ana\"\nrole = \"admin\"\nfingerprint = \"{FP_A}\"\ndisabled = true\n");
        assert!(parse_roster(&t).unwrap().is_empty());
    }

    #[test]
    fn la_huella_se_normaliza_a_minusculas_y_se_compara_asi() {
        let up = FP_A.replace("sha256:", "sha256:").to_ascii_uppercase().replace("SHA256:", "sha256:");
        let t = format!("[[user]]\nname = \"ana\"\nrole = \"viewer\"\nfingerprint = \"{up}\"\n");
        assert!(parse_roster(&t).unwrap().contains_key(FP_A));
    }

    #[test]
    fn el_roster_se_relee_en_cada_consulta_y_un_archivo_que_falta_o_se_rompe_niega_a_todos() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("roster.toml");
        let r = Roster::new(p.clone());
        assert!(r.lookup(FP_A).is_err(), "sin archivo: nadie entra");
        put(&p, &roster(""));
        assert_eq!(r.lookup(FP_A).unwrap().unwrap().name, "ana");
        put(&p, &format!("[[user]]\nname = \"lucas\"\nrole = \"admin\"\nfingerprint = \"{FP_B}\"\n"));
        assert_eq!(r.lookup(FP_A).unwrap(), None, "revocada: ya no entra, sin reiniciar nada");
        put(&p, "[[user]]\nname = ");
        assert!(r.lookup(FP_B).is_err(), "roster roto: falla CERRADO (nadie entra, ni el admin)");
    }

    #[test]
    fn la_cubeta_deja_pasar_la_rafaga_y_despues_el_ritmo() {
        let l = Limiter::new(3.0, 1.0);
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.check_at("a", t0).is_ok());
        }
        let espera = l.check_at("a", t0).unwrap_err();
        assert!(espera > Duration::from_millis(900) && espera <= Duration::from_secs(1), "{espera:?}");
        assert!(l.check_at("b", t0).is_ok(), "cada identidad tiene su cubeta");
        assert!(l.check_at("a", t0 + Duration::from_millis(1100)).is_ok(), "recarga a 1 ficha por segundo");
        assert!(l.check_at("a", t0 + Duration::from_millis(1100)).is_err());
        assert!(l.check_at("a", t0 + Duration::from_secs(3600)).is_ok());
        for _ in 0..2 {
            assert!(l.check_at("a", t0 + Duration::from_secs(3600)).is_ok());
        }
        assert!(l.check_at("a", t0 + Duration::from_secs(3600)).is_err(), "la cubeta no acumula mas que su capacidad (3)");
    }

    #[test]
    fn los_nombres_validos() {
        assert!(valid_name("lucas") && valid_name("a.b_c-d") && valid_name("0x"));
        for n in ["", "A", "-x", ".x", "x y", "x/y", "ñ", &"a".repeat(33), "local", "unknown"] {
            assert!(!valid_name(n), "{n:?}");
        }
    }

    #[test]
    fn la_cola_de_apretones_expulsa_al_mas_viejo_en_vez_de_rechazar_al_nuevo() {
        let p = Pending::new();
        let (g0, k0) = p.enter(2);
        let (g1, k1) = p.enter(2);
        assert_eq!(p.len(), 2);
        let (g2, _k2) = p.enter(2);                     // llena: expulsa al 0
        assert_eq!(p.len(), 2);
        let aviso = |k: &Arc<tokio::sync::Notify>| futures_util::FutureExt::now_or_never(k.notified()).is_some();
        assert!(aviso(&k0), "el mas VIEJO recibe la senal de expulsion");
        assert!(!aviso(&k1), "el segundo sigue");
        drop(g0);                                       // soltar la guardia de un expulsado no toca la de los demas
        assert_eq!(p.len(), 2);
        drop(g1);
        drop(g2);
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn las_conexiones_autenticadas_tienen_tope_total_y_por_identidad() {
        let t = ConnTable::new(4, 2);
        let a1 = t.acquire("a").unwrap();
        let _a2 = t.acquire("a").unwrap();
        assert!(t.acquire("a").is_none(), "una identidad no pasa de su tope (2)");
        let _b1 = t.acquire("b").expect("otra identidad sigue entrando: el lector no le ocupa el cupo al admin");
        let _b2 = t.acquire("b").unwrap();
        assert!(t.acquire("c").is_none(), "el total (4) tambien se respeta");
        drop(a1);
        assert!(t.acquire("c").is_some(), "al soltar uno, hay lugar");
        assert!(t.acquire("a").is_none() || t.acquire("a").is_some());
    }

    #[test]
    fn un_roster_escribible_por_otros_no_se_usa() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("roster.toml");
        put(&p, &roster(""));
        let r = Roster::new(p.clone());
        assert!(r.lookup(FP_A).is_ok());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        let e = r.lookup(FP_A).unwrap_err().to_string();
        assert!(e.contains("otros usuarios pueden escribirlo"), "{e}");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(r.lookup(FP_A).is_ok());
        // el directorio tambien: quien puede reemplazar el archivo lo controla
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = r.lookup(FP_A).unwrap_err().to_string();
        assert!(e.contains("reemplazar el roster"), "{e}");
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}
