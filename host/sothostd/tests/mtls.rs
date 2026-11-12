//! Fase 7 · el listener TLS REAL: lo que ni la matriz de roles (que inyecta la identidad a mano) ni el gate con la VM pueden decir sobre el apreton de manos.
//!
//! La PKI sale de `tools/sothostd-pki.py` (la misma herramienta que usa un operador), asi que tambien se prueba la herramienta.  Necesita `python3` y `openssl` (si faltan, ESTAS pruebas fallan:
//! una prueba de seguridad que se saltea sola no prueba nada).

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sothostd::audit::Audit;
use sothostd::auth::{self, AuthState, TlsPaths};
use sothostd::config::Profile;
use sothostd::vm::Vm;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const TOKEN: &str = "tok-mtls";

fn tool() -> PathBuf {
    PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("../../tools/sothostd-pki.py")
}

fn pki_cmd(args: &[&str]) {
    let o = Command::new("python3").arg(tool()).args(args).output().expect("python3 (hace falta para la PKI de prueba)");
    assert!(o.status.success(), "sothostd-pki.py {args:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

struct Pki {
    dir: PathBuf,
}

impl Pki {
    fn init(dir: &Path) -> Pki {
        pki_cmd(&["init", "--dir", dir.to_str().unwrap()]);
        Pki { dir: dir.to_path_buf() }
    }
    fn issue(&self, name: &str, role: &str) -> (PathBuf, PathBuf) {
        let out = self.dir.join("issued").join(name);
        pki_cmd(&["issue", "--dir", self.dir.to_str().unwrap(), "--name", name, "--role", role, "--out", out.to_str().unwrap()]);
        (out.join("client.crt"), out.join("client.key"))
    }
    fn paths(&self) -> TlsPaths {
        TlsPaths::in_dir(&self.dir)
    }
    fn roster(&self) -> PathBuf {
        self.dir.join("roster.toml")
    }
}

fn client_cfg(ca: &Path, who: Option<&(PathBuf, PathBuf)>, versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let b = ClientConfig::builder_with_provider(provider).with_protocol_versions(versions).unwrap().with_root_certificates(roots);
    let cfg = match who {
        Some((crt, key)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(crt).unwrap().collect::<Result<_, _>>().unwrap();
            b.with_client_auth_cert(certs, PrivateKeyDer::from_pem_file(key).unwrap()).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    Arc::new(cfg)
}

struct Srv {
    vm: Arc<Vm>,
    addr: std::net::SocketAddr,
    stats: Arc<auth::TlsStats>,
    _stop: tokio::sync::oneshot::Sender<()>,
    _dir: tempfile::TempDir,
}

async fn serve(pki: &Pki) -> Srv {
    serve_with(pki, "").await
}

async fn serve_with(pki: &Pki, profile_extra: &str) -> Srv {
    let d = tempfile::tempdir().unwrap();
    let p = Profile::parse(&format!("[vm]\nname = \"t\"\nmemory_mb = 256\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n{profile_extra}")).unwrap();
    let audit = Arc::new(Audit::open(&d.path().join("audit.log")).unwrap());
    let vm = Vm::new(p, d.path(), audit).unwrap();
    serve_vm(pki, vm, d).await
}

async fn serve_vm(pki: &Pki, vm: Arc<Vm>, d: tempfile::TempDir) -> Srv {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = AuthState::new(pki.roster());
    let stats = state.stats.clone();
    let app = sothostd::api::App::new(vm.clone(), addr, TOKEN.into(), state);
    let tls = auth::server_config(&pki.paths()).expect("server_config");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let st = stats.clone();
    tokio::spawn(async move { auth::serve(listener, tls, sothostd::api::router(app), st, async { let _ = rx.await; }).await });
    Srv { vm, addr, stats, _stop: tx, _dir: d }
}

/// Un GET/POST HTTP/1.1 sobre TLS; devuelve (estado, cuerpo) o el error de CUALQUIER capa (apreton, escritura, lectura).
async fn http(srv: &Srv, cfg: Arc<ClientConfig>, method: &str, path: &str, extra: &str) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect(srv.addr).await.map_err(|e| format!("tcp: {e}"))?;
    let tls = TlsConnector::from(cfg).connect(ServerName::try_from("localhost").unwrap(), tcp).await.map_err(|e| format!("apreton: {e}"))?;
    let mut tls = tls;
    let req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n{extra}Content-Length: 0\r\n\r\n", srv.addr.port());
    tls.write_all(req.as_bytes()).await.map_err(|e| format!("escritura: {e}"))?;
    let mut buf = Vec::new();
    // En TLS 1.3 el servidor puede rechazar el certificado de cliente DESPUES de que el apreton «termino» del lado del cliente: el rechazo llega como un alerta al leer.
    tokio::time::timeout(Duration::from_secs(10), tls.read_to_end(&mut buf)).await.map_err(|_| "lectura: plazo".to_string())?.map_err(|e| format!("lectura: {e}"))?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("sin respuesta HTTP: {text:?}"))?;
    Ok((status, text.split("\r\n\r\n").nth(1).unwrap_or("").to_string()))
}

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

#[tokio::test]
async fn sin_certificado_de_cliente_no_se_llega_ni_a_hablar_http() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    pki.issue("ana", "viewer");
    let srv = serve(&pki).await;
    let cfg = client_cfg(&pki.paths().ca, None, TLS13);
    let r = http(&srv, cfg, "GET", "/", "").await;
    assert!(r.is_err(), "sin certificado de cliente no puede haber una respuesta HTTP: {r:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(srv.stats.handshake_failed.load(std::sync::atomic::Ordering::Relaxed) >= 1, "el rechazo se cuenta");
}

#[tokio::test]
async fn un_certificado_firmado_por_otra_ca_no_entra() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let otra = Pki::init(&d.path().join("otra-ca"));
    let intruso = otra.issue("ana", "admin");           // MISMO nombre y rol que alguien del roster, de OTRA CA
    pki.issue("ana", "viewer");
    let srv = serve(&pki).await;
    let r = http(&srv, client_cfg(&pki.paths().ca, Some(&intruso), TLS13), "GET", "/api/v1/vm", "").await;
    assert!(r.is_err(), "otra CA: {r:?}");
}

#[tokio::test]
async fn un_certificado_de_la_ca_que_no_esta_en_el_roster_recibe_403_y_no_otra_cosa() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let ana = pki.issue("ana", "viewer");
    // sacar a ana del roster pero dejar su certificado valido ante la CA: «autenticado» no es «autorizado»
    std::fs::write(pki.roster(), "").unwrap();
    let srv = serve(&pki).await;
    let (st, body) = http(&srv, client_cfg(&pki.paths().ca, Some(&ana), TLS13), "GET", "/api/v1/vm", "").await.expect("el apreton sale bien: el certificado es valido");
    assert_eq!(st, 403);
    assert!(body.contains("unknown_identity"), "{body}");
}

#[tokio::test]
async fn viewer_y_admin_por_tls_real() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let vera = pki.issue("vera", "viewer");
    let ada = pki.issue("ada", "admin");
    let srv = serve(&pki).await;
    let cv = client_cfg(&pki.paths().ca, Some(&vera), TLS13);
    let ca = client_cfg(&pki.paths().ca, Some(&ada), TLS13);
    let (st, body) = http(&srv, cv.clone(), "GET", "/api/v1/whoami", "").await.unwrap();
    assert_eq!(st, 200);
    assert!(body.contains("\"name\":\"vera\"") && body.contains("\"role\":\"viewer\""), "{body}");
    let csrf = format!("X-CSRF-Token: {TOKEN}\r\n");
    let (st, body) = http(&srv, cv.clone(), "POST", "/api/v1/vm/kill", &csrf).await.unwrap();
    assert_eq!(st, 403, "{body}");
    assert!(body.contains("forbidden_role"));
    let (st, _) = http(&srv, cv, "GET", "/api/v1/audit", "").await.unwrap();
    assert_eq!(st, 403, "la auditoria es del admin");
    let (st, body) = http(&srv, ca.clone(), "GET", "/api/v1/audit?limit=5", "").await.unwrap();
    assert_eq!(st, 200, "{body}");
    // el rechazo del lector quedo auditado A SU NOMBRE
    assert!(body.contains("\"actor\":\"vera\"") && body.contains("auth.denied"), "{body}");
    // el admin si puede: llega a la operacion y esta dice que la VM no corre
    let (st, body) = http(&srv, ca.clone(), "POST", "/api/v1/vm/pause", &csrf).await.unwrap();
    assert_eq!(st, 409, "{body}");
    // y sin el token CSRF no, aunque sea admin con certificado (el certificado lo manda el navegador solo: no es una defensa CSRF)
    let (st, body) = http(&srv, ca, "POST", "/api/v1/vm/pause", "").await.unwrap();
    assert_eq!((st, body.contains("\"csrf\"")), (403, true), "{body}");
}

#[tokio::test]
async fn tls_12_no_se_acepta() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let ada = pki.issue("ada", "admin");
    let srv = serve(&pki).await;
    let r = http(&srv, client_cfg(&pki.paths().ca, Some(&ada), &[&rustls::version::TLS12]), "GET", "/api/v1/vm", "").await;
    assert!(r.is_err(), "TLS 1.2: {r:?}");
}

const TODO_ACTIVO: &str = "[serial]\naudit = \"file\"\n[telemetry]\nenabled = true\nrotate_mib = 1\n[console]\ninput = true\n";

/// Abre un WebSocket (apreton HTTP a mano) y devuelve el flujo TLS, ya en el modo WebSocket.
async fn ws_open(srv: &Srv, pki: &Pki, who: &(PathBuf, PathBuf), path: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tcp = TcpStream::connect(srv.addr).await.unwrap();
    let mut tls = TlsConnector::from(client_cfg(&pki.paths().ca, Some(who), TLS13)).connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let port = srv.addr.port();
    let up = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    tls.write_all(up.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut one = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut one)).await.expect("plazo del apreton WebSocket").unwrap();
        head.push(one[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    tls
}

/// Un cuadro WebSocket binario ENMASCARADO (el cliente siempre enmascara).
fn ws_frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 126);
    let key = [0x11u8, 0x22, 0x33, 0x44];
    let mut f = vec![0x82, 0x80 | payload.len() as u8];
    f.extend_from_slice(&key);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    f
}

async fn el_ws_se_cierra_al_revocar(path: &str) {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let oscar = pki.issue("oscar", "operator");
    let srv = serve_with(&pki, TODO_ACTIVO).await;
    let mut tls = ws_open(&srv, &pki, &oscar, path).await;
    pki_cmd(&["revoke", "--dir", pki.dir.to_str().unwrap(), "--name", "oscar"]);
    // en pocos segundos el servidor cierra la sesion (REVALIDATE = 2 s): la lectura termina en EOF o en un cierre, nunca queda sirviendo
    let t0 = std::time::Instant::now();
    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(8), tls.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(_)) => assert!(t0.elapsed() < Duration::from_secs(8), "{path}: el servidor siguio mandando despues de la revocacion"),
            Err(_) => panic!("{path}: el WebSocket de una identidad revocada siguio abierto"),
        }
    }
}

#[tokio::test]
async fn revocar_cierra_el_websocket_de_eventos() {
    el_ws_se_cierra_al_revocar("/api/v1/events/ws").await;
}

#[tokio::test]
async fn revocar_cierra_el_websocket_de_la_consola() {
    el_ws_se_cierra_al_revocar("/api/v1/console/ws").await;
}

#[tokio::test]
async fn revocar_cierra_el_websocket_de_telemetria() {
    el_ws_se_cierra_al_revocar("/api/v1/telemetry/ws").await;
}

async fn leer(c: &mut tokio::net::UnixStream, ms: u64) -> Vec<u8> {
    let mut v = [0u8; 64];
    match tokio::time::timeout(Duration::from_millis(ms), c.read(&mut v)).await {
        Ok(Ok(n)) => v[..n].to_vec(),
        _ => vec![],
    }
}

/// LA REGLA que mas importa de la consola: el teclado de la consola de operador (que no tiene roles internos: quien teclea ahi puede todo) lo mueve SOLO un admin.
/// Se prueba de punta a punta: un socket Unix hace de COM1 de QEMU y se mira que bytes llegan.
#[tokio::test]
async fn solo_un_admin_mueve_el_teclado_de_la_consola() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let vera = pki.issue("vera", "viewer");
    let oscar = pki.issue("oscar", "operator");
    let ada = pki.issue("ada", "admin");
    let srv = serve_with(&pki, TODO_ACTIVO).await;
    let sock = d.path().join("com1.sock");
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(srv.vm.console.clone().attach(sock, Duration::from_secs(5)));
    let (mut com1, _) = tokio::time::timeout(Duration::from_secs(5), l.accept()).await.expect("la consola se conecta a COM1").unwrap();

    for (who, nombre) in [(&vera, "viewer"), (&oscar, "operator")] {
        let mut ws = ws_open(&srv, &pki, who, "/api/v1/console/ws").await;
        let mut hello = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut hello)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&hello[..n]).contains("\"input_enabled\":false"), "{nombre}: el saludo no debe ofrecer teclado: {}", String::from_utf8_lossy(&hello[..n]));
        ws.write_all(&ws_frame(format!("{nombre}-tecleo").as_bytes())).await.unwrap();
        assert_eq!(leer(&mut com1, 700).await, Vec::<u8>::new(), "el teclado de un {nombre} NO llega a la consola");
    }
    let mut ws = ws_open(&srv, &pki, &ada, "/api/v1/console/ws").await;
    let mut hello = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(3), ws.read(&mut hello)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&hello[..n]).contains("\"input_enabled\":true"), "{}", String::from_utf8_lossy(&hello[..n]));
    ws.write_all(&ws_frame(b"admin-tecleo")).await.unwrap();
    assert_eq!(leer(&mut com1, 3000).await, b"admin-tecleo".to_vec(), "el del admin si");
    // el teclado de la consola de operador deja constancia: al empezar, y al terminar con CUANTO se tecleo (nunca el contenido)
    let (ents, _) = srv.vm.audit.read(20, Some("console.")).unwrap();
    assert!(ents.iter().any(|e| e.op == "console.input" && e.actor == "ada" && e.args["phase"] == "begin"), "falta la entrada de inicio: {ents:?}");
    assert!(!ents.iter().any(|e| e.actor == "vera" || e.actor == "oscar"), "lo que no llego a la consola no deja entrada de teclado");
    // y si a ada la BAJAN de rol mientras tiene la sesion abierta, el teclado se corta enseguida
    let roster = std::fs::read_to_string(pki.roster()).unwrap().replace("role = \"admin\"", "role = \"viewer\"");
    std::fs::write(pki.roster(), roster).unwrap();
    tokio::time::sleep(Duration::from_millis(2600)).await;
    ws.write_all(&ws_frame(b"tras-la-baja")).await.unwrap();
    assert_eq!(leer(&mut com1, 700).await, Vec::<u8>::new(), "una baja de rol corta el teclado de una sesion ya abierta");
    drop(ws);
    let mut fin = None;
    for _ in 0..30 {
        let (ents, _) = srv.vm.audit.read(20, Some("console.")).unwrap();
        fin = ents.into_iter().find(|e| e.args["phase"] == "end");
        if fin.is_some() { break; }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let fin = fin.expect("al terminar la sesion queda la entrada de fin");
    assert_eq!((fin.actor.as_str(), fin.args["bytes"].as_u64(), fin.args["frames"].as_u64()), ("ada", Some(12), Some(1)), "{fin:?}");
    assert!(!fin.args.to_string().contains("tecleo"), "el contenido NO se guarda");
}

/// Un certificado de LECTOR no agota los WebSockets de los demas (tope por identidad): el pentest independiente lo agoto con 16 sesiones.
#[tokio::test]
async fn un_lector_no_agota_los_websockets_de_los_demas() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let vera = pki.issue("vera", "viewer");
    let ada = pki.issue("ada", "admin");
    let srv = serve_with(&pki, TODO_ACTIVO).await;
    let mut ok = vec![];
    let mut negadas = 0;
    for _ in 0..12 {
        let tcp = TcpStream::connect(srv.addr).await.unwrap();
        let mut tls = TlsConnector::from(client_cfg(&pki.paths().ca, Some(&vera), TLS13)).connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
        let port = srv.addr.port();
        let up = format!("GET /api/v1/events/ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
        tls.write_all(up.as_bytes()).await.unwrap();
        let mut b = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut b)).await.unwrap().unwrap();
        if String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 101") { ok.push(tls); } else { negadas += 1; }
    }
    assert_eq!(ok.len(), 6, "el lector tiene a lo sumo 6 WebSockets (MAX_WS_PER_ID)");
    assert_eq!(negadas, 6);
    let mut w = ws_open(&srv, &pki, &ada, "/api/v1/events/ws").await;
    let mut b = [0u8; 64];
    assert!(tokio::time::timeout(Duration::from_secs(3), w.read(&mut b)).await.is_ok(), "el admin abre su WebSocket aunque el lector haya tomado todos los que pudo");
}

/// El hallazgo del pentest independiente: con cupos globales, 16 conexiones colgadas bloqueaban a TODOS (incluido un admin con certificado valido).  Ahora el apreton nuevo EXPULSA al mas viejo.
#[tokio::test]
async fn quien_deja_conexiones_colgadas_no_bloquea_a_un_cliente_legitimo() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let ada = pki.issue("ada", "admin");
    let srv = serve(&pki).await;
    // el doble de la cola, sin decir nada: lo que haria un atacante desde el senuelo
    let mut colgadas = vec![];
    for _ in 0..(auth::MAX_HANDSHAKES * 3) {
        colgadas.push(TcpStream::connect(srv.addr).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ev = srv.stats.evicted.load(std::sync::atomic::Ordering::Relaxed);
    assert!(ev >= (auth::MAX_HANDSHAKES * 2) as u64, "los mas viejos se expulsan y se cuentan: {ev}");
    // un cliente legitimo entra AHORA, sin esperar ningun plazo
    let t0 = std::time::Instant::now();
    let (st, _) = http(&srv, client_cfg(&pki.paths().ca, Some(&ada), TLS13), "GET", "/api/v1/whoami", "").await.expect("el cliente legitimo entra con la cola llena de colgadas");
    assert_eq!(st, 200);
    assert!(t0.elapsed() < Duration::from_secs(2), "no esperó un plazo: {:?}", t0.elapsed());
    drop(colgadas);
}

#[tokio::test]
async fn una_conexion_que_no_manda_ni_un_byte_se_cierra_en_el_plazo_del_primer_byte() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let srv = serve(&pki).await;
    let mut c = TcpStream::connect(srv.addr).await.unwrap();
    let t0 = std::time::Instant::now();
    let mut b = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(6), c.read(&mut b)).await.expect("el servidor cierra").unwrap_or(0);
    assert_eq!(n, 0, "el servidor cierra sin decir nada");
    let t = t0.elapsed();
    assert!(t >= auth::FIRST_BYTE_TIMEOUT - Duration::from_millis(300) && t < auth::HANDSHAKE_TIMEOUT, "cerro a los {t:?}: el plazo del primer byte es {:?}, no el del apreton completo", auth::FIRST_BYTE_TIMEOUT);
    assert!(srv.stats.handshake_failed.load(std::sync::atomic::Ordering::Relaxed) >= 1);
}

/// Un certificado de LECTOR no puede ocupar el cupo de conexiones del admin: hay tope por identidad.
#[tokio::test]
async fn un_lector_no_agota_las_conexiones_de_los_demas() {
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    let vera = pki.issue("vera", "viewer");
    let ada = pki.issue("ada", "admin");
    let srv = serve(&pki).await;
    let cfg = client_cfg(&pki.paths().ca, Some(&vera), TLS13);
    let mut abiertas = vec![];
    for _ in 0..(auth::MAX_CONNS + 10) {
        let tcp = TcpStream::connect(srv.addr).await.unwrap();
        if let Ok(t) = TlsConnector::from(cfg.clone()).connect(ServerName::try_from("localhost").unwrap(), tcp).await {
            abiertas.push(t);                                       // el apreton «sale bien» del lado del cliente; el servidor decide despues
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rechazadas = srv.stats.refused_busy.load(std::sync::atomic::Ordering::Relaxed);
    assert!(rechazadas >= (auth::MAX_CONNS + 10 - auth::MAX_CONNS_PER_ID) as u64, "el lector no pasa de {} conexiones: rechazadas {rechazadas}", auth::MAX_CONNS_PER_ID);
    let (st, body) = http(&srv, client_cfg(&pki.paths().ca, Some(&ada), TLS13), "GET", "/api/v1/whoami", "").await.expect("el admin entra aunque el lector lo intente todo");
    assert_eq!(st, 200, "{body}");
    drop(abiertas);
}

#[tokio::test]
async fn una_clave_privada_legible_por_otros_impide_arrancar() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let pki = Pki::init(&d.path().join("auth"));
    assert!(auth::server_config(&pki.paths()).is_ok());
    let key = pki.paths().key;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    let e = auth::server_config(&pki.paths()).err().expect("debe negarse").to_string();
    assert!(e.contains("0600"), "{e}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(auth::server_config(&pki.paths()).is_ok());
}

/// Hallazgo del pentest independiente: hyper descarta el future del handler cuando el cliente cierra la conexion, asi que una operacion ya iniciada quedaba SIN entrada de auditoria.
/// Se prueba de punta a punta con un QEMU de mentira que ignora el apagado ACPI (el handler espera `wait_s`): el cliente manda la peticion, CIERRA el socket sin leer, y la entrada tiene que aparecer igual.
#[tokio::test]
async fn una_operacion_ya_iniciada_deja_su_entrada_de_auditoria_aunque_el_cliente_corte() {
    use std::os::unix::fs::PermissionsExt;
    assert!(Command::new("qemu-img").arg("--version").output().is_ok(), "falta qemu-img: lo necesita el overlay");
    let d = tempfile::tempdir().unwrap();
    for f in ["kernel", "initrd"] {
        std::fs::write(d.path().join(f), b"x").unwrap();
    }
    std::fs::write(d.path().join("golden.img"), vec![0u8; 1 << 20]).unwrap();
    let fake = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("tests/fake_qemu.py");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut p = Profile::parse(&format!("[vm]\nname = \"deaf-t\"\nmemory_mb = 256\nqemu_bin = \"{}\"\n[boot]\nkernel = \"kernel\"\ninitrd = \"initrd\"\n[disk]\nimage = \"golden.img\"\n", fake.display())).unwrap();
    p.base_dir = d.path().to_path_buf();
    let audit = Arc::new(Audit::open(&d.path().join("audit.log")).unwrap());
    let vm = Vm::new(p, &d.path().join("st"), audit).unwrap();
    vm.start(false).await.expect("arranca el QEMU de mentira");

    let pki_dir = tempfile::tempdir().unwrap();
    let pki = Pki::init(&pki_dir.path().join("auth"));
    let ada = pki.issue("ada", "admin");
    let srv = serve_vm(&pki, vm.clone(), pki_dir).await;

    // el cliente manda un apagado que tarda 3 s (el invitado lo ignora) y CORTA sin leer la respuesta
    let tcp = TcpStream::connect(srv.addr).await.unwrap();
    let mut tls = TlsConnector::from(client_cfg(&pki.paths().ca, Some(&ada), TLS13)).connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    let body = r#"{"wait_s":3}"#;
    let req = format!("POST /api/v1/vm/poweroff HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-CSRF-Token: {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", srv.addr.port(), body.len());
    tls.write_all(req.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    drop(tls);                                                  // el cliente se fue

    let mut visto = None;
    for _ in 0..80 {
        let (entries, _) = vm.audit.read(50, Some("vm.poweroff")).unwrap();
        if let Some(e) = entries.into_iter().find(|e| e.op == "vm.poweroff") {
            visto = Some(e);
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let e = visto.expect("la operacion se completo y quedo en la auditoria aunque el cliente cortara");
    assert_eq!(e.actor, "ada", "y a nombre de quien la pidio");
    let _ = vm.kill().await;
}
