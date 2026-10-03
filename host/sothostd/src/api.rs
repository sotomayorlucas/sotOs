//! API HTTP + WebSocket del daemon.
//!
//! Los controles de seguridad estan en UN middleware (`guard`) que envuelve todo, para que ninguna ruta nueva pueda
//! olvidarse de ellos.  Son los de **R4** de docs/management-plane.md: un servicio en `127.0.0.1` NO esta a salvo por
//! escuchar solo en loopback -- cualquier pagina que el operador abra en su navegador puede intentar hablarle:
//!
//!   * **DNS rebinding**: `evil.com` resuelve a 127.0.0.1 y el navegador manda la peticion con `Host: evil.com`.
//!     Se rechaza todo `Host` que no sea exactamente la direccion en la que escuchamos.
//!   * **CSRF**: una pagina ajena puede disparar un `POST` a `http://127.0.0.1:8480/...`.  Toda operacion de escritura
//!     exige un token que solo la propia pagina del daemon conoce (va en `<meta>`, y el navegador no deja que otro
//!     origen lo lea), mas el header `Origin` si viene.
//!   * **WebSocket**: no tiene preflight de CORS, asi que el chequeo de `Origin` es la unica barrera; es OBLIGATORIO.
//!
//! No hay CORS: ningun origen ajeno recibe jamas `Access-Control-Allow-*`.

use crate::console::ConsoleError;
use crate::vm::{Vm, VmError};
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Tope de WebSockets simultaneos (consola + eventos de todos los navegadores).
const MAX_WS: usize = 16;
const MAX_BODY: usize = 4096;

pub struct App {
    pub vm: Arc<Vm>,
    csrf: String,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    csp: String,
    ws_open: AtomicUsize,
}

impl App {
    /// `listen` tiene que ser loopback (lo hace cumplir `main`); de el salen los `Host` y `Origin` aceptados.
    pub fn new(vm: Arc<Vm>, listen: SocketAddr, csrf: String) -> Arc<App> {
        let port = listen.port();
        let mut hosts = vec![format!("localhost:{port}")];
        hosts.push(match listen.ip() {
            std::net::IpAddr::V4(a) => format!("{a}:{port}"),
            std::net::IpAddr::V6(a) => format!("[{a}]:{port}"),
        });
        let origins: Vec<String> = hosts.iter().map(|h| format!("http://{h}")).collect();
        // `ws:` se lista explicito: Safari antiguo no cuenta ws:// dentro de 'self'.
        let ws: Vec<String> = hosts.iter().map(|h| format!("ws://{h}")).collect();
        let csp = format!(
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             font-src 'self'; connect-src 'self' {}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ws.join(" ")
        );
        Arc::new(App { vm, csrf, allowed_hosts: hosts, allowed_origins: origins, csp, ws_open: AtomicUsize::new(0) })
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/static/{file}", get(static_file))
        .route("/api/v1/vm", get(vm_status))
        .route("/api/v1/vm/start", post(vm_start))
        .route("/api/v1/vm/pause", post(vm_pause))
        .route("/api/v1/vm/resume", post(vm_resume))
        .route("/api/v1/vm/reset", post(vm_reset))
        .route("/api/v1/vm/poweroff", post(vm_poweroff))
        .route("/api/v1/vm/kill", post(vm_kill))
        .route("/api/v1/snapshots", get(snap_list).post(snap_save))
        .route("/api/v1/snapshots/{tag}/load", post(snap_load))
        .route("/api/v1/snapshots/{tag}", delete(snap_delete))
        .route("/api/v1/console/ws", get(console_ws))
        .route("/api/v1/events/ws", get(events_ws))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

// ───────────────────────────── seguridad ─────────────────────────────

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn deny(code: &'static str, msg: &str) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"error": code, "message": msg}))).into_response()
}

async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !app.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(host)) {
        return deny("host_not_allowed", "el encabezado Host no es el de este servicio (¿DNS rebinding?)");
    }
    let origin = h.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    if let Some(o) = origin {
        if !app.allowed_origins.iter().any(|a| a == o) {
            return deny("origin_not_allowed", "origen no permitido");
        }
    }
    let is_ws = h.get(header::UPGRADE).and_then(|v| v.to_str().ok()).map(|v| v.eq_ignore_ascii_case("websocket")).unwrap_or(false);
    if is_ws && origin.is_none() {
        return deny("origin_required", "un WebSocket debe declarar su Origin");
    }
    let m = req.method();
    if !(m == Method::GET || m == Method::HEAD) {
        let tok = h.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
        if !constant_time_eq(tok.as_bytes(), app.csrf.as_bytes()) {
            return deny("csrf", "falta o es invalido el token anti-CSRF");
        }
    }
    let mut resp = next.run(req).await;
    let hd = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&app.csp) {
        hd.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    hd.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    hd.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    hd.insert("cross-origin-opener-policy", HeaderValue::from_static("same-origin"));
    hd.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    resp
}

// ───────────────────────────── errores ─────────────────────────────

pub struct ApiError(StatusCode, &'static str, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1, "message": self.2}))).into_response()
    }
}

impl From<VmError> for ApiError {
    fn from(e: VmError) -> Self {
        let (c, code) = match &e {
            VmError::Busy => (StatusCode::CONFLICT, "busy"),
            VmError::AlreadyRunning => (StatusCode::CONFLICT, "already_running"),
            VmError::NotRunning => (StatusCode::CONFLICT, "not_running"),
            VmError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid"),
            VmError::SnapshotExists(_) => (StatusCode::CONFLICT, "snapshot_exists"),
            VmError::SnapshotMissing(_) => (StatusCode::NOT_FOUND, "snapshot_missing"),
            VmError::Qmp(_) => (StatusCode::BAD_GATEWAY, "qmp"),
            VmError::Failed(_) => (StatusCode::INTERNAL_SERVER_ERROR, "failed"),
        };
        ApiError(c, code, e.to_string())
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

fn body<T: DeserializeOwned + Default>(b: &Bytes) -> Result<T, ApiError> {
    if b.len() > MAX_BODY {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too_large", format!("el cuerpo mide {} bytes; el maximo es {MAX_BODY}", b.len())));
    }
    if b.iter().all(|c| c.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(b).map_err(|e| ApiError(StatusCode::BAD_REQUEST, "bad_json", e.to_string()))
}

// ───────────────────────────── estaticos ─────────────────────────────

const INDEX: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const APP_CSS: &str = include_str!("../web/app.css");
const XTERM_JS: &str = include_str!("../web/vendor/xterm.js");
const XTERM_CSS: &str = include_str!("../web/vendor/xterm.css");

async fn index(State(app): State<Arc<App>>) -> Response {
    let html = INDEX.replace("{{CSRF}}", &app.csrf).replace("{{VM}}", &app.vm.profile.vm.name);
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

async fn static_file(Path(file): Path<String>) -> Response {
    let (ct, body) = match file.as_str() {
        "app.js" => ("text/javascript; charset=utf-8", APP_JS),
        "app.css" => ("text/css; charset=utf-8", APP_CSS),
        "xterm.js" => ("text/javascript; charset=utf-8", XTERM_JS),
        "xterm.css" => ("text/css; charset=utf-8", XTERM_CSS),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, ct)], body).into_response()
}

// ───────────────────────────── operaciones ─────────────────────────────

async fn vm_status(State(app): State<Arc<App>>) -> Json<Value> {
    Json(app.vm.status().await)
}

#[derive(Deserialize, Default)]
struct StartReq {
    #[serde(default)]
    fresh: bool,
}

async fn vm_start(State(app): State<Arc<App>>, b: Bytes) -> ApiResult {
    let r: StartReq = body(&b)?;
    Ok(Json(app.vm.start(r.fresh).await?))
}
async fn vm_pause(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.vm.pause().await?))
}
async fn vm_resume(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.vm.resume().await?))
}
async fn vm_reset(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.vm.reset().await?))
}
async fn vm_kill(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.vm.kill().await?))
}

#[derive(Deserialize)]
struct PowerReq {
    #[serde(default = "default_wait")]
    wait_s: u64,
}
impl Default for PowerReq {
    fn default() -> Self {
        PowerReq { wait_s: default_wait() }
    }
}
fn default_wait() -> u64 {
    15
}

async fn vm_poweroff(State(app): State<Arc<App>>, b: Bytes) -> ApiResult {
    let r: PowerReq = body(&b)?;
    Ok(Json(app.vm.poweroff(Duration::from_secs(r.wait_s.min(120))).await?))
}

async fn snap_list(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.vm.snapshots().await?))
}

#[derive(Deserialize, Default)]
struct SnapReq {
    #[serde(default)]
    tag: String,
}

async fn snap_save(State(app): State<Arc<App>>, b: Bytes) -> ApiResult {
    let r: SnapReq = body(&b)?;
    Ok(Json(app.vm.snapshot_save(&r.tag).await?))
}
async fn snap_load(State(app): State<Arc<App>>, Path(tag): Path<String>) -> ApiResult {
    Ok(Json(app.vm.snapshot_load(&tag).await?))
}
async fn snap_delete(State(app): State<Arc<App>>, Path(tag): Path<String>) -> ApiResult {
    Ok(Json(app.vm.snapshot_delete(&tag).await?))
}

// ───────────────────────────── WebSockets ─────────────────────────────

struct WsSlot(Arc<App>);
impl WsSlot {
    fn take(app: &Arc<App>) -> Option<WsSlot> {
        if app.ws_open.fetch_add(1, Ordering::SeqCst) >= MAX_WS {
            app.ws_open.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(WsSlot(app.clone()))
    }
}
impl Drop for WsSlot {
    fn drop(&mut self) {
        self.0.ws_open.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn console_ws(State(app): State<Arc<App>>, ws: WebSocketUpgrade) -> Response {
    let Some(slot) = WsSlot::take(&app) else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "too_many_ws", "message": "demasiadas conexiones WebSocket"}))).into_response();
    };
    ws.max_message_size(8192).on_upgrade(move |s| async move {
        console_session(app, s).await;
        drop(slot);
    })
}

async fn console_session(app: Arc<App>, mut sock: WebSocket) {
    let c = &app.vm.console;
    let hello = json!({"type": "hello", "input_enabled": c.input_enabled(), "connected": c.connected()}).to_string();
    if sock.send(Message::Text(hello.into())).await.is_err() {
        return;
    }
    let (snap, mut rx) = c.snapshot_and_subscribe();
    if !snap.is_empty() && sock.send(Message::Binary(snap.into())).await.is_err() {
        return;
    }
    loop {
        tokio::select! {
            chunk = rx.recv() => match chunk {
                Ok(b) => { if sock.send(Message::Binary(b.as_ref().clone().into())).await.is_err() { break; } }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // este navegador se quedo atras: se le reenvia todo desde un terminal limpio, no se le deja una pantalla rota
                    let (snap, r2) = c.snapshot_and_subscribe();
                    rx = r2;
                    let mut full = b"\x1bc".to_vec();
                    full.extend_from_slice(&snap);
                    if sock.send(Message::Binary(full.into())).await.is_err() { break; }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            msg = sock.recv() => match msg {
                Some(Ok(Message::Binary(b))) => {
                    // Con la entrada apagada se DESCARTA en el servidor: no depende de que el navegador la oculte.
                    match c.send_input(&b).await {
                        Ok(()) | Err(ConsoleError::InputDisabled) => {}
                        Err(e) => tracing::debug!("entrada de consola rechazada: {e}"),
                    }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => {} // texto / ping / pong: no se interpretan
            },
        }
    }
}

async fn events_ws(State(app): State<Arc<App>>, ws: WebSocketUpgrade) -> Response {
    let Some(slot) = WsSlot::take(&app) else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "too_many_ws", "message": "demasiadas conexiones WebSocket"}))).into_response();
    };
    ws.max_message_size(1024).on_upgrade(move |s| async move {
        events_session(app, s).await;
        drop(slot);
    })
}

async fn events_session(app: Arc<App>, mut sock: WebSocket) {
    let mut ev = app.vm.subscribe();
    let mut conn = app.vm.console.changes();
    let st = json!({"type": "status", "status": app.vm.status().await}).to_string();
    if sock.send(Message::Text(st.into())).await.is_err() {
        return;
    }
    loop {
        let out: Option<Value> = tokio::select! {
            e = ev.recv() => match e {
                Ok(v) => Some(v),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => Some(json!({"type": "lagged", "missed": n})),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            c = conn.recv() => match c {
                Ok(b) => Some(json!({"type": "console", "connected": b})),
                Err(_) => None,
            },
            m = sock.recv() => match m {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                Some(Ok(_)) => None,
            },
        };
        if let Some(v) = out {
            if sock.send(Message::Text(v.to_string().into())).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Audit;
    use crate::config::Profile;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    const ADDR: &str = "127.0.0.1:8480";
    const TOKEN: &str = "tok-de-prueba";

    fn app() -> (Router, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let p = Profile::parse(
            "[vm]\nname = \"t\"\nmemory_mb = 256\n[boot]\nkernel = \"k\"\ninitrd = \"i\"\n[disk]\nimage = \"d\"\n",
        )
        .unwrap();
        let audit = Arc::new(Audit::open(&d.path().join("audit.log")).unwrap());
        let vm = Vm::new(p, d.path(), audit).unwrap();
        (router(App::new(vm, ADDR.parse().unwrap(), TOKEN.into())), d)
    }

    fn get(path: &str) -> axum::http::request::Builder {
        Request::builder().method("GET").uri(path).header("host", ADDR)
    }
    fn post(path: &str) -> axum::http::request::Builder {
        Request::builder().method("POST").uri(path).header("host", ADDR)
    }
    async fn code(r: &Router, req: Request<Body>) -> StatusCode {
        r.clone().oneshot(req).await.unwrap().status()
    }
    async fn json_of(r: &Router, req: Request<Body>) -> (StatusCode, Value) {
        let resp = r.clone().oneshot(req).await.unwrap();
        let st = resp.status();
        let b = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn dns_rebinding_un_host_ajeno_se_rechaza() {
        let (r, _d) = app();
        for h in ["evil.com", "evil.com:8480", "127.0.0.1", "127.0.0.1:9999", "localhost", "", "127.0.0.1:8480.evil.com"] {
            let req = Request::builder().uri("/api/v1/vm").header("host", h).body(Body::empty()).unwrap();
            assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN, "Host {h:?} deberia rechazarse");
        }
        for h in ["127.0.0.1:8480", "localhost:8480", "LOCALHOST:8480"] {
            let req = Request::builder().uri("/api/v1/vm").header("host", h).body(Body::empty()).unwrap();
            assert_eq!(code(&r, req).await, StatusCode::OK, "Host {h:?} deberia aceptarse");
        }
    }

    #[tokio::test]
    async fn sin_host_no_hay_respuesta() {
        let (r, _d) = app();
        let req = Request::builder().uri("/api/v1/vm").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn csrf_una_escritura_sin_token_o_con_token_malo_se_rechaza() {
        let (r, _d) = app();
        assert_eq!(code(&r, post("/api/v1/vm/pause").body(Body::empty()).unwrap()).await, StatusCode::FORBIDDEN);
        assert_eq!(code(&r, post("/api/v1/vm/pause").header("x-csrf-token", "otro").body(Body::empty()).unwrap()).await, StatusCode::FORBIDDEN);
        assert_eq!(code(&r, post("/api/v1/vm/pause").header("x-csrf-token", "tok-de-prueba-").body(Body::empty()).unwrap()).await, StatusCode::FORBIDDEN, "prefijo / sufijo");
        // con el token correcto pasa el guard y llega a la operacion, que dice «no corre» (409), no 403
        let (st, v) = json_of(&r, post("/api/v1/vm/pause").header("x-csrf-token", TOKEN).body(Body::empty()).unwrap()).await;
        assert_eq!(st, StatusCode::CONFLICT);
        assert_eq!(v["error"], "not_running");
    }

    #[tokio::test]
    async fn csrf_tambien_protege_delete_y_las_demas_escrituras() {
        let (r, _d) = app();
        for (m, p) in [("DELETE", "/api/v1/snapshots/x"), ("POST", "/api/v1/snapshots/x/load"), ("POST", "/api/v1/snapshots"), ("POST", "/api/v1/vm/start"), ("POST", "/api/v1/vm/reset"), ("POST", "/api/v1/vm/kill"), ("POST", "/api/v1/vm/poweroff"), ("PUT", "/api/v1/vm"), ("PATCH", "/api/v1/vm")] {
            let req = Request::builder().method(m).uri(p).header("host", ADDR).body(Body::empty()).unwrap();
            assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN, "{m} {p} sin token");
        }
    }

    #[tokio::test]
    async fn origin_ajeno_se_rechaza_incluso_en_lecturas() {
        let (r, _d) = app();
        let req = get("/api/v1/vm").header("origin", "http://evil.com").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN);
        let req = get("/api/v1/vm").header("origin", "http://127.0.0.1:8480").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::OK);
        let req = get("/api/v1/vm").header("origin", "null").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN, "Origin: null (iframes sandboxed, file://)");
    }

    #[tokio::test]
    async fn un_websocket_sin_origin_se_rechaza() {
        let (r, _d) = app();
        let req = get("/api/v1/console/ws").header("upgrade", "websocket").header("connection", "upgrade").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN);
        let req = get("/api/v1/events/ws").header("upgrade", "websocket").header("connection", "upgrade").header("origin", "http://evil.com").body(Body::empty()).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn no_hay_cors_nunca() {
        let (r, _d) = app();
        let resp = r.clone().oneshot(get("/api/v1/vm").header("origin", "http://127.0.0.1:8480").body(Body::empty()).unwrap()).await.unwrap();
        assert!(resp.headers().get("access-control-allow-origin").is_none());
        let pre = Request::builder().method("OPTIONS").uri("/api/v1/vm/reset").header("host", ADDR).header("origin", "http://evil.com").header("access-control-request-method", "POST").body(Body::empty()).unwrap();
        let resp = r.clone().oneshot(pre).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get("access-control-allow-origin").is_none());
    }

    #[tokio::test]
    async fn las_cabeceras_de_seguridad_estan_en_todas_las_respuestas() {
        let (r, _d) = app();
        for req in [get("/").body(Body::empty()).unwrap(), get("/api/v1/vm").body(Body::empty()).unwrap(), get("/static/app.js").body(Body::empty()).unwrap(), get("/nada").body(Body::empty()).unwrap()] {
            let resp = r.clone().oneshot(req).await.unwrap();
            let h = resp.headers();
            let csp = h.get("content-security-policy").expect("CSP").to_str().unwrap().to_string();
            assert!(csp.contains("script-src 'self'") && csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"), "{csp}");
            assert!(!csp.contains("script-src 'self' 'unsafe"), "scripts inline o eval: jamas");
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("cache-control").unwrap(), "no-store");
            assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
        }
        // y hasta una respuesta de ERROR del guard las lleva
        let resp = r.clone().oneshot(Request::builder().uri("/").header("host", "evil.com").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn el_indice_lleva_el_token_y_el_nombre_pero_no_hay_scripts_inline() {
        let (r, _d) = app();
        let resp = r.clone().oneshot(get("/").body(Body::empty()).unwrap()).await.unwrap();
        let b = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        let html = String::from_utf8(b.to_vec()).unwrap();
        assert!(html.contains(&format!("content=\"{TOKEN}\"")));
        assert!(!html.contains("{{"), "queda un marcador sin reemplazar");
        // CSP script-src 'self' no ejecuta <script> inline ni onclick=: que el HTML ni los tenga
        let sin_src = html.matches("<script").count() - html.matches("<script src=").count();
        assert_eq!(sin_src, 0, "<script> inline");
        for h in [" onclick=", " onload=", " onerror=", "javascript:"] {
            assert!(!html.contains(h), "{h}");
        }
    }

    #[test]
    fn el_javascript_de_la_ui_no_usa_las_formas_peligrosas() {
        // T1: todo lo que viene del invitado se pone con textContent.  Esto lo hace cumplir.
        for mal in ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setTimeout(\"", "setInterval(\""] {
            assert!(!APP_JS.contains(mal), "app.js usa {mal:?}: los datos del invitado son hostiles");
        }
    }

    #[tokio::test]
    async fn los_cuerpos_grandes_y_el_json_malo_se_rechazan() {
        let (r, _d) = app();
        let grande = vec![b' '; MAX_BODY + 1];
        let req = post("/api/v1/snapshots").header("x-csrf-token", TOKEN).body(Body::from(grande)).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::PAYLOAD_TOO_LARGE);
        let req = post("/api/v1/snapshots").header("x-csrf-token", TOKEN).body(Body::from("{no es json")).unwrap();
        assert_eq!(code(&r, req).await, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rutas_estaticas_desconocidas_dan_404() {
        let (r, _d) = app();
        assert_eq!(code(&r, get("/static/../../etc/passwd").body(Body::empty()).unwrap()).await, StatusCode::NOT_FOUND);
        assert_eq!(code(&r, get("/static/secreto").body(Body::empty()).unwrap()).await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn estado_de_una_vm_apagada() {
        let (r, _d) = app();
        let (st, v) = json_of(&r, get("/api/v1/vm").body(Body::empty()).unwrap()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["state"], "stopped");
        assert_eq!(v["console"]["input_enabled"], false);
        assert_eq!(v["pid"], Value::Null);
    }

    #[tokio::test]
    async fn las_operaciones_fallidas_tambien_se_auditan() {
        let (r, d) = app();
        let _ = code(&r, post("/api/v1/vm/reset").header("x-csrf-token", TOKEN).body(Body::empty()).unwrap()).await;
        let t = std::fs::read_to_string(d.path().join("audit.log")).unwrap();
        assert!(t.contains("\"op\":\"vm.reset\"") && t.contains("\"ok\":false"), "{t}");
    }

    #[test]
    fn comparacion_en_tiempo_constante() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
    }
}
