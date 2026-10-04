//! sothostd · CLI.
//!
//!   sothostd serve --profile P [--listen 127.0.0.1:8480] [--state-dir D]
//!   sothostd qemu-args --profile P [--state-dir D]     imprime la linea de QEMU que se usaria (y sale)
//!   sothostd audit-verify FILE                         verifica la cadena de hashes del log de auditoria
//!
//! Escucha SOLO en loopback (R4): el acceso remoto es por tunel SSH o VPN.  No hay un flag para saltearlo.
//!
//! Fase 7: el listener es TLS 1.3 con certificado de cliente OBLIGATORIO (mTLS) y el roster dice quien es quien y con que rol.  No hay modo sin autenticacion: el invitado del senuelo
//! alcanza el loopback del host (10.0.2.2), asi que un panel en HTTP plano era alcanzable por el atacante.  La PKI se crea con `tools/sothostd-pki.py init --dir <estado>/auth`.

use anyhow::{bail, Context, Result};
use sothostd::fleet;
use sothostd::audit::{self, Audit};
use sothostd::auth::{self, AuthState, TlsPaths};
use sothostd::config::{InstancePaths, Profile};
use sothostd::vm::Vm;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "uso:\n  sothostd serve --profile P [--listen 127.0.0.1:8480] [--state-dir D]\n  sothostd qemu-args --profile P [--state-dir D]\n  sothostd audit-verify FILE";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn state_dir(args: &[String]) -> PathBuf {
    if let Some(d) = flag(args, "--state-dir") {
        return PathBuf::from(d);
    }
    if let Ok(x) = std::env::var("XDG_STATE_HOME") {
        return PathBuf::from(x).join("sothostd");
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/state/sothostd")
}

fn csrf_token() -> Result<String> {
    use std::io::Read;
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).context("no se pudo leer /dev/urandom")?;
    Ok(hex::encode(b))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]).await,
        Some("qemu-args") => {
            let p = Profile::load(&PathBuf::from(flag(&args, "--profile").context("falta --profile")?))?;
            let paths = InstancePaths::new(&state_dir(&args), &p.vm.name);
            p.check_socket_paths(&paths)?;
            println!("{} {}", p.qemu_bin(), p.qemu_args(&paths, 1)?.join(" "));
            Ok(())
        }
        Some("audit-verify") => {
            let f = args.get(1).context("falta el archivo")?;
            let (n, h) = audit::verify(&PathBuf::from(f)).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("OK · {n} entradas, la cadena es valida · head={h}");
            println!("(una cola truncada NO se detecta con la cadena sola: guarda este head afuera para poder comprobarla)");
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
}

async fn serve(args: &[String]) -> Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())).init();
    let profile_path = PathBuf::from(flag(args, "--profile").context("falta --profile")?);
    let profile = Profile::load(&profile_path)?;
    let listen: SocketAddr = flag(args, "--listen").unwrap_or_else(|| "127.0.0.1:8480".into()).parse().context("--listen: direccion:puerto")?;
    if !listen.ip().is_loopback() {
        bail!("{listen}: el plano de gestion escucha SOLO en loopback (R4 de docs/management-plane.md).  Para acceso remoto usa un tunel SSH o una VPN que termine en ESTE loopback: ssh -L 8480:127.0.0.1:8480 host");
    }
    let sd = state_dir(args);
    // La autenticacion se valida PRIMERO: sin PKI utilizable (o con la clave privada legible por otros) no se toca ni el estado ni la VM.
    let auth_dir = sd.join("auth");
    let tls_paths = TlsPaths::in_dir(&auth_dir);
    let roster_path = auth_dir.join("roster.toml");
    let tls = auth::server_config(&tls_paths).with_context(|| format!("no hay una PKI utilizable en {} (se crea con: tools/sothostd-pki.py init --dir {})", auth_dir.display(), auth_dir.display()))?;
    if !roster_path.exists() {
        bail!("falta {}: sin roster nadie puede entrar (tools/sothostd-pki.py issue --dir {} --name TU_NOMBRE --role admin)", roster_path.display(), auth_dir.display());
    }
    let usuarios = auth::Roster::new(roster_path.clone()).check().with_context(|| format!("el roster {} no es utilizable", roster_path.display()))?;
    if usuarios == 0 {
        bail!("el roster {} no tiene a nadie: sin un usuario nadie puede entrar (tools/sothostd-pki.py issue --dir {} --name TU_NOMBRE --role admin)", roster_path.display(), auth_dir.display());
    }
    let audit = Arc::new(Audit::open(&{
        std::fs::create_dir_all(&sd)?;
        sd.join("audit.log")
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?);
    let vm = Vm::new(profile, &sd, audit.clone()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let _ = audit.append("local", "daemon.start", serde_json::json!({"listen": listen.to_string(), "vm": vm.profile.vm.name, "auth": "mtls", "restrict": vm.profile.net.restrict, "max_instances": vm.profile.fleet.max_instances}), true, "");
    if let Some(t) = &vm.telemetry {
        t.ensure_exporter();          // lo ya guardado sigue saliendo aunque la VM este apagada
    }
    let adopted = vm.adopt().await;

    let auth = AuthState::new(roster_path);
    let stats = auth.stats.clone();
    // La flota: la instancia por defecto (la de este perfil) mas las que el estado recuerda; cada una con su VM readoptada si sobrevivio.
    let fleet = fleet::Fleet::open(vm.clone(), &profile_path, &sd, listen, csrf_token()?, auth).await;
    let n = fleet.names().await;
    if n.len() > 1 {
        tracing::info!("flota: {} instancias ({})", n.len(), n.join(", "));
    }
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("no se pudo escuchar en {listen}"))?;
    tracing::info!("sothostd escuchando en https://{listen}/ con mTLS  (VM {:?}, estado en {})", vm.profile.vm.name, sd.display());
    if adopted {
        tracing::info!("readopte una VM que ya corria (sobrevivio al reinicio del daemon)");
    }
    // Los rechazos de ANTES de autenticar (sin certificado, de otra CA, TLS viejo, tope) se auditan AGREGADOS, uno por minuto como mucho: quien llega desde el senuelo no puede llenar el log.
    {
        let (audit, stats) = (audit.clone(), stats.clone());
        tokio::spawn(async move {
            let mut last = (0u64, 0u64, 0u64);
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                let o = std::sync::atomic::Ordering::Relaxed;
                let now = (stats.handshake_failed.load(o), stats.refused_busy.load(o), stats.evicted.load(o));
                if now != last {
                    let _ = audit.append("local", "auth.rejected", serde_json::json!({"handshake_failed": now.0 - last.0, "refused_busy": now.1 - last.1, "evicted": now.2 - last.2, "window_s": 60}), false, "conexiones al panel que no presentaron un certificado de cliente valido (o que otras mas nuevas expulsaron)");
                    last = now;
                }
            }
        });
    }
    auth::serve(listener, tls, fleet::router(fleet.clone()).await, stats, async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    })
    .await;
    let _ = audit.append("local", "daemon.stop", serde_json::json!({}), true, "la VM, si corre, SIGUE corriendo");
    tracing::info!("sothostd se detiene; la VM, si corre, sigue corriendo (se readopta al volver)");
    Ok(())
}
