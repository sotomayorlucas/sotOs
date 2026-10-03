//! sothostd · CLI.
//!
//!   sothostd serve --profile P [--listen 127.0.0.1:8480] [--state-dir D]
//!   sothostd qemu-args --profile P [--state-dir D]     imprime la linea de QEMU que se usaria (y sale)
//!   sothostd audit-verify FILE                         verifica la cadena de hashes del log de auditoria
//!
//! Escucha SOLO en loopback (R4): el acceso remoto es por tunel SSH.  No hay un flag para saltearlo.

use anyhow::{bail, Context, Result};
use sothostd::api::{self, App};
use sothostd::audit::{self, Audit};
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
    let profile = Profile::load(&PathBuf::from(flag(args, "--profile").context("falta --profile")?))?;
    let listen: SocketAddr = flag(args, "--listen").unwrap_or_else(|| "127.0.0.1:8480".into()).parse().context("--listen: direccion:puerto")?;
    if !listen.ip().is_loopback() {
        bail!("{listen}: el plano de gestion escucha SOLO en loopback (R4 de docs/management-plane.md).  Para acceso remoto usa un tunel SSH: ssh -L 8480:127.0.0.1:8480 host");
    }
    let sd = state_dir(args);
    let audit = Arc::new(Audit::open(&{
        std::fs::create_dir_all(&sd)?;
        sd.join("audit.log")
    })
    .map_err(|e| anyhow::anyhow!("{e}"))?);
    let vm = Vm::new(profile, &sd, audit.clone()).map_err(|e| anyhow::anyhow!("{e}"))?;
    let _ = audit.append("local", "daemon.start", serde_json::json!({"listen": listen.to_string(), "vm": vm.profile.vm.name}), true, "");
    if let Some(t) = &vm.telemetry {
        t.ensure_exporter();          // lo ya guardado sigue saliendo aunque la VM este apagada
    }
    let adopted = vm.adopt().await;

    let app = App::new(vm.clone(), listen, csrf_token()?);
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("no se pudo escuchar en {listen}"))?;
    tracing::info!("sothostd escuchando en http://{listen}/  (VM {:?}, estado en {})", vm.profile.vm.name, sd.display());
    if adopted {
        tracing::info!("readopte una VM que ya corria (sobrevivio al reinicio del daemon)");
    }
    axum::serve(listener, api::router(app))
        .with_graceful_shutdown(async {
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
        })
        .await?;
    let _ = audit.append("local", "daemon.stop", serde_json::json!({}), true, "la VM, si corre, SIGUE corriendo");
    tracing::info!("sothostd se detiene; la VM, si corre, sigue corriendo (se readopta al volver)");
    Ok(())
}
