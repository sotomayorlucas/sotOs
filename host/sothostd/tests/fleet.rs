//! Fase 8 · la flota contra el QEMU de mentira: procesos reales, sockets reales, el overlay qcow2 REAL (los snapshots viven dentro, como en QEMU de verdad) y el disco.
//! Lo que NO cubre es QEMU de verdad ni el invitado: eso es `tools/fleet-live-gate.sh`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use serde_json::{json, Value};
use sothostd::audit::Audit;
use sothostd::auth::{AuthState, Ident, Peer, Role};
use sothostd::config::Profile;
use sothostd::fleet::{CloneReq, CreateReq, DestroyReq, Fleet, FleetError, LaunchReq};
use sothostd::vm::Vm;
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

const ADDR: &str = "127.0.0.1:8480";
const TOKEN: &str = "tok-flota";

fn fake() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("tests/fake_qemu.py");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

fn admin() -> Ident { Ident { name: "ada".into(), role: Role::Admin } }
fn operador() -> Ident { Ident { name: "oscar".into(), role: Role::Operator } }

/// Un estado de flota: imagenes de mentira, una plantilla `debian` (un reenvio) y otra `doble` (dos), y la instancia por defecto `base` con el QEMU de mentira.
struct Lab {
    dir: tempfile::TempDir,
    fleet: Arc<Fleet>,
    state: PathBuf,
}

fn profile_text(name: &str, qemu: &str, extra: &str) -> String {
    format!(
        "[vm]\nname = \"{name}\"\nmemory_mb = 256\nqemu_bin = \"{qemu}\"\n[boot]\nkernel = \"kernel\"\ninitrd = \"initrd\"\n[disk]\nimage = \"golden.img\"\n[net]\nmac = \"da:3f:8b:00:00:00\"\n[[net.forward]]\nhost_port = 1\nguest_port = 22\n{extra}"
    )
}

impl Lab {
    async fn new(pref: &str, fleet_cfg: &str) -> Lab {
        assert!(std::process::Command::new("qemu-img").arg("--version").output().is_ok(), "falta qemu-img: lo necesita el overlay");
        let dir = tempfile::tempdir().unwrap();
        for f in ["kernel", "initrd"] {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }
        std::fs::write(dir.path().join("golden.img"), vec![0u8; 1 << 20]).unwrap();
        let state = dir.path().join("st");
        std::fs::create_dir_all(state.join("templates")).unwrap();
        let q = fake().display().to_string();
        let base = profile_text(&format!("{pref}-base"), &q, "");
        let t1 = format!("[vm]\nmemory_mb = 256\nqemu_bin = \"{q}\"\n[boot]\nkernel = \"../../kernel\"\ninitrd = \"../../initrd\"\n[disk]\nimage = \"../../golden.img\"\n[net]\nmac = \"da:3f:8b:00:00:00\"\n[[net.forward]]\nhost_port = 1\nguest_port = 22\n[template]\ndescription = \"Debian\"\n");
        std::fs::write(state.join("templates/debian.toml"), &t1).unwrap();
        std::fs::write(state.join("templates/doble.toml"), format!("{t1}\n[[net.forward]]\nhost_port = 2\nguest_port = 80\n")).unwrap();
        // una plantilla con persona: pide el canal de control con escritura (el QEMU de mentira no tiene invitado, asi que la persona nunca llega: lo que se prueba es que se INTENTA y que queda dicho)
        std::fs::write(state.join("templates/conpersona.toml"), t1.replace("description = \"Debian\"", "description = \"Debian con persona\"\npersona = 1") + "\n[control]\nenabled = true\nwrite = true\n").unwrap();
        let ppath = dir.path().join("base.toml");
        std::fs::write(&ppath, format!("{base}{fleet_cfg}")).unwrap();
        let mut p = Profile::load(&ppath).unwrap();
        p.base_dir = dir.path().to_path_buf();
        let audit = Arc::new(Audit::open(&dir.path().join("audit.log")).unwrap());
        let vm = Vm::new(p, &state, audit).unwrap();
        let rost = dir.path().join("roster.toml");
        std::fs::write(&rost, "").unwrap();
        let auth = AuthState::new(rost);
        let fleet = Fleet::open(vm, &ppath, &state, ADDR.parse().unwrap(), TOKEN.into(), auth).await;
        Lab { dir, fleet, state }
    }

    async fn kill_all(&self) {
        for n in self.fleet.names().await {
            if let Some(e) = self.fleet.get(&n).await {
                let _ = e.app.vm.kill().await;
            }
        }
    }
}

async fn names(l: &Lab) -> Vec<String> { l.fleet.names().await }

fn crear(name: &str, tpl: &str) -> CreateReq { CreateReq { name: name.into(), template: tpl.into(), start: false, design: None, dave_policy: None } }

#[tokio::test]
async fn crear_desde_una_plantilla_da_nombre_mac_y_puertos_unicos_y_lo_deja_en_disco() {
    let l = Lab::new("t1", "").await;
    assert_eq!(names(&l).await, vec!["t1-base"], "la instancia por defecto, sola");
    for n in ["a-01", "a-02", "a-03"] {
        l.fleet.create(&admin(), crear(n, "doble")).await.unwrap_or_else(|e| panic!("{n}: {e}"));
    }
    let inv = l.fleet.inventory().await;
    let items = inv["instances"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    let mut puertos = std::collections::HashSet::new();
    let mut macs = std::collections::HashSet::new();
    for i in items {
        assert!(macs.insert(i["mac"].as_str().unwrap().to_string()), "MAC repetida: {}", i["mac"]);
        for f in i["forwards"].as_array().unwrap() {
            assert!(puertos.insert(f["host"].as_u64().unwrap()), "puerto repetido: {f}");
        }
    }
    assert_eq!(puertos.len(), 1 + 3 * 2, "la base tiene 1 reenvio; cada una de las 3 nuevas, 2");
    // y en el disco: perfil, marca, directorio privado, y la plantilla ya NO esta en el perfil
    for n in ["a-01", "a-02", "a-03"] {
        use std::os::unix::fs::PermissionsExt;
        let d = l.state.join(n);
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700, "{n}: el directorio es privado");
        let p = Profile::load(&d.join("profile.toml")).unwrap();
        assert_eq!(p.vm.name, n);
        assert!(p.boot.kernel.starts_with('/') && p.disk.image.starts_with('/'), "rutas absolutas: {}", p.boot.kernel);
        let meta: Value = serde_json::from_str(&std::fs::read_to_string(d.join("fleet.json")).unwrap()).unwrap();
        assert_eq!((meta["template"].as_str(), meta["origin"].as_str(), meta["created_by"].as_str()), (Some("doble"), Some("template"), Some("ada")));
    }
    // la auditoria dice QUIEN y a CUAL
    let (e, _) = l.fleet.default_entry().await.app.vm.audit.read(20, Some("fleet.")).unwrap();
    assert_eq!(e.iter().filter(|x| x.op == "fleet.create" && x.actor == "ada").count(), 3);
}

#[tokio::test]
async fn los_nombres_invalidos_reservados_o_repetidos_se_rechazan() {
    let l = Lab::new("t2", "").await;
    for mal in ["", "Lab", "1x", "a_b", "auth", "templates", "fleet", "instances", &"a".repeat(33)] {
        assert!(matches!(l.fleet.create(&admin(), crear(mal, "debian")).await, Err(FleetError::Invalid(_))), "{mal:?}");
    }
    l.fleet.create(&admin(), crear("ok", "debian")).await.unwrap();
    assert!(matches!(l.fleet.create(&admin(), crear("ok", "debian")).await, Err(FleetError::Conflict(_))), "repetido");
    assert!(matches!(l.fleet.create(&admin(), crear("t2-base", "debian")).await, Err(FleetError::Conflict(_))), "la instancia por defecto");
    std::fs::create_dir_all(l.state.join("huerfano")).unwrap();
    assert!(matches!(l.fleet.create(&admin(), crear("huerfano", "debian")).await, Err(FleetError::Conflict(_))), "un directorio ajeno con ese nombre: no se pisa");
    assert!(matches!(l.fleet.create(&admin(), crear("x", "no-existe")).await, Err(FleetError::NotFound(_))));
    assert!(l.state.join("huerfano").read_dir().unwrap().next().is_none(), "y no se le toco nada");
}

#[tokio::test]
async fn lanzar_varias_en_una_accion_y_arrancan_con_pids_distintos() {
    let l = Lab::new("t3", "").await;
    let r = l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 3, prefix: Some("lab".into()), start: true, design: None, dave_policy: None }).await.unwrap();
    let nombres: Vec<&str> = r["instances"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
    assert_eq!(nombres, vec!["lab-01", "lab-02", "lab-03"]);
    assert!(r["instances"].as_array().unwrap().iter().all(|i| i["started"]["ok"] == true), "{r}");
    let inv = l.fleet.inventory().await;
    assert_eq!(inv["totals"]["running"], 3);
    let pids: std::collections::HashSet<u64> = inv["instances"].as_array().unwrap().iter().filter_map(|i| i["pid"].as_u64()).collect();
    assert_eq!(pids.len(), 3, "tres QEMU distintos");
    // cada VM tiene sus sockets en SU directorio
    for n in ["lab-01", "lab-02", "lab-03"] {
        assert!(l.state.join(n).join("qmp.sock").exists(), "{n}");
    }
    l.kill_all().await;
}

#[tokio::test]
async fn lanzar_es_todo_o_nada_en_los_nombres_y_respeta_el_tope() {
    let l = Lab::new("t4", "\n[fleet]\nmax_instances = 3\n").await;
    l.fleet.create(&admin(), crear("lab-02", "debian")).await.unwrap();
    // el segundo nombre ya existe: NO se crea ninguno
    let antes = names(&l).await;
    assert!(matches!(l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 2, prefix: Some("lab".into()), start: false, design: None, dave_policy: None }).await, Err(FleetError::Conflict(_))));
    assert_eq!(names(&l).await, antes, "ni la primera (lab-01) quedo creada");
    // el tope: hay 2 de 3
    assert!(matches!(l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 2, prefix: Some("otro".into()), start: false, design: None, dave_policy: None }).await, Err(FleetError::NoCapacity(_))));
    assert_eq!(names(&l).await, antes);
    assert!(matches!(l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 0, prefix: None, start: false, design: None, dave_policy: None }).await, Err(FleetError::Invalid(_))));
    l.fleet.create(&admin(), crear("ultima", "debian")).await.unwrap();
    assert!(matches!(l.fleet.create(&admin(), crear("sobra", "debian")).await, Err(FleetError::NoCapacity(_))), "el tope (3) es de instancias, incluida la por defecto");
    assert!(!l.state.join("sobra").exists());
}

#[tokio::test]
async fn el_pool_de_puertos_no_repite_y_salta_lo_que_el_host_ya_usa() {
    // un pool de 3 puertos: uno ocupado por otro proceso del host
    let ocupado = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let p0 = ocupado.local_addr().unwrap().port();
    let l = Lab::new("t5", &format!("\n[fleet]\nport_base = {p0}\nport_count = 3\nmax_instances = 8\n")).await;
    l.fleet.create(&admin(), crear("a", "debian")).await.unwrap();
    l.fleet.create(&admin(), crear("b", "debian")).await.unwrap();
    let inv = l.fleet.inventory().await;
    let nuevos: Vec<u64> = inv["instances"].as_array().unwrap().iter().filter(|i| i["name"] != "t5-base").flat_map(|i| i["forwards"].as_array().unwrap().iter().map(|f| f["host"].as_u64().unwrap())).collect();
    assert_eq!(nuevos.len(), 2);
    assert!(!nuevos.contains(&(p0 as u64)), "el puerto {p0} lo tiene otro proceso del host: se salta");
    assert_ne!(nuevos[0], nuevos[1]);
    // el pool (3, uno ocupado) tiene 2 libres: se agotaron
    assert!(matches!(l.fleet.create(&admin(), crear("c", "debian")).await, Err(FleetError::NoCapacity(m)) if m.contains("puertos")));
    assert!(!l.state.join("c").exists(), "y no quedo un directorio a medias");
}

#[tokio::test]
async fn la_flota_recuerda_sus_instancias_y_readopta_las_vm_que_siguen_vivas() {
    let l = Lab::new("t6", "").await;
    l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 2, prefix: Some("rec".into()), start: true, design: None, dave_policy: None }).await.unwrap();
    let antes: std::collections::BTreeMap<String, u64> = l.fleet.inventory().await["instances"].as_array().unwrap().iter().filter(|i| i["name"] != "t6-base").map(|i| (i["name"].as_str().unwrap().to_string(), i["pid"].as_u64().unwrap())).collect();
    assert_eq!(antes.len(), 2);
    // un daemon NUEVO sobre el mismo estado (el viejo sigue ahi: la VM sobrevive al daemon)
    let ppath = l.dir.path().join("base.toml");
    let mut p = Profile::load(&ppath).unwrap();
    p.base_dir = l.dir.path().to_path_buf();
    let audit = Arc::new(Audit::open(&l.dir.path().join("audit2.log")).unwrap());
    let vm = Vm::new(p, &l.state, audit).unwrap();
    let f2 = Fleet::open(vm, &ppath, &l.state, ADDR.parse().unwrap(), TOKEN.into(), AuthState::new(l.dir.path().join("roster.toml"))).await;
    let despues: std::collections::BTreeMap<String, (u64, bool)> = f2.inventory().await["instances"].as_array().unwrap().iter().filter(|i| i["name"] != "t6-base").map(|i| (i["name"].as_str().unwrap().to_string(), (i["pid"].as_u64().unwrap_or(0), i["adopted"] == true))).collect();
    assert_eq!(despues.keys().collect::<Vec<_>>(), antes.keys().collect::<Vec<_>>(), "recuerda las mismas instancias");
    for (n, pid) in &antes {
        assert_eq!(despues[n], (*pid, true), "{n}: el mismo QEMU, readoptado");
    }
    l.kill_all().await;
}

#[tokio::test]
async fn clonar_exige_detenida_y_restaura_el_snapshot_en_el_primer_arranque() {
    let l = Lab::new("t7", "").await;
    l.fleet.create(&admin(), CreateReq { name: "origen".into(), template: "debian".into(), start: true, design: None, dave_policy: None }).await.unwrap();
    let o = l.fleet.get("origen").await.unwrap();
    o.app.vm.snapshot_save("base").await.unwrap();
    // viva: no se clona (el overlay tiene que estar quieto)
    assert!(matches!(l.fleet.clone_instance(&operador(), "origen", CloneReq { name: "clon".into(), snapshot: Some("base".into()), start: false }).await, Err(FleetError::Conflict(m)) if m.contains("DETENIDA")));
    o.app.vm.kill().await.unwrap();
    for _ in 0..50 {
        if o.app.vm.status().await["state"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(matches!(l.fleet.clone_instance(&operador(), "origen", CloneReq { name: "clon".into(), snapshot: Some("no-hay".into()), start: false }).await, Err(FleetError::NotFound(_))), "el snapshot tiene que existir");
    assert!(!l.state.join("clon").exists(), "un clon fallido no deja directorio");
    let r = l.fleet.clone_instance(&operador(), "origen", CloneReq { name: "clon".into(), snapshot: Some("base".into()), start: true }).await.unwrap();
    assert_eq!(r["started"]["ok"], true, "{r}");
    let c = l.fleet.get("clon").await.unwrap();
    // otra identidad de red, el mismo disco
    let (po, pc) = (&o.app.vm.profile, &c.app.vm.profile);
    assert_ne!(po.net.mac, pc.net.mac);
    assert_ne!(po.net.forward[0].host_port, pc.net.forward[0].host_port);
    assert_ne!(o.app.vm.paths.dir, c.app.vm.paths.dir);
    assert_eq!(c.meta.cloned_from.as_deref(), Some("origen"));
    assert_eq!(c.meta.snapshot.as_deref(), Some("base"));
    // el snapshot viaja DENTRO del overlay y el primer arranque lo restauro (y no se repite)
    let (e, _) = l.fleet.default_entry().await.app.vm.audit.read(40, Some("snapshot.")).unwrap();
    assert!(e.iter().any(|x| x.op == "snapshot.restore_on_clone" && x.ok && x.args["instance"] == "clon" && x.args["tag"] == "base"), "{e:?}");
    let meta: Value = serde_json::from_str(&std::fs::read_to_string(c.app.vm.paths.dir.join("instance.json")).unwrap()).unwrap();
    assert!(meta["pending_restore"].is_null(), "se restaura UNA vez: {meta}");
    assert_eq!(meta["boots"], 1, "el contador de arranques del clon empieza de cero");
    l.kill_all().await;
}

#[tokio::test]
async fn no_se_clona_lo_que_nunca_arranco() {
    let l = Lab::new("t8", "").await;
    l.fleet.create(&admin(), crear("virgen", "debian")).await.unwrap();
    assert!(matches!(l.fleet.clone_instance(&admin(), "virgen", CloneReq { name: "c".into(), snapshot: None, start: false }).await, Err(FleetError::Conflict(m)) if m.contains("nunca arranco")));
    assert!(matches!(l.fleet.clone_instance(&admin(), "no-existe", CloneReq { name: "c".into(), snapshot: None, start: false }).await, Err(FleetError::NotFound(_))));
}

#[tokio::test]
async fn destruir_pide_el_nombre_exige_detenida_y_solo_borra_lo_suyo() {
    let l = Lab::new("t9", "").await;
    l.fleet.create(&admin(), CreateReq { name: "victima".into(), template: "debian".into(), start: true, design: None, dave_policy: None }).await.unwrap();
    let dir = l.state.join("victima");
    let v = l.fleet.get("victima").await.unwrap();
    assert!(matches!(l.fleet.destroy(&admin(), "victima", DestroyReq { confirm: String::new() }).await, Err(FleetError::Invalid(_))), "sin repetir el nombre");
    assert!(matches!(l.fleet.destroy(&admin(), "victima", DestroyReq { confirm: "otra".into() }).await, Err(FleetError::Invalid(_))));
    assert!(matches!(l.fleet.destroy(&admin(), "victima", DestroyReq { confirm: "victima".into() }).await, Err(FleetError::Conflict(m)) if m.contains("DETENIDA")), "viva: no");
    assert!(matches!(l.fleet.destroy(&admin(), "t9-base", DestroyReq { confirm: "t9-base".into() }).await, Err(FleetError::Conflict(m)) if m.contains("por defecto")), "la instancia por defecto no (y es ESA razon, no la falta de marca)");
    assert!(matches!(l.fleet.destroy(&admin(), "nadie", DestroyReq { confirm: "nadie".into() }).await, Err(FleetError::NotFound(_))));
    assert!(dir.exists());
    v.app.vm.kill().await.unwrap();
    for _ in 0..50 {
        if v.app.vm.status().await["state"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    // sin la marca de la flota, no se borra (aunque el nombre coincida)
    let marca = dir.join("fleet.json");
    let guardada = std::fs::read(&marca).unwrap();
    std::fs::remove_file(&marca).unwrap();
    assert!(matches!(l.fleet.destroy(&admin(), "victima", DestroyReq { confirm: "victima".into() }).await, Err(FleetError::Conflict(m)) if m.contains("no es un directorio de la flota")));
    assert!(dir.exists());
    std::fs::write(&marca, guardada).unwrap();
    // un directorio ajeno vecino sobrevive a todo
    std::fs::create_dir_all(l.state.join("vecino")).unwrap();
    std::fs::write(l.state.join("vecino/dato"), b"x").unwrap();
    l.fleet.destroy(&admin(), "victima", DestroyReq { confirm: "victima".into() }).await.unwrap();
    assert!(!dir.exists(), "borrado");
    assert!(l.state.join("vecino/dato").exists() && l.state.join("templates/debian.toml").exists() && l.state.join("t9-base").exists(), "y nada mas");
    assert!(l.fleet.get("victima").await.is_none());
    let (e, _) = l.fleet.default_entry().await.app.vm.audit.read(40, Some("fleet.destroy")).unwrap();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].actor, "ada");
}

#[tokio::test]
async fn una_vm_no_arranca_si_no_cabe_en_el_host() {
    // el margen del daemon (fleet.min_free_mb del perfil por defecto) es de TODAS las instancias: aca nada cabe
    let l = Lab::new("t10", "\n[fleet]\nmin_free_mb = 1000000000\n").await;
    l.fleet.create(&admin(), crear("gigante", "debian")).await.unwrap();
    let e = l.fleet.get("gigante").await.unwrap();
    let r = e.app.vm.start(false).await;
    assert!(matches!(&r, Err(sothostd::vm::VmError::Invalid(m)) if m.contains("no hay memoria")), "{r:?}");
    assert_eq!(e.app.vm.status().await["state"], "stopped", "y no lanzo QEMU");
    let base = l.fleet.default_entry().await;
    assert!(matches!(base.app.vm.start(false).await, Err(sothostd::vm::VmError::Invalid(_))), "tambien la por defecto");
    // lanzar varias informa el error por instancia y no deja a medias al resto
    let r = l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 2, prefix: Some("g".into()), start: true, design: None, dave_policy: None }).await.unwrap();
    assert!(r["instances"].as_array().unwrap().iter().all(|i| i["created"] == true && i["started"]["ok"] == false && i["started"]["error"].as_str().unwrap().contains("no hay memoria")), "{r}");
    let t = l.fleet.inventory().await;
    assert_eq!(t["totals"]["min_free_mb"], 1_000_000_000u64);
    assert_eq!(t["totals"]["running"], 0);
}

#[tokio::test]
async fn la_persona_de_la_plantilla_se_pide_al_invitado_y_el_resultado_queda_en_la_auditoria() {
    let l = Lab::new("t12", "\n[fleet]\npersona_wait_s = 2\n").await;
    l.fleet.create(&operador(), CreateReq { name: "conp".into(), template: "conpersona".into(), start: true, design: None, dave_policy: None }).await.unwrap();
    let audit = l.fleet.default_entry().await.app.vm.audit.clone();
    let mut got = None;
    for _ in 0..80 {
        let (e, _) = audit.read(40, Some("fleet.template_config")).unwrap();
        if let Some(x) = e.into_iter().next() {
            got = Some(x);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    l.kill_all().await;
    let e = got.expect("arrancar una instancia con persona de plantilla tiene que dejar `fleet.template_config` en la auditoria (se intento aplicar)");
    assert_eq!((e.actor.as_str(), e.args["instance"].as_str(), e.args["persona"].as_u64()), ("oscar", Some("conp"), Some(1)), "a nombre de quien la lanzo");
    assert!(!e.ok && e.detail.contains("no estuvo listo"), "sin invitado la escritura no esta disponible: queda como fallo, no como exito: {e:?}");
    // una plantilla SIN persona no deja nada
    l.fleet.create(&operador(), CreateReq { name: "sinp".into(), template: "debian".into(), start: true, design: None, dave_policy: None }).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let (todas, _) = audit.read(40, Some("fleet.template_config")).unwrap();
    assert_eq!(todas.len(), 1, "solo la de la plantilla con persona");
    l.kill_all().await;
}

#[tokio::test]
async fn lanzar_varias_de_una_vez_no_pasa_la_guarda_con_la_misma_ram_libre() {
    // Medido en la maquina real: 8194 MiB libres y tres VM de 4096 lanzadas de una vez pasaban las TRES comprobaciones (ninguna habia tocado todavia su RAM, y el MemAvailable no lo sabe);
    // juntas se comieron el host (quedaron 1,6 GiB y el swap lleno).  Aca: el margen deja entrar UNA VM de 256 MiB con ~120 MiB de holgura, y una segunda lanzada en el mismo instante tiene que
    // quedar afuera porque la primera todavia puede tomar lo que le falta de su reserva.
    // S-011 · La memoria disponible NO es la de la maquina.  La prueba leia el MemAvailable real y dejaba 120 MiB de holgura: otra carga que moviera la memoria del host entre esa lectura y los arranques la hacia
    // fallar (medido: 16 corridas de 20 con un proceso que toma y suelta 600 MiB).  El daemon lee el archivo que dice `fleet.meminfo` y aca es uno fijo, con una cifra que ningun host tiene (2^30 MiB): si la guarda
    // leyera la memoria real, la primera no cabria y la prueba lo diria.
    const AV: u64 = 1 << 30;
    let mi = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(mi.path(), format!("MemTotal:       {} kB\nMemAvailable:   {} kB\n", AV * 2 * 1024, AV * 1024)).unwrap();
    let l = Lab::new("t13", &format!("\n[fleet]\nmin_free_mb = {}\nmeminfo = \"{}\"\n", AV - 256 - 120, mi.path().display())).await;
    let r = l.fleet.launch(&admin(), LaunchReq { template: "debian".into(), count: 2, prefix: Some("b".into()), start: true, design: None, dave_policy: None }).await.unwrap();
    let i = r["instances"].as_array().unwrap();
    assert_eq!(i[0]["started"]["ok"], true, "la primera cabe: {r}");
    assert_eq!(i[1]["started"]["ok"], false, "la segunda NO, aunque la RAM libre de ahora no haya cambiado: {r}");
    let m = i[1]["started"]["error"].as_str().unwrap();
    assert!(m.contains("no hay memoria") && m.contains("ya arrancadas"), "dice por que: {m}");
    assert_eq!(l.fleet.inventory().await["totals"]["running"], 1);
    // cuando la primera se apaga, deja de contar y la segunda cabe
    let primera = l.fleet.get("b-01").await.unwrap();
    primera.app.vm.kill().await.unwrap();
    for _ in 0..50 {
        if primera.app.vm.status().await["state"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let segunda = l.fleet.get("b-02").await.unwrap();
    let r = segunda.app.vm.start(false).await;
    l.kill_all().await;
    assert!(r.is_ok(), "con la primera apagada no hay nada pendiente: {r:?}");
}

// ───────────── HTTP: roles, reenvio y guarda ─────────────

fn http(l: &Lab, fp: &str) -> Router {
    futures_block(sothostd::fleet::router(l.fleet.clone())).layer(Extension(Peer { fp: fp.into() }))
}

fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

const FP_V: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const FP_O: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const FP_A: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

fn con_roster(l: &Lab) {
    use std::os::unix::fs::PermissionsExt;
    let t = [("vera", "viewer", FP_V), ("oscar", "operator", FP_O), ("ada", "admin", FP_A)].iter().map(|(n, r, f)| format!("[[user]]\nname = \"{n}\"\nrole = \"{r}\"\nfingerprint = \"{f}\"\n")).collect::<Vec<_>>().join("\n");
    let p = l.dir.path().join("roster.toml");
    std::fs::write(&p, t).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(l.dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

async fn pide(r: &Router, m: &str, p: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(m).uri(p).header("host", ADDR);
    if m != "GET" {
        b = b.header("x-csrf-token", TOKEN).header("content-type", "application/json");
    }
    let req = b.body(body.map(|v| Body::from(v.to_string())).unwrap_or_else(Body::empty)).unwrap();
    let resp = r.clone().oneshot(req).await.unwrap();
    let st = resp.status();
    let bytes = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn los_roles_de_la_flota_y_el_reenvio_a_cada_instancia() {
    let l = Lab::new("t11", "").await;
    con_roster(&l);
    let (v, o, a) = (http(&l, FP_V), http(&l, FP_O), http(&l, FP_A));
    // el lector ve el inventario y las plantillas, no crea
    let (st, inv) = pide(&v, "GET", "/api/v1/fleet", None).await;
    assert_eq!(st, StatusCode::OK, "{inv}");
    assert_eq!(inv["totals"]["instances"], 1);
    let (st, t) = pide(&v, "GET", "/api/v1/fleet/templates", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(t["templates"].as_array().unwrap().iter().any(|x| x["name"] == "debian" && x["error"].is_null()), "{t}");
    assert_eq!(pide(&v, "POST", "/api/v1/fleet/instances", Some(json!({"name": "x", "template": "debian"}))).await.0, StatusCode::FORBIDDEN);
    // el operador crea a partir de una plantilla, y NO puede pedir lo que es de la plantilla
    let (st, r) = pide(&o, "POST", "/api/v1/fleet/instances", Some(json!({"name": "web-01", "template": "debian"}))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    for campo in ["egress", "write", "restrict", "memory_mb", "qemu_bin", "control"] {
        let (st, _) = pide(&o, "POST", "/api/v1/fleet/instances", Some(json!({"name": "web-02", "template": "debian", campo: 1}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{campo}: la API de la flota no acepta campos fuera de name/template/start");
    }
    assert!(!l.state.join("web-02").exists());
    // destruir es del admin
    assert_eq!(pide(&o, "DELETE", "/api/v1/instances/web-01", Some(json!({"confirm": "web-01"}))).await.0, StatusCode::FORBIDDEN);
    // el reenvio: la MISMA ruta de siempre, bajo el nombre de la instancia, con el rol de la operacion de adentro
    let (st, s) = pide(&v, "GET", "/api/v1/instances/web-01/vm", None).await;
    assert_eq!((st, s["name"].as_str(), s["state"].as_str()), (StatusCode::OK, Some("web-01"), Some("stopped")), "{s}");
    let (st, s) = pide(&v, "GET", "/api/v1/vm", None).await;
    assert_eq!((st, s["name"].as_str()), (StatusCode::OK, Some("t11-base")), "las rutas de siempre siguen siendo las de la instancia por defecto");
    assert_eq!(pide(&v, "POST", "/api/v1/instances/web-01/vm/kill", None).await.0, StatusCode::FORBIDDEN, "un lector no mata, tampoco por la ruta de una instancia");
    assert_eq!(pide(&v, "GET", "/api/v1/instances/web-01/audit", None).await.0, StatusCode::FORBIDDEN, "ni lee la auditoria");
    let (st, s) = pide(&o, "POST", "/api/v1/instances/web-01/vm/start", Some(json!({}))).await;
    assert_eq!((st, s["state"].as_str()), (StatusCode::OK, Some("running")), "{s}");
    // y arranco LA de web-01, no la por defecto
    assert_eq!(pide(&v, "GET", "/api/v1/instances/web-01/vm", None).await.1["state"], "running");
    assert_eq!(pide(&v, "GET", "/api/v1/vm", None).await.1["state"], "stopped");
    // la auditoria dice QUIEN y A CUAL
    let (st, au) = pide(&a, "GET", "/api/v1/audit?limit=50&prefix=vm.start", None).await;
    assert_eq!(st, StatusCode::OK);
    let e = au["entries"].as_array().unwrap().iter().find(|e| e["op"] == "vm.start").expect("vm.start");
    assert_eq!((e["actor"].as_str(), e["args"]["instance"].as_str()), (Some("oscar"), Some("web-01")), "{e}");
    // las rutas de adentro CON parametros propios tambien llegan (axum acumulaba los parametros de la entrada y rompia `Path<String>`: el gate en vivo lo encontro)
    let (st, e) = pide(&a, "POST", "/api/v1/instances/web-01/snapshots/x/load", None).await;
    assert_eq!((st, e["error"].as_str()), (StatusCode::NOT_FOUND, Some("snapshot_missing")), "llego al manejador de web-01 (que esta viva y no tiene ese snapshot): {e}");
    let (st, e) = pide(&v, "GET", "/api/v1/instances/web-01/guest/health", None).await;
    assert!(!e.to_string().contains("path arguments"), "{st} {e}");
    assert_eq!(e["error"], "control_disabled", "{e}");
    let (st, e) = pide(&a, "GET", "/api/v1/instances/web-01/config/txn/3", None).await;
    assert!(!e.to_string().contains("path arguments"), "{st} {e}");
    assert_eq!((st, e["message"].as_str()), (StatusCode::BAD_REQUEST, Some("el perfil no habilita [control]")), "el parametro numerico de la ruta de adentro llega al manejador de web-01 (sin canal de control): {e}");
    let (st, e) = pide(&a, "DELETE", "/api/v1/instances/web-01/scenarios/uno", None).await;
    assert!(!e.to_string().contains("path arguments"), "{st} {e}");
    // instancia inexistente, nombres raros y anidamiento: 404
    for p in ["/api/v1/instances/nadie/vm", "/api/v1/instances/Web-01/vm", "/api/v1/instances/auth/vm", "/api/v1/instances/web-01/instances/web-01/vm", "/api/v1/instances/web-01/fleet", "/api/v1/instances/web-01/../vm", "/api/v1/instances//vm"] {
        assert_eq!(pide(&a, "GET", p, None).await.0, StatusCode::NOT_FOUND, "{p}");
    }
    // el admin destruye (parada)
    let _ = pide(&o, "POST", "/api/v1/instances/web-01/vm/kill", None).await;
    for _ in 0..50 {
        if pide(&v, "GET", "/api/v1/instances/web-01/vm", None).await.1["state"] != "running" { break; }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (st, r) = pide(&a, "DELETE", "/api/v1/instances/web-01", Some(json!({"confirm": "web-01"}))).await;
    assert_eq!(st, StatusCode::OK, "{r}");
    assert_eq!(pide(&v, "GET", "/api/v1/instances/web-01", None).await.0, StatusCode::NOT_FOUND);
    l.kill_all().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn la_guarda_se_aplica_una_sola_vez_aunque_la_peticion_pase_por_una_instancia() {
    let l = Lab::new("t12", "").await;
    con_roster(&l);
    l.fleet.create(&admin(), crear("uno", "debian")).await.unwrap();
    let o = http(&l, FP_O);
    // 20 de rafaga: si la guarda corriera dos veces (en la entrada y en la instancia) la rafaga seria de 10.
    // La cubeta repone 2 por segundo con el reloj de verdad: en una maquina lenta entran las repuestas mientras duro la vuelta, y ni una mas (S-030).
    let (mut ok, t0) = (0, std::time::Instant::now());
    for _ in 0..25 {
        let (st, _) = pide(&o, "POST", "/api/v1/instances/uno/vm/pause", None).await;
        if st == StatusCode::CONFLICT { ok += 1; }
    }
    let repuestas = (t0.elapsed().as_secs_f64() * 2.0).ceil() as i32;
    assert!((20..=20 + repuestas).contains(&ok), "una ficha por peticion, no dos: pasaron {ok} con {repuestas} repuestas");
}

#[test]
fn las_plantillas_que_se_entregan_son_validas_y_no_piden_privilegios_de_mas() {
    let base = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("../templates");
    let ts = sothostd::fleet::load_templates(&[base.clone()]);
    let nombres: Vec<&str> = ts.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(nombres, vec!["decoy-alpine", "decoy-debian", "decoy-fedora", "sensor-aislado"]);
    for t in &ts {
        assert!(t.error.is_none(), "{}: {:?}", t.name, t.error);
        let txt = sothostd::fleet::materialize(&t.base_dir, &t.table, "probe", "da:3f:8b:01:02:03", &[18100]).unwrap();
        let p = Profile::parse(&txt).unwrap();
        assert_eq!(p.vm.memory_mb, 4096, "{}: un invitado no arranca con menos", t.name);
        assert_eq!(p.net.egress.as_deref(), Some("off"), "{}: ninguna plantilla entregada deja salir trafico real", t.name);
        assert!(p.net.forward.iter().all(|f| f.host_addr == "127.0.0.1"), "{}: el SSH senuelo solo en loopback", t.name);
        assert!(p.boot.kernel.starts_with('/') && p.disk.image.contains("sotfs.img"));
    }
    let por: std::collections::BTreeMap<&str, &sothostd::fleet::Template> = ts.iter().map(|t| (t.name.as_str(), t)).collect();
    assert_eq!((por["decoy-alpine"].persona, por["decoy-debian"].persona, por["decoy-fedora"].persona, por["sensor-aislado"].persona), (Some(0), Some(1), Some(2), None));
    let aislado = Profile::parse(&sothostd::fleet::materialize(&por["sensor-aislado"].base_dir, &por["sensor-aislado"].table, "p", "da:3f:8b:00:00:09", &[18100]).unwrap()).unwrap();
    assert!(aislado.net.restrict && !aislado.control.write, "el sensor aislado no ve el host y no se puede reconfigurar");
    // el perfil de laboratorio acepta su seccion [fleet] y apunta a estas plantillas
    let lab = Profile::load(&base.join("../profiles/lab.toml")).unwrap();
    assert_eq!(lab.fleet.templates.as_deref(), Some("../templates"));
    assert_eq!(lab.resolve("../templates").canonicalize().unwrap(), base.canonicalize().unwrap());
}

/// EL DISEÑADOR · una persona guardada en el almacen se lanza con la instancia: sus archivos quedan en la carpeta DE la instancia, el perfil
/// lleva `[deception]`, QEMU recibe los tres `-fw_cfg`, un clon se lleva su copia y una persona invalida no crea nada.
#[tokio::test]
async fn lanzar_con_una_persona_diseñada_la_lleva_por_fw_cfg() {
    use sothostd::designer::{example, validate, Store};
    let l = Lab::new("ds", "").await;
    let m = example();
    assert!(validate(&m).is_empty());
    Store::new(&l.state).put(&m).unwrap();
    let r = l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 1, prefix: Some("fin".into()), start: false, design: Some(m.name.clone()), dave_policy: None }).await.unwrap();
    assert_eq!(r["design"], m.name);
    let d = l.state.join("fin");
    let p = Profile::load(&d.join("profile.toml")).unwrap();
    assert_eq!(p.deception.design.as_deref(), Some(m.name.as_str()));
    assert_eq!(p.deception.dave_policy, Some(0xF5), "la mascara de la persona");
    let toml = std::fs::read_to_string(d.join("persona.toml")).unwrap();
    assert!(toml.contains("hostname = \"fin-ws-07\"") && toml.contains("distro = \"debian\""));
    let blob = std::fs::read(d.join("decoys.bin")).unwrap();
    assert!(blob.starts_with(b"SDCY1\n") && blob.len() > 100);
    let e = l.fleet.get("fin").await.unwrap();
    let args = p.qemu_args(&e.app.vm.paths, 1).unwrap().join(" ");
    for k in ["name=opt/sotos/persona,file=", "name=opt/sotos/decoys,file=", "name=opt/sotos/dave_policy,string=0xf5"] {
        assert!(args.contains(k), "falta {k} en {args}");
    }
    // la mascara pedida gana; una excluyente se rechaza sin crear nada
    l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 1, prefix: Some("fin2".into()), start: false, design: Some(m.name.clone()), dave_policy: Some(0x0A) }).await.unwrap();
    assert_eq!(Profile::load(&l.state.join("fin2/profile.toml")).unwrap().deception.dave_policy, Some(0x0A));
    assert!(matches!(l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 1, prefix: Some("mala".into()), start: false, design: None, dave_policy: Some(0x03) }).await, Err(FleetError::Invalid(_))));
    assert!(!l.state.join("mala").exists());
    // una persona que no existe, o que ya no valida, no crea nada
    assert!(matches!(l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 1, prefix: Some("nada".into()), start: false, design: Some("no-existe".into()), dave_policy: None }).await, Err(FleetError::NotFound(_))));
    let mut rota = m.clone();
    rota.name = "rota".into();
    rota.hostname = "UN-NOMBRE-INVALIDO".into();
    Store::new(&l.state).put(&rota).unwrap();
    assert!(matches!(l.fleet.launch(&operador(), LaunchReq { template: "debian".into(), count: 1, prefix: Some("rota".into()), start: false, design: Some("rota".into()), dave_policy: None }).await, Err(FleetError::Invalid(_))));
    assert!(!l.state.join("rota").exists());
    l.kill_all().await;
}
