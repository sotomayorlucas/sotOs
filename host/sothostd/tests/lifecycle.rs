//! Ciclo de vida de la VM contra un QEMU de mentira (tests/fake_qemu.py) que abre los sockets de verdad y habla QMP.
//! Cubre lo que `cargo test --lib` no puede: procesos reales, sockets reales, readopcion, el overlay y los plazos.
//! Lo que NO cubre es QEMU de verdad: eso es `tools/sothostd-gate.sh`.

use serde_json::Value;
use sothostd::audit::{self, Audit};
use sothostd::config::Profile;
use sothostd::vm::{Vm, VmError};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn fake() -> PathBuf {
    let p = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into())).join("tests/fake_qemu.py");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

struct Lab {
    dir: tempfile::TempDir,
    name: String,
}

impl Lab {
    fn new(name: &str) -> Lab {
        assert!(std::process::Command::new("qemu-img").arg("--version").output().is_ok(), "falta qemu-img: lo necesita el overlay");
        let dir = tempfile::tempdir().unwrap();
        for f in ["kernel", "initrd"] {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }
        std::fs::write(dir.path().join("golden.img"), vec![0u8; 1 << 20]).unwrap();
        Lab { dir, name: name.into() }
    }

    fn profile_text(&self, qemu: &str) -> String {
        format!(
            "[vm]\nname = \"{}\"\nmemory_mb = 256\nqemu_bin = \"{}\"\n[boot]\nkernel = \"kernel\"\ninitrd = \"initrd\"\n[disk]\nimage = \"golden.img\"\n",
            self.name, qemu
        )
    }

    fn vm_with(&self, qemu: &str, audit_name: &str) -> Arc<Vm> {
        let mut p = Profile::parse(&self.profile_text(qemu)).unwrap();
        p.base_dir = self.dir.path().to_path_buf();
        let audit = Arc::new(Audit::open(&self.dir.path().join(audit_name)).unwrap());
        // el directorio de estado cuelga del temporal: socket paths cortos
        Vm::new(p, &self.dir.path().join("st"), audit).unwrap()
    }

    fn vm(&self) -> Arc<Vm> {
        self.vm_with(fake().to_str().unwrap(), "audit.log")
    }
}

async fn state(vm: &Vm) -> String {
    vm.status().await["state"].as_str().unwrap().to_string()
}

async fn wait_state(vm: &Vm, want: &str) {
    for _ in 0..100 {
        if state(vm).await == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("el estado nunca llego a {want:?}, esta en {:?}", state(vm).await);
}

fn console_text(vm: &Vm) -> String {
    let (snap, _) = vm.console.snapshot_and_subscribe();
    String::from_utf8_lossy(&snap).into_owned()
}

#[tokio::test]
async fn ciclo_de_vida_completo() {
    let lab = Lab::new("lab-ciclo");
    let vm = lab.vm();
    assert_eq!(state(&vm).await, "stopped");

    let st = vm.start(false).await.unwrap();
    assert_eq!(st["state"], "running");
    assert_eq!(st["boot"], 1);
    assert!(st["pid"].as_u64().unwrap() > 1);

    // la consola se conecto y trae lo que el invitado imprimio
    for _ in 0..50 {
        if console_text(&vm).contains("Contrasena") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(console_text(&vm).contains("Ingreso del operador"), "{:?}", console_text(&vm));

    assert_eq!(vm.pause().await.unwrap()["state"], "paused");
    assert_eq!(vm.resume().await.unwrap()["state"], "running");
    vm.reset().await.unwrap();

    // una segunda orden de arranque con la VM viva se rechaza
    assert!(matches!(vm.start(false).await, Err(VmError::AlreadyRunning)));

    vm.snapshot_save("antes").await.unwrap();
    assert!(matches!(vm.snapshot_save("antes").await, Err(VmError::SnapshotExists(_))));
    vm.snapshot_save("despues").await.unwrap();
    let l = vm.snapshots().await.unwrap();
    let tags: Vec<&str> = l.as_array().unwrap().iter().map(|s| s["tag"].as_str().unwrap()).collect();
    assert_eq!(tags, ["antes", "despues"]);
    assert!(l[0]["vm_state_bytes"].as_u64().unwrap() > 0);

    vm.snapshot_load("antes").await.unwrap();
    assert!(console_text(&vm).contains("restaurado"), "la consola avisa que el invitado volvio atras");
    assert!(matches!(vm.snapshot_load("no-existe").await, Err(VmError::SnapshotMissing(_))));
    vm.snapshot_delete("despues").await.unwrap();
    assert_eq!(vm.snapshots().await.unwrap().as_array().unwrap().len(), 1);
    assert!(matches!(vm.snapshot_save("mal tag").await, Err(VmError::Invalid(_))));
    assert!(matches!(vm.snapshot_save("-rf").await, Err(VmError::Invalid(_))));

    let r = vm.poweroff(Duration::from_secs(5)).await.unwrap();
    assert_eq!(r["stopped"], true);
    wait_state(&vm, "stopped").await;
    let st = vm.status().await;
    assert_eq!(st["last_exit"]["requested"], true, "lo pidio el operador");
    assert_eq!(st["last_exit"]["code"], 0);

    // operaciones sobre una VM apagada
    assert!(matches!(vm.pause().await, Err(VmError::NotRunning)));
    assert!(matches!(vm.snapshot_save("x").await, Err(VmError::NotRunning)));
    // los snapshots se listan igual (qemu-img) aunque la VM no corra
    let _ = vm.snapshots().await.unwrap();

    // y se puede volver a arrancar: arranque #2
    let st = vm.start(false).await.unwrap();
    assert_eq!(st["boot"], 2);
    assert!(!console_text(&vm).contains("Contrasena: ***"), "la consola del arranque anterior se limpio");
    vm.kill().await.unwrap();
    wait_state(&vm, "stopped").await;
}

#[tokio::test]
async fn todo_queda_en_la_auditoria_y_la_cadena_es_valida() {
    let lab = Lab::new("lab-audit");
    let vm = lab.vm();
    vm.start(false).await.unwrap();
    vm.pause().await.unwrap();
    let _ = vm.snapshot_save("mal tag").await; // rechazada: tambien se audita
    vm.kill().await.unwrap();
    wait_state(&vm, "stopped").await;
    tokio::time::sleep(Duration::from_millis(200)).await; // la entrada `vm.exited` la escribe el vigilante

    let (n, _) = audit::verify(&lab.dir.path().join("audit.log")).expect("la cadena tiene que verificar");
    let t = std::fs::read_to_string(lab.dir.path().join("audit.log")).unwrap();
    for op in ["vm.start", "vm.pause", "snapshot.save", "vm.kill", "vm.exited"] {
        assert!(t.contains(&format!("\"op\":\"{op}\"")), "falta {op} en la auditoria ({n} entradas)\n{t}");
    }
    let rechazada = t.lines().find(|l| l.contains("snapshot.save")).unwrap();
    assert!(rechazada.contains("\"ok\":false"), "una operacion rechazada se registra como fallida");
}

#[tokio::test]
async fn una_vm_que_muere_sola_es_un_crash_y_no_una_parada() {
    let lab = Lab::new("lab-crash");
    let vm = lab.vm();
    let st = vm.start(false).await.unwrap();
    let pid = st["pid"].as_u64().unwrap() as i32;
    // SAFETY: SIGKILL a un hijo que lanzamos nosotros
    unsafe { libc_kill(pid) };
    wait_state(&vm, "crashed").await;
    let st = vm.status().await;
    assert_eq!(st["last_exit"]["requested"], false, "no lo pidio el operador");
    // un crash no impide arrancar de nuevo
    assert_eq!(vm.start(false).await.unwrap()["state"], "running");
    vm.kill().await.unwrap();
}

unsafe fn libc_kill(pid: i32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    kill(pid, 9);
}

#[tokio::test]
async fn el_daemon_puede_morir_y_volver_sin_que_la_vm_lo_note() {
    // R7: una falla del plano de gestion no puede cambiar lo que ve el atacante.
    let lab = Lab::new("lab-adopt");
    let a = lab.vm_with(fake().to_str().unwrap(), "audit-a.log");
    let pid = a.start(false).await.unwrap()["pid"].as_u64().unwrap();

    // «El daemon reinicia»: otro Vm sobre el MISMO estado, con su propia auditoria (el viejo ya no existe)
    let b = lab.vm_with(fake().to_str().unwrap(), "audit-b.log");
    assert_eq!(state(&b).await, "stopped", "antes de adoptar no sabe nada");
    assert!(b.adopt().await, "tiene que readoptar la VM que sigue viva");
    let st = b.status().await;
    assert_eq!(st["state"], "running");
    assert_eq!(st["adopted"], true);
    assert_eq!(st["pid"].as_u64().unwrap(), pid, "es LA MISMA VM, no una nueva");
    b.pause().await.unwrap();
    assert_eq!(state(&b).await, "paused");
    b.resume().await.unwrap();
    b.kill().await.unwrap();
    wait_state(&b, "stopped").await;
}

#[tokio::test]
async fn sin_vm_viva_no_hay_nada_que_adoptar() {
    let lab = Lab::new("lab-vacio");
    let vm = lab.vm();
    assert!(!vm.adopt().await);
    // un pidfile viejo que apunta a un proceso ajeno (aca: este mismo test) NO se adopta
    std::fs::create_dir_all(&vm.paths.dir).unwrap();
    std::fs::write(&vm.paths.pidfile, std::process::id().to_string()).unwrap();
    assert!(!vm.adopt().await, "un pid vivo que no es nuestro QEMU no se adopta (ni se mata)");
}

#[tokio::test]
async fn si_la_imagen_dorada_cambia_se_niega_a_arrancar_sobre_un_overlay_viejo() {
    let lab = Lab::new("lab-dorada");
    let vm = lab.vm();
    vm.start(false).await.unwrap();
    vm.kill().await.unwrap();
    wait_state(&vm, "stopped").await;

    // un build o un gate reescribe la imagen dorada
    std::fs::write(lab.dir.path().join("golden.img"), vec![1u8; 2 << 20]).unwrap();
    match vm.start(false).await {
        Err(VmError::Invalid(m)) => assert!(m.contains("CAMBIO") && m.contains("fresh"), "{m}"),
        otro => panic!("debia negarse: {:?}", otro.map(|_| ())),
    }
    // con fresh=true se recrea y arranca
    assert_eq!(vm.start(true).await.unwrap()["state"], "running");
    vm.kill().await.unwrap();
}

#[tokio::test]
async fn un_qemu_que_sale_al_instante_da_un_error_claro_y_no_cuelga() {
    let lab = Lab::new("lab-falla");
    let vm = lab.vm_with("/bin/false", "audit.log");
    let t0 = std::time::Instant::now();
    match vm.start(false).await {
        Err(VmError::Failed(m)) => assert!(m.contains("antes de abrir QMP"), "{m}"),
        otro => panic!("{:?}", otro.map(|_| ())),
    }
    assert!(t0.elapsed() < Duration::from_secs(10), "no espera el plazo de 20 s de QMP si el proceso ya murio");
    assert_ne!(state(&vm).await, "running");
}

#[tokio::test]
async fn un_binario_inexistente_se_informa() {
    let lab = Lab::new("lab-nobin");
    let vm = lab.vm_with("/no/existe/qemu", "audit.log");
    assert!(matches!(vm.start(false).await, Err(VmError::Failed(m)) if m.contains("no se pudo lanzar")));
}

#[tokio::test]
async fn faltan_archivos_se_dice_cual() {
    let lab = Lab::new("lab-falta");
    std::fs::remove_file(lab.dir.path().join("kernel")).unwrap();
    let vm = lab.vm();
    match vm.start(false).await {
        Err(VmError::Invalid(m)) => assert!(m.contains("boot.kernel") && m.contains("just build"), "{m}"),
        otro => panic!("{:?}", otro.map(|_| ())),
    }
}

#[tokio::test]
async fn el_apagado_que_el_invitado_ignora_no_se_fuerza_y_matar_funciona_mientras_tanto() {
    // `deaf` en el nombre: el QEMU de mentira ignora system_powerdown, como un invitado que no atiende el boton
    let lab = Lab::new("lab-deaf");
    let vm = lab.vm();
    vm.start(false).await.unwrap();

    let vm2 = vm.clone();
    let apagando = tokio::spawn(async move { vm2.poweroff(Duration::from_secs(4)).await });
    tokio::time::sleep(Duration::from_millis(500)).await;

    // mientras el apagado espera, las demas operaciones ven «ocupado»...
    assert!(matches!(vm.pause().await, Err(VmError::Busy)));
    // ...pero el FRENO DE EMERGENCIA no espera a nadie
    vm.kill().await.unwrap();
    wait_state(&vm, "stopped").await;
    let _ = apagando.await.unwrap();
}

#[tokio::test]
async fn un_apagado_sin_respuesta_informa_que_no_paro() {
    let lab = Lab::new("lab-deaf2");
    let vm = lab.vm();
    vm.start(false).await.unwrap();
    let r = vm.poweroff(Duration::from_secs(1)).await.unwrap();
    assert_eq!(r["stopped"], false);
    assert!(r["note"].as_str().unwrap().contains("kill"));
    assert_eq!(state(&vm).await, "running", "no se fuerza");
    // y, como no paro, NO queda marcado como «pedido»: un crash posterior no se disfrazaria de apagado
    let pid = vm.status().await["pid"].as_u64().unwrap() as i32;
    unsafe { libc_kill(pid) };
    wait_state(&vm, "crashed").await;
}

#[tokio::test]
async fn el_directorio_de_la_instancia_es_privado() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new("lab-perm");
    let vm = lab.vm();
    vm.start(false).await.unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&vm.paths.dir), 0o700, "ahi viven los sockets de QMP y de la consola");
    assert_eq!(mode(&vm.paths.dir.parent().unwrap().to_path_buf()), 0o700);
    assert_eq!(mode(&vm.paths.qemu_log), 0o600);
    vm.kill().await.unwrap();
}

#[tokio::test]
async fn los_eventos_de_estado_y_de_operaciones_llegan_a_los_suscriptores() {
    let lab = Lab::new("lab-eventos");
    let vm = lab.vm();
    let mut rx = vm.subscribe();
    vm.start(false).await.unwrap();
    vm.pause().await.unwrap();
    let mut vistos: Vec<String> = vec![];
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
            Ok(Ok(v)) => vistos.push(format!("{}:{}", v["type"].as_str().unwrap_or("?"), v["op"].as_str().or(v["event"].as_str()).or(v["state"].as_str()).unwrap_or(""))),
            _ => break,
        }
    }
    for esperado in ["state:running", "op:vm.start", "op:vm.pause", "qmp:STOP"] {
        assert!(vistos.iter().any(|x| x == esperado), "falta {esperado}: {vistos:?}");
    }
    vm.kill().await.unwrap();
    let _: Value = vm.status().await;
}

/// Cada snapshot guarda la RAM de la VM: sin tope, un operador llena el disco del host (revision independiente).
#[tokio::test]
async fn los_snapshots_tienen_tope() {
    let lab = Lab::new("lab-snapcap");
    let vm = lab.vm();
    vm.start(false).await.unwrap();
    for i in 0..sothostd::vm::MAX_SNAPSHOTS {
        vm.snapshot_save(&format!("s{i}")).await.unwrap_or_else(|e| panic!("snapshot {i}: {e}"));
    }
    match vm.snapshot_save("uno-de-mas").await {
        Err(VmError::Invalid(m)) => assert!(m.contains("tope"), "{m}"),
        otro => panic!("{otro:?}"),
    }
    vm.snapshot_delete("s0").await.unwrap();
    vm.snapshot_save("uno-de-mas").await.expect("al borrar uno hay lugar");
    vm.kill().await.unwrap();
}
