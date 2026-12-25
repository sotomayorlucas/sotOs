#!/usr/bin/env python3
"""Mutantes de sothostd: cada uno ROMPE una defensa a proposito y las pruebas (cargo test) tienen que fallar.  Un mutante que sobrevive es una defensa que ninguna prueba mira.

  * `--set auth` (por omision, Fase 7): la autenticacion y los roles (la matriz de roles, el listener TLS real);
  * `--set fleet` (Fase 8): la flota -- puertos y MAC unicos, destruir / clonar, el tope de instancias y de memoria, las rutas por instancia y su rol;
  * `--set all`: las dos.

    tools/sothostd-auth-mutants.py [--set auth|fleet|all] [--only NOMBRE ...] [--keep]

Trabaja sobre una COPIA del crate (la original no se toca) y comparte un target dir temporal para no recompilar las dependencias en cada mutante.  Solo host; ~5-8 min.
"""
import argparse, os, pathlib, shutil, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATE = ROOT / "host" / "sothostd"

# (nombre, archivo, texto original (debe aparecer UNA vez), reemplazo, que defensa rompe)
AUTH_MUTANTS = [
    ("rol-sin-chequeo", "src/api.rs", "    if ident.role < need {\n        audit_denial(app, &ident.name, \"auth.denied\"", "    if false && ident.role < need {\n        audit_denial(app, &ident.name, \"auth.denied\"", "la autorizacion por rol de cada ruta"),
    ("desconocido-es-lector", "src/auth.rs", "Ok(parse_roster(&text)?.get(fp).cloned())", "Ok(Some(parse_roster(&text)?.get(fp).cloned().unwrap_or(Ident { name: \"x\".into(), role: Role::Viewer })))", "que un certificado valido pero fuera del roster NO entra"),
    ("sin-csrf", "src/api.rs", "if !constant_time_eq(tok.as_bytes(), app.csrf.as_bytes()) {", "if false && !constant_time_eq(tok.as_bytes(), app.csrf.as_bytes()) {", "el token anti-CSRF en las escrituras"),
    ("sin-limite-de-tasa", "src/api.rs", "if let Err(wait) = app.auth.writes.check(&ident.name) {", "if let Err(wait) = Ok::<(), Duration>(()) {", "el limite de tasa de escrituras"),
    ("ruta-desconocida-abierta", "src/rbac.rs", "            _ => return None,\n        },\n        _ => return None,", "            _ => \"ui\",\n        },\n        _ => \"ui\",", "negar por omision lo que la tabla no lista"),
    ("sin-peer-es-admin", "src/api.rs", "let Some(peer) = req.extensions().get::<Peer>().cloned() else {", "let Some(peer) = Some(req.extensions().get::<Peer>().cloned().unwrap_or(Peer { fp: \"sha256:3333333333333333333333333333333333333333333333333333333333333333\".into() })) else {", "que sin identidad TLS no hay peticion"),
    ("fresh-sin-admin", "src/api.rs", "if r.fresh && who.role < rbac::required_for_start(true) {", "if false && r.fresh && who.role < rbac::required_for_start(true) {", "vm.start{fresh} (borra el disco) es de admin"),
    ("egreso-sin-rol", "src/cfgtx.rs", "        require(who, required_role(&changes))?;\n        let digest = digest_of(&changes);", "        let _ = require(who, required_role(&changes));\n        let digest = digest_of(&changes);", "el egreso solo lo cambia un admin"),
    ("revert-sin-rol", "src/cfgtx.rs", "        require(who, need)?;", "        let _ = require(who, need);", "revertir exige el rol de lo que se deshace"),
    ("auditoria-sin-actor", "src/api.rs", "let fut = ACTOR.scope(ident.name.clone(), async move { next.run(req).await });", "let fut = async move { next.run(req).await };", "que cada entrada de auditoria diga QUIEN fue"),
    ("consola-teclado-para-todos", "src/api.rs", "                    if !can_type { continue; }", "", "el teclado de la consola solo para admin"),
    ("ws-consola-sin-revalidar", "src/api.rs", "                if r.map(|r| r >= rbac::catalog_role(\"console.view\")) != Some(true) { break; }", "                if false { break; }", "cerrar la consola de una identidad revocada"),
    ("ws-eventos-sin-revalidar", "src/api.rs", "                if role_now(&app, &peer).map(|r| r >= rbac::catalog_role(\"events.stream\")) != Some(true) { break; }\n                None", "                None", "cerrar el WebSocket de eventos de una identidad revocada"),
    ("ws-telemetria-sin-revalidar", "src/api.rs", "            _ = recheck.tick() => {\n                if role_now(&app, &peer).map(|r| r >= rbac::catalog_role(\"events.stream\")) != Some(true) { break; }\n            }", "            _ = recheck.tick() => {}", "cerrar el WebSocket de telemetria de una identidad revocada"),
    ("tls12-permitido", "src/auth.rs", ".with_protocol_versions(&[&rustls::version::TLS13])", ".with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])", "TLS 1.3 solamente"),
    ("clave-legible-permitida", "src/auth.rs", "    check_private(&p.key)?;\n    let provider", "    let provider", "negarse a arrancar con la clave privada legible por otros"),
    ("origen-http", "src/api.rs", "hosts.iter().map(|h| format!(\"https://{h}\")).collect()", "hosts.iter().map(|h| format!(\"http://{h}\")).collect()", "que el origen del panel es https"),
    ("auditoria-de-rechazos-sin-tope", "src/api.rs", "    if app.auth.deny_audit.check(who).is_ok() {", "    if true {", "el tope de la auditoria de rechazos"),
    ("roster-roto-abre", "src/auth.rs", "Ok(parse_roster(&text)?.get(fp).cloned())", "Ok(match parse_roster(&text) { Ok(m) => m.get(fp).cloned(), Err(_) => Some(Ident { name: \"x\".into(), role: Role::Admin }) })", "que un roster roto niega a todos (falla cerrado)"),
    ("catalogo-distinto-del-doc", "src/rbac.rs", '("audit.read", Role::Admin),', '("audit.read", Role::Viewer),', "que el catalogo del codigo es el del documento"),
    ("operador-borra-snapshots", "src/rbac.rs", '("vm.snapshot.delete", Role::Admin),', '("vm.snapshot.delete", Role::Operator),', "lo destructivo no es del operador (y el documento lo dice)"),
    # ── las correcciones que salieron del pentest independiente (§12.6): cada una tiene su mutante ──
    ("operaciones-cancelables", "src/api.rs", "if mutating { run_detached(fut).await } else { fut.await }", "fut.await", "que una escritura no se cancele si el cliente corta (queda en la auditoria)"),
    ("sin-evicion-de-apretones", "src/auth.rs", "        while q.len() >= cap {\n            if let Some", "        while false && q.len() >= cap {\n            if let Some", "que un apreton nuevo expulse al mas viejo (quien deja conexiones colgadas no bloquea a todos)"),
    ("sin-plazo-de-primer-byte", "src/auth.rs", "pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(2);", "pub const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(120);", "el plazo del primer byte de una conexion TLS"),
    ("sin-tope-de-conexiones-por-identidad", "src/auth.rs", "g.0 >= self.total || g.1.get(key).copied().unwrap_or(0) >= self.per_id", "g.0 >= self.total", "que un lector no agote las conexiones de los demas"),
    ("sin-tope-de-websockets-por-identidad", "src/api.rs", "by.get(who).copied().unwrap_or(0) >= MAX_WS_PER_ID || app.ws_open", "app.ws_open", "que un lector no agote los WebSockets de los demas"),
    ("consola-sin-auditoria", "src/api.rs", '                                let _ = app.vm.audit.append(&name, "console.input", json!({"phase": "begin"}), true, "empezo a teclear en la consola de operador");', "", "que el teclado de la consola de operador deje constancia"),
    ("escenario-con-egreso-de-operador", "src/cfgtx.rs", "        require(who, required_role(&parsed))?;\n        if p.exists() {", "        if p.exists() {", "que un escenario no lleve mas de lo que su autor podia cambiar"),
    ("escenario-pisable-por-menor-rol", "src/cfgtx.rs", "            if who.role < owner {", "            if false && who.role < owner {", "que quien tiene menos rol no pise el escenario de quien tiene mas"),
    ("confirmacion-sin-huella", "src/cfgtx.rs", "            if *d != digest {", "            if false && *d != digest {", "que el «¿seguro?» confirme lo que se previsualizo y no lo que haya despues"),
    ("roster-escribible-por-otros", "src/auth.rs", "    pub fn lookup(&self, fp: &str) -> Result<Option<Ident>, AuthError> {\n        self.check_perms()?;", "    pub fn lookup(&self, fp: &str) -> Result<Option<Ident>, AuthError> {", "negarse a un roster que otro usuario del host puede escribir"),
    ("nombre-reservado-permitido", "src/auth.rs", 'pub const RESERVED_NAMES: [&str; 2] = ["local", "unknown"];', 'pub const RESERVED_NAMES: [&str; 2] = ["", ""];', "que nadie se llame `local` o `unknown` (los actores del propio daemon)"),
    ("snapshots-sin-tope", "src/vm.rs", "if existing.as_array().map(|a| a.len()).unwrap_or(0) >= MAX_SNAPSHOTS {", "if false && existing.as_array().map(|a| a.len()).unwrap_or(0) >= MAX_SNAPSHOTS {", "el tope de snapshots (cada uno guarda la RAM de la VM)"),
    ("empalme-de-telemetria-sin-verificar", "src/telemetry/ingest.rs", "    if !splice_is_exact(text, o) {", "    if false && !splice_is_exact(text, o) {", "que el sello del host caiga dentro de `unmapped`"),
    ("auditoria-con-path-entero", "src/api.rs", '"path": clip(req.uri().path(), 128)}', '"path": req.uri().path()}', "recortar lo que viene de afuera antes de dejarlo en la auditoria"),
    ("control-sin-cambio", "src/auth.rs", "Ok(parse_roster(&text)?.get(fp).cloned())", "Ok(parse_roster(&text)?.get(fp).cloned() )", "(control: este mutante no cambia nada y DEBE sobrevivir)"),
]


# ── Fase 8 · la flota ──
FLEET_MUTANTS = [
    ("flota-puertos-compartidos", "src/fleet.rs", "            if used.contains(&p) || out.contains(&p) {", "            if out.contains(&p) {", "que dos instancias no compartan un puerto del host"),
    ("flota-puerto-sin-sondear", "src/fleet.rs", '            if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {', "            if true {", "que el puerto elegido este libre de verdad en el host (otra cosa puede escuchar ahi)"),
    ("flota-mac-repetida", "src/fleet.rs", "            if !used.contains(&mac) {\n                return mac;", "            if true {\n                return mac;", "que dos instancias no tengan la misma MAC (si colisiona el hash, se corre)"),
    ("flota-nombre-ocupado", "src/fleet.rs", "        if self.entries.read().await.contains_key(name) || self.dir_of(name).exists() {", "        if false {", "que crear no pise una instancia (ni un directorio) que ya existe"),
    ("flota-nombre-reservado", "src/rbac.rs", "        && !crate::config::RESERVED_INSTANCE_NAMES.contains(&n)\n}", "}", "que una instancia no pueda llamarse como una ruta (auth, fleet, export...)"),
    ("flota-sin-tope-de-instancias", "src/fleet.rs", "        if self.capacity_left().await < names.len() {", "        if false && self.capacity_left().await < names.len() {", "el tope de instancias (fleet.max_instances)"),
    ("flota-lanzar-parcial", "src/fleet.rs", "        for n in &names {\n            self.check_new_name(n).await?;\n        }\n", "", "que lanzar N sea todo o nada: se validan TODOS los nombres antes de crear el primero"),
    ("flota-destruir-sin-confirmar", "src/fleet.rs", "        if req.confirm != name {", "        if false && req.confirm != name {", "que destruir pida repetir el nombre"),
    ("flota-destruir-viva", "src/fleet.rs", '        let st = e.app.vm.status().await;\n        if !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {\n            return Err(FleetError::Conflict(format!("{name:?} esta', '        let st = e.app.vm.status().await;\n        if false && !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {\n            return Err(FleetError::Conflict(format!("{name:?} esta', "que no se destruya una instancia VIVA"),
    ("flota-destruir-la-por-defecto", "src/fleet.rs", "        if name == self.default {", "        if false && name == self.default {", "que la instancia por defecto (la del perfil) no se destruya desde la API"),
    ("flota-destruir-cualquier-directorio", "src/fleet.rs", '        if !dir.join("fleet.json").is_file() || !dir.join("profile.toml").is_file() || dir.file_name().and_then(|n| n.to_str()) != Some(name) {', "        if false {", "que solo se borre un directorio con la marca de la flota"),
    ("flota-clonar-viva", "src/fleet.rs", '        if !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {\n            return Err(FleetError::Conflict(format!("{src:?} esta', '        if false && !matches!(st["state"].as_str(), Some("stopped" | "crashed")) {\n            return Err(FleetError::Conflict(format!("{src:?} esta', "que no se clone una instancia VIVA (el overlay tiene que estar quieto)"),
    ("flota-clon-sin-restaurar", "src/fleet.rs", 'meta["pending_restore"] = tag.clone().map(Value::from).unwrap_or(Value::Null);', 'meta["pending_restore"] = Value::Null;', "que el clon restaure el snapshot pedido en su primer arranque"),
    ("flota-clon-hereda-arranques", "src/fleet.rs", '                    meta["boots"] = json!(0);\n', "", "que el contador de arranques del clon empiece de cero"),
    ("flota-memoria-sin-guarda", "src/vm.rs", "                if !fits_in_host(u64::from(p.vm.memory_mb), p.fleet.reserve_pct, p.fleet.min_free_mb, pending, av) {", "                if false && !fits_in_host(u64::from(p.vm.memory_mb), p.fleet.reserve_pct, p.fleet.min_free_mb, pending, av) {", "negarse a arrancar una VM que no cabe en la RAM del host"),
    ("flota-memoria-pendiente-ignorada", "src/vm.rs", "                let pending = pending_for(&self.paths.dir);", "                let pending = 0u64;", "descontar lo que las VM ya arrancadas todavia no ocuparon (tres lanzadas de una vez pasaban las tres)"),
    ("flota-libro-sin-registrar", "src/vm.rs", "        ledger_register(&self.paths.dir, &p.vm.name, pid, reserve_mb);\n        drop(gate);", "        let _ = reserve_mb;\n        drop(gate);", "que la VM recien lanzada quede en el libro de memoria prometida"),
    ("flota-pendiente-sin-ocupado", "src/vm.rs", "acc.saturating_add(reserve.saturating_sub(*used))", "acc.saturating_add(*reserve)", "que lo que una VM ya ocupo deje de contar como pendiente (ya esta restado del MemAvailable)"),
    ("flota-memoria-sin-margen", "src/vm.rs", ".saturating_add(min_free_mb)", ".saturating_add(0)", "dejar el margen libre del host (fleet.min_free_mb)"),
    ("flota-memoria-archivo-ignorado", "src/vm.rs", "        match host_available_mb(Path::new(&p.fleet.meminfo)) {", '        match host_available_mb(Path::new("/proc/meminfo")) {', "leer la memoria disponible de donde dice fleet.meminfo (S-011: la prueba de la guarda pone un archivo fijo y no depende de la memoria real)"),
    ("flota-meminfo-sin-inyectar", "src/fleet.rs", '        fl.insert("meminfo".into(), toml::Value::String(self.cfg.meminfo.clone()));\n', "", "que cada instancia lea la memoria disponible de donde la lee el daemon"),
    ("flota-auditoria-sin-instancia", "src/vm.rs", 'o.entry("instance").or_insert_with(|| json!(self.profile.vm.name));', 'o.entry("instance").or_insert_with(|| json!(null));', "que cada entrada de la auditoria compartida diga de CUAL instancia es"),
    ("flota-persona-de-plantilla-perdida", "src/fleet.rs", "                    spawn_persona(e.clone(), p, who.clone(), self.audit.clone(), self.cfg.persona_wait_s);", "", "que la persona de la plantilla llegue al invitado cuando esta listo"),
    ("flota-egreso-real-con-restrict", "src/config.rs", '            if self.net.restrict && e == "on" {', '            if false && self.net.restrict && e == "on" {', "que un sensor aislado (restrict) no pueda declarar egreso real"),
    ("flota-ruta-de-instancia-con-rol-de-lector", "src/rbac.rs", '            t => rule_for(m, &format!("/api/v1/{t}")),', '            _ => Some("fleet.list"),', "que la ruta de una instancia lleve el rol de la operacion de adentro"),
    ("flota-clonar-como-lector", "src/rbac.rs", '"clone" if m == Method::POST => Some("fleet.clone"),', '"clone" if m == Method::POST => Some("fleet.list"),', "que clonar sea de operador"),
    ("flota-instancias-anidadas", "src/rbac.rs", 't if t == "fleet" || t.starts_with("fleet/") || t == "instances" || t.starts_with("instances/") => None,', "t if false => None,", "que no exista /instances/a/instances/b ni las rutas de la flota por una instancia"),
    ("flota-destruir-como-operador", "src/rbac.rs", '("fleet.destroy", Role::Admin),', '("fleet.destroy", Role::Operator),', "que destruir sea de admin (y el documento lo dice)"),
    ("flota-sin-guarda", "src/fleet.rs", "        .layer(axum::middleware::from_fn_with_state(guard_app, api::guard))", "", "que la guarda (Host, Origin, identidad, rol, CSRF, ritmo) cubra tambien las rutas de la flota"),
    ("flota-control-sin-cambio", "src/fleet.rs", "self.cfg.max_instances.saturating_sub(self.entries.read().await.len())", "self.cfg.max_instances.saturating_sub(self.entries.read().await.len() )", "(control: este mutante no cambia nada y DEBE sobrevivir)"),
]


SETS = {"auth": AUTH_MUTANTS, "fleet": FLEET_MUTANTS, "all": AUTH_MUTANTS + FLEET_MUTANTS}


def sh(cmd, cwd, env, timeout=900):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def fresh_test(cwd, env, *extra):
    """`cargo test` sobre el crate COMPILADO DE NUEVO.  Hace falta: el target dir es compartido y cargo, que identifica el crate sin mirar donde esta, reusaba el binario del mutante anterior
    (las pruebas de la linea base fallaban por el codigo de OTRO mutante).  Solo se limpia este crate; las dependencias quedan."""
    sh(["cargo", "clean", "--offline", "-p", "sothostd"], cwd, env)
    return sh(["cargo", "test", "--offline", *extra], cwd, env)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=sorted(SETS), default="auth"); ap.add_argument("--only", nargs="*"); ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="sothostd-mut."))
    try:
        return run(a, tmp)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)


def run(a, tmp):
    # la copia conserva la disposicion del repositorio: los tests leen `../../docs` y `../../tools` relativo a CARGO_MANIFEST_DIR
    host = tmp / "host"; host.mkdir()
    work = host / "sothostd"
    shutil.copytree(CRATE, work, ignore=shutil.ignore_patterns("target"))
    for d in ("docs", "tools", "tests", "persona", "dave", "include"):   # los tres ultimos: src/designer.rs incluye `persona/` y `dave/` al compilar (include_str!) y su prueba lee cabeceras de `persona/` e `include/`; sin ellos la linea base ni compilaba
        (tmp / d).symlink_to(ROOT / d)
    for d in (ROOT / "host").iterdir():                          # las plantillas y los perfiles que entrega el repositorio (Fase 8: una prueba comprueba que son validos)
        if d.name != "sothostd":
            (host / d.name).symlink_to(d)
    # El target dir va en el DISCO, no en /tmp (un tmpfs de unos GB): una compilacion de debug de este crate pesa ~2 GB y se reusa entre corridas.
    target = pathlib.Path(os.environ.get("SOTHOSTD_MUT_TARGET") or os.path.expanduser("~/.cache/sothostd-mut-target"))
    target.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true")
    base = fresh_test(host / "sothostd", env, "--no-fail-fast")
    if base.returncode != 0:
        print("FAIL · las pruebas SIN mutar ya fallan: no se puede medir nada\n" + base.stdout[-2000:] + base.stderr[-1500:])
        return 1
    print("INFO · linea base: las pruebas pasan sin mutar", flush=True)
    bad = 0
    for name, rel, old, new, what in SETS[a.set]:
        if a.only and name not in a.only:
            continue
        f = work / rel
        src = f.read_text()
        control = "control" in name
        if src.count(old) != 1:
            print(f"FAIL · {name}: el texto a mutar aparece {src.count(old)} veces en {rel} (el codigo cambio: actualizar el mutante)")
            bad += 1
            continue
        f.write_text(src.replace(old, new))
        t0 = time.time()
        r = fresh_test(host / "sothostd", env)
        f.write_text(src)
        killed = r.returncode != 0
        if control:
            ok = not killed
            print(("PASS" if ok else "FAIL") + f" · {name}: el mutante de control {'sobrevive, como debe' if ok else 'MUERE: las pruebas fallan sin motivo'}")
            bad += 0 if ok else 1
            continue
        if killed and "error[E" in r.stderr and "test result" not in r.stdout:
            print(f"FAIL · {name}: el mutante NO COMPILA (no prueba nada): {r.stderr[-300:]}")
            bad += 1
        elif killed:
            who = next((l.split()[1] for l in r.stdout.splitlines() if l.startswith("test ") and l.endswith("FAILED")), "?")
            print(f"PASS · {name}: cazado por {who} ({time.time()-t0:.0f} s) · rompe: {what}", flush=True)
        else:
            print(f"FAIL · {name}: SOBREVIVE · ninguna prueba mira: {what}", flush=True)
            bad += 1
    print(f"\n{'OK' if not bad else 'FALLO'} · {bad} mutantes sin cazar" if bad else "\nOK · todos los mutantes cazados")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
