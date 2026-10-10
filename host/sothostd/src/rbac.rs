//! Fase 7 · quien puede hacer que: el catalogo de operaciones (docs/management-plane.md §3) hecho codigo.
//!
//! Una sola fuente: `CATALOG` (operacion → rol minimo) y `rule_for` (ruta HTTP → operacion).  Tres reglas:
//!   * lo que no esta en la tabla NO existe (404): se niega por omision;
//!   * el rol de una ruta sale del catalogo, no se escribe aparte (`rule_for` solo nombra la operacion);
//!   * `tests::el_catalogo_del_doc_es_el_del_codigo` lee los roles del documento y falla si difieren: no pueden divergir en silencio.
//!
//! Algunas operaciones dependen de QUE se pide, no solo de la ruta: `vm.start{fresh}` (borra el disco), y los cambios de configuracion (el egreso es `admin`).  Esas elevaciones las
//! calcula el codigo que hace el trabajo (`required_for_start`, `cfg_param_role`) y las hace cumplir el gestor, no la pagina.

use crate::auth::Role;
use axum::http::Method;

/// operacion → rol minimo.  Es la tabla §3.1 del documento (las del host) y los tres parametros de configuracion de §3.2.
pub const CATALOG: &[(&str, Role)] = &[
    ("vm.status", Role::Viewer),
    ("events.query", Role::Viewer),
    ("events.stream", Role::Viewer),
    ("console.view", Role::Viewer),
    ("audit.read", Role::Admin),
    ("vm.start", Role::Operator),
    ("vm.start{fresh}", Role::Admin),
    ("vm.pause", Role::Operator),
    ("vm.resume", Role::Operator),
    ("vm.reset", Role::Operator),
    ("vm.poweroff", Role::Operator),
    ("vm.kill", Role::Operator),
    ("vm.snapshot.save", Role::Operator),
    ("vm.snapshot.load", Role::Admin),
    ("vm.snapshot.delete", Role::Admin),
    ("console.input", Role::Admin),
    ("export.config", Role::Admin),
    // Fase 8 · la flota.  Crear y clonar consumen disco y memoria (operator); destruir borra el overlay y los snapshots (admin).  Las plantillas son la frontera de confianza: las cura un admin en disco, el
    // operador solo elige una y un nombre (no puede pedir `write`, `egress` ni `restrict`: eso viene de la plantilla).
    ("fleet.list", Role::Viewer),
    ("fleet.create", Role::Operator),
    ("fleet.clone", Role::Operator),
    ("fleet.destroy", Role::Admin),
    // El diseñador de personas · leer y validar es ver; guardar es preparar un engaño (operator); borrar una persona es admin.
    ("design.read", Role::Viewer),
    ("design.write", Role::Operator),
    ("design.delete", Role::Admin),
    // §3.2 · parametros de configuracion del engano
    ("cfg.persona", Role::Operator),
    ("cfg.egress", Role::Admin),
    ("cfg.tier", Role::Operator),
    // lo que el documento no lista como fila propia: leer el estado del guest y de la configuracion es leer
    ("guest.read", Role::Viewer),
    ("cfg.read", Role::Viewer),
    ("cfg.scenario.save", Role::Operator),
    ("cfg.scenario.delete", Role::Admin),
    ("session.whoami", Role::Viewer),
    ("ui", Role::Viewer),
];

pub fn catalog_role(op: &str) -> Role {
    CATALOG.iter().find(|(o, _)| *o == op).map(|(_, r)| *r).unwrap_or_else(|| panic!("la operacion {op:?} no esta en el catalogo"))
}

/// Un nombre de instancia valido: el de `vm.name` (minusculas, digitos y guiones, empieza con letra, hasta 32) y no uno reservado del estado del daemon.
pub fn valid_instance_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.starts_with(|c: char| c.is_ascii_lowercase())
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !crate::config::RESERVED_INSTANCE_NAMES.contains(&n)
}

/// `/api/v1/instances/{nombre}/{resto}` → `(nombre, resto)` (con `resto` posiblemente vacio).  `None` si no es de esa forma o el nombre no es valido.
pub fn instance_prefix(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/api/v1/instances/")?;
    let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
    valid_instance_name(name).then_some((name, tail))
}

/// Que operacion es esta peticion.  `None` = no existe (404).
pub fn rule_for(m: &Method, path: &str) -> Option<&'static str> {
    // Una ruta de UNA instancia (`/api/v1/instances/{n}/vm/start`) es la operacion de adentro (`/api/v1/vm/start`): mismo rol, misma tabla.  Anidar (`.../instances/a/instances/b`) o llegar a las rutas de
    // la flota por ahi no existe.
    if path.starts_with("/api/v1/instances") {
        let (_name, tail) = instance_prefix(path)?;
        let get = m == Method::GET || m == Method::HEAD;
        return match tail {
            "" if get => Some("fleet.list"),
            "" if m == Method::DELETE => Some("fleet.destroy"),
            "clone" if m == Method::POST => Some("fleet.clone"),
            "" | "clone" => None,
            t if t == "fleet" || t.starts_with("fleet/") || t == "instances" || t.starts_with("instances/") => None,
            t => rule_for(m, &format!("/api/v1/{t}")),
        };
    }
    let seg: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let get = m == Method::GET || m == Method::HEAD;
    let post = m == Method::POST;
    let del = m == Method::DELETE;
    Some(match seg.as_slice() {
        [""] if get => "ui",
        ["static", _] if get => "ui",
        ["api", "v1", rest @ ..] => match rest {
            ["whoami"] if get => "session.whoami",
            ["vm"] if get => "vm.status",
            ["vm", "start"] if post => "vm.start",
            ["vm", "pause"] if post => "vm.pause",
            ["vm", "resume"] if post => "vm.resume",
            ["vm", "reset"] if post => "vm.reset",
            ["vm", "poweroff"] if post => "vm.poweroff",
            ["vm", "kill"] if post => "vm.kill",
            ["snapshots"] if get => "vm.status",
            ["snapshots"] if post => "vm.snapshot.save",
            ["snapshots", _, "load"] if post => "vm.snapshot.load",
            ["snapshots", _] if del => "vm.snapshot.delete",
            ["telemetry", "stats" | "metrics" | "events"] if get => "events.query",
            ["telemetry", "ws"] if get => "events.stream",
            ["events", "ws"] if get => "events.stream",
            ["guest"] | ["guest", "overview"] | ["guest", _] if get => "guest.read",
            ["config"] | ["config", "history"] | ["config", "txn", _] if get => "cfg.read",
            // apply / revert / scenarios/{n}/apply: el rol final sale de QUE se cambia (cfg.* de arriba); la ruta pide el piso
            ["config", "apply"] | ["config", "revert"] if post => "cfg.persona",
            ["scenarios"] if get => "cfg.read",
            ["scenarios"] if post => "cfg.scenario.save",
            ["scenarios", _] if del => "cfg.scenario.delete",
            ["scenarios", _, "apply"] if post => "cfg.persona",
            ["scenarios", _, "snapshot"] if post => "vm.snapshot.save",
            ["designer"] if get => "design.read",
            ["designer", "validate"] if post => "design.read",
            ["designer", "personas", _] if get => "design.read",
            ["designer", "personas", _] if m == Method::PUT => "design.write",
            ["designer", "personas", _] if del => "design.delete",
            ["fleet"] | ["fleet", "templates"] if get => "fleet.list",
            ["fleet", "instances"] | ["fleet", "launch"] if post => "fleet.create",
            ["audit"] if get => "audit.read",
            ["console", "ws"] if get => "console.view",
            ["console", "text"] if get => "console.view",
            _ => return None,
        },
        _ => return None,
    })
}

/// El rol que exige un cambio de configuracion por su parametro.  Un parametro desconocido pide `admin`: lo que no se entiende no se delega.
pub fn cfg_param_role(param: &str) -> Role {
    match param {
        "persona" => catalog_role("cfg.persona"),
        "tier" => catalog_role("cfg.tier"),
        "egress" => catalog_role("cfg.egress"),
        _ => Role::Admin,
    }
}

pub fn required_for_start(fresh: bool) -> Role {
    catalog_role(if fresh { "vm.start{fresh}" } else { "vm.start" })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Las filas `| \`op\` | R/W | rol | … |` de §3.1 del documento → (operacion, rol).
    fn doc_catalog() -> Vec<(String, Role)> {
        let doc = std::fs::read_to_string(format!("{}/../../docs/management-plane.md", std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into()))).expect("docs/management-plane.md");
        let start = doc.find("### 3.1 Host").expect("§3.1");
        let end = doc[start..].find("### 3.2").map(|i| start + i).expect("§3.2");
        let mut out = vec![];
        for line in doc[start..end].lines().filter(|l| l.starts_with("| `") || l.starts_with("| **`")) {
            let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
            if cells.len() < 3 {
                continue;
            }
            let role = Role::parse(cells[2].trim_matches('*')).unwrap_or_else(|| panic!("rol ilegible en el documento: {line}"));
            // la primera celda puede nombrar varias operaciones: `events.stream` / `events.query`
            for op in cells[0].split('/').map(|s| s.trim().trim_matches('*').trim_matches('`')) {
                if !op.is_empty() {
                    out.push((op.to_string(), role));
                }
            }
        }
        out
    }

    #[test]
    fn el_catalogo_del_doc_es_el_del_codigo() {
        let doc = doc_catalog();
        assert!(doc.len() >= 15, "no se pudo leer la tabla del documento ({} filas)", doc.len());
        for (op, role) in &doc {
            assert_eq!(catalog_role(op), *role, "el documento dice que `{op}` es {} y el codigo dice {}", role.name(), catalog_role(op).name());
        }
        // y al reves: toda operacion del host del catalogo del codigo esta en el documento (las de `cfg.*`, `guest.*`, `session.*` y `ui` viven en otras secciones)
        for (op, _) in CATALOG {
            if op.starts_with("vm.") || op.starts_with("events.") || op.starts_with("console.") || op.starts_with("audit.") || op.starts_with("export.") || op.starts_with("fleet.") || op.starts_with("design.") {
                assert!(doc.iter().any(|(d, _)| d == op), "`{op}` esta en el codigo y no en el documento");
            }
        }
    }

    #[test]
    fn los_roles_de_configuracion_son_los_de_la_tabla_32_del_doc() {
        let doc = std::fs::read_to_string(format!("{}/../../docs/management-plane.md", std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into()))).unwrap();
        let t = &doc[doc.find("| Operación del catálogo | Cómo quedó | Rol |").expect("tabla de la Fase 6")..];
        let role_of = |starts: &str| {
            let l = t.lines().find(|l| l.starts_with(starts)).unwrap_or_else(|| panic!("falta la fila {starts:?}"));
            Role::parse(l.trim_matches('|').split('|').nth(2).unwrap().trim().trim_matches('*')).unwrap()
        };
        assert_eq!(role_of("| persona"), cfg_param_role("persona"));
        assert_eq!(role_of("| política de egress"), cfg_param_role("egress"));
        assert_eq!(role_of("| subir / bajar el nivel"), cfg_param_role("tier"));
    }

    #[test]
    fn lo_que_no_esta_en_la_tabla_no_existe() {
        for (m, p) in [
            ("GET", "/api/v1/nope"),
            ("GET", "/api/v1/vm/start"),         // GET sobre una ruta de POST
            ("POST", "/api/v1/vm"),
            ("DELETE", "/api/v1/vm/kill"),
            ("PUT", "/api/v1/vm/start"),
            ("PATCH", "/api/v1/config/apply"),
            ("GET", "/admin"),
            ("GET", "/api/v2/vm"),
            ("GET", "/static"),
            ("GET", "/static/a/b"),
            ("POST", "/api/v1/audit"),
        ] {
            assert_eq!(rule_for(&Method::from_bytes(m.as_bytes()).unwrap(), p), None, "{m} {p}");
        }
    }

    #[test]
    fn toda_ruta_conocida_nombra_una_operacion_del_catalogo() {
        // catalog_role entra en panico si la operacion no existe: recorrer las rutas lo prueba
        let rutas: &[(&str, &str)] = &[
            ("GET", "/"), ("GET", "/static/app.js"), ("GET", "/api/v1/whoami"), ("GET", "/api/v1/vm"), ("POST", "/api/v1/vm/start"), ("POST", "/api/v1/vm/pause"),
            ("POST", "/api/v1/vm/resume"), ("POST", "/api/v1/vm/reset"), ("POST", "/api/v1/vm/poweroff"), ("POST", "/api/v1/vm/kill"), ("GET", "/api/v1/snapshots"),
            ("POST", "/api/v1/snapshots"), ("POST", "/api/v1/snapshots/t/load"), ("DELETE", "/api/v1/snapshots/t"), ("GET", "/api/v1/telemetry/stats"),
            ("GET", "/api/v1/telemetry/metrics"), ("GET", "/api/v1/telemetry/events"), ("GET", "/api/v1/telemetry/ws"), ("GET", "/api/v1/guest"), ("GET", "/api/v1/guest/overview"),
            ("GET", "/api/v1/guest/health"), ("GET", "/api/v1/config"), ("GET", "/api/v1/config/history"), ("GET", "/api/v1/config/txn/3"), ("POST", "/api/v1/config/apply"),
            ("POST", "/api/v1/config/revert"), ("GET", "/api/v1/scenarios"), ("POST", "/api/v1/scenarios"), ("DELETE", "/api/v1/scenarios/x"), ("POST", "/api/v1/scenarios/x/apply"),
            ("POST", "/api/v1/scenarios/x/snapshot"), ("GET", "/api/v1/audit"), ("GET", "/api/v1/console/ws"), ("GET", "/api/v1/console/text"), ("GET", "/api/v1/events/ws"),
        ];
        for (m, p) in rutas {
            let op = rule_for(&Method::from_bytes(m.as_bytes()).unwrap(), p).unwrap_or_else(|| panic!("{m} {p} no tiene regla"));
            let _ = catalog_role(op);
        }
    }

    #[test]
    fn lo_destructivo_y_lo_que_cambia_el_engano_no_es_de_operador_ni_de_lector() {
        assert_eq!(catalog_role("vm.snapshot.load"), Role::Admin, "descarta el estado vivo y la evidencia");
        assert_eq!(catalog_role("vm.snapshot.delete"), Role::Admin);
        assert_eq!(required_for_start(true), Role::Admin, "recrea el overlay: borra el disco y los snapshots");
        assert_eq!(required_for_start(false), Role::Operator);
        assert_eq!(catalog_role("console.input"), Role::Admin, "la consola de operador no tiene roles internos");
        assert_eq!(catalog_role("audit.read"), Role::Admin);
        assert_eq!(cfg_param_role("egress"), Role::Admin, "egress real: deja salir DNS real");
        assert_eq!(cfg_param_role("lo-que-sea"), Role::Admin, "un parametro desconocido no se delega");
        // ninguna operacion de ESCRITURA es del lector
        for (op, role) in CATALOG {
            let escribe = op.starts_with("vm.") && !op.starts_with("vm.status") || op.starts_with("cfg.") && !op.starts_with("cfg.read") || *op == "console.input";
            if escribe {
                assert!(*role >= Role::Operator, "{op} no puede ser del lector");
            }
        }
    }

    #[test]
    fn las_rutas_de_una_instancia_son_la_operacion_de_adentro_con_el_mismo_rol() {
        for (m, interna) in [("GET", "vm"), ("POST", "vm/kill"), ("POST", "vm/start"), ("GET", "audit"), ("POST", "snapshots/t/load"), ("DELETE", "snapshots/t"), ("POST", "config/apply"), ("GET", "guest/health"), ("GET", "console/ws"), ("GET", "telemetry/events")] {
            let method = Method::from_bytes(m.as_bytes()).unwrap();
            let afuera = rule_for(&method, &format!("/api/v1/instances/lab-02/{interna}"));
            let adentro = rule_for(&method, &format!("/api/v1/{interna}"));
            assert!(adentro.is_some() && afuera == adentro, "{m} {interna}: {afuera:?} != {adentro:?}");
        }
        let get = Method::GET;
        assert_eq!(rule_for(&get, "/api/v1/instances/lab-02"), Some("fleet.list"));
        assert_eq!(rule_for(&Method::DELETE, "/api/v1/instances/lab-02"), Some("fleet.destroy"));
        assert_eq!(rule_for(&Method::POST, "/api/v1/instances/lab-02/clone"), Some("fleet.clone"));
        assert_eq!(catalog_role("fleet.destroy"), Role::Admin, "destruir borra el overlay y los snapshots");
        assert_eq!(catalog_role("fleet.list"), Role::Viewer);
    }

    #[test]
    fn lo_que_no_es_una_instancia_valida_o_anida_no_existe() {
        for (m, p) in [
            ("GET", "/api/v1/instances"), ("GET", "/api/v1/instances/"), ("GET", "/api/v1/instances/Lab"), ("GET", "/api/v1/instances/auth/vm"), ("GET", "/api/v1/instances/templates"),
            ("GET", "/api/v1/instances/-x/vm"), ("GET", "/api/v1/instances/..%2fx/vm"), ("GET", "/api/v1/instances/../vm"), ("GET", "/api/v1/instances/a/instances/b/vm"),
            ("GET", "/api/v1/instances/a/fleet"), ("POST", "/api/v1/instances/a/fleet/launch"), ("PUT", "/api/v1/instances/a"), ("GET", "/api/v1/instances/a/clone"),
            ("DELETE", "/api/v1/instances/a/vm"), ("POST", "/api/v1/instances/a"), ("GET", &format!("/api/v1/instances/{}/vm", "a".repeat(33))),
        ] {
            let method = Method::from_bytes(m.as_bytes()).unwrap();
            assert_eq!(rule_for(&method, p), None, "{m} {p}");
        }
    }

    #[test]
    fn las_rutas_de_la_flota() {
        for (m, p, op) in [("GET", "/api/v1/fleet", "fleet.list"), ("GET", "/api/v1/fleet/templates", "fleet.list"), ("POST", "/api/v1/fleet/instances", "fleet.create"), ("POST", "/api/v1/fleet/launch", "fleet.create")] {
            assert_eq!(rule_for(&Method::from_bytes(m.as_bytes()).unwrap(), p), Some(op), "{m} {p}");
        }
        for (m, p) in [("POST", "/api/v1/fleet"), ("GET", "/api/v1/fleet/launch"), ("DELETE", "/api/v1/fleet/instances"), ("GET", "/api/v1/fleet/x")] {
            assert_eq!(rule_for(&Method::from_bytes(m.as_bytes()).unwrap(), p), None, "{m} {p}");
        }
    }

    #[test]
    fn los_nombres_de_instancia() {
        for ok in ["lab-01", "a", "decoy-debian-3"] {
            assert!(valid_instance_name(ok), "{ok}");
        }
        for mal in ["", "Lab", "1lab", "-a", "a_b", "a.b", "a/b", "auth", "templates", "fleet", &"a".repeat(33)] {
            assert!(!valid_instance_name(mal), "{mal:?}");
        }
    }
}
