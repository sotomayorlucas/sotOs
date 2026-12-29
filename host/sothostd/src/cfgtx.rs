//! Fase 6 · transacciones de configuracion del engano, lado host.
//!
//! El motor esta en el guest (src/orch/mgmt_cfg_core.c, probado contra el registro STO real).  Esto es lo que el daemon agrega y que el guest no puede dar:
//!
//!   * el CICLO COMPLETO desde el operador: validar el pedido, `PREPARE` (el guest valida, aplica y verifica), una VERIFICACION INDEPENDIENTE por otra via
//!     (una lectura distinta de la que se usa para escribir), `COMMIT` o `ROLLBACK`, y la AUDITORIA con hash encadenado en cada paso;
//!   * fallar CERRADO: si no se puede dejar constancia en la auditoria, no se confirma (se revierte), y un cambio que el guest aplico pero que el host no pudo
//!     confirmar se revierte SOLO al vencer su plazo (commit-confirmed), de modo que un daemon que cae a mitad de un cambio no deja el engano a medias;
//!   * la CONFIRMACION explicita: lo que la politica del guest marca como riesgoso se rechaza (REFUSED) hasta que llegue `confirm: true`, que el daemon traduce en
//!     la bandera `force` del PREPARE.  No es una cortesia de la pagina: la API lo exige y el guest lo vuelve a exigir;
//!   * los ESCENARIOS: un conjunto con nombre de cambios que se aplica como UNA transaccion (todo o nada), y un snapshot de la VM asociado a el.
//!
//! Los roles de docs/management-plane.md §3 se registran en cada entrada de la auditoria (`role`), pero NO se hacen cumplir hasta la Fase 7: hoy no hay
//! autenticacion, asi que no habria a quien aplicarselos.

use crate::audit::Audit;
use crate::ctl::{self, Ctl, CtlError};
use crate::ctl_proto::Value;
use crate::vm::{valid_tag, Vm, VmError};
use serde::Deserialize;
use serde_json::{json, Value as J};
use crate::auth::{Ident, Role};
use crate::rbac;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

pub const P_PERSONA: u64 = 1;
pub const P_EGRESS: u64 = 2;
pub const P_TIER: u64 = 3;
const PERSONA_AUTO: u64 = 0xFFFF;

// advertencias de include/mgmt (src/orch/mgmt_cfg_core.h)
const W_LIVE_SESSIONS: u64 = 1 << 0;
const W_REAL_EGRESS: u64 = 1 << 1;
const W_DOWNGRADE: u64 = 1 << 2;
const W_BASELINE: u64 = 1 << 3;

// estados del guest (enum mgmt_status)
const S_BUSY: u64 = 5;
const S_CONFLICT: u64 = 10;
const S_REFUSED: u64 = 11;
const S_NOTFOUND: u64 = 12;
const S_STATE: u64 = 13;
const S_BADARGS: u64 = 4;
const S_DENIED: u64 = 3;

/// Plazo (ms) que el guest da al host para confirmar un cambio ya aplicado.  Pasado, lo revierte solo.
pub const DEFAULT_TTL_MS: u64 = 15_000;

pub fn param_name(p: u64) -> &'static str {
    match p {
        P_PERSONA => "persona",
        P_EGRESS => "egress",
        P_TIER => "tier",
        _ => "?",
    }
}

pub fn state_name(s: u64) -> &'static str {
    ["none", "pending", "committed", "rolled_back", "expired", "failed", "reverted"].get(s as usize).copied().unwrap_or("?")
}

fn warn_names(w: u64) -> Vec<&'static str> {
    let mut v = vec![];
    if w & W_LIVE_SESSIONS != 0 { v.push("live_sessions"); }
    if w & W_REAL_EGRESS != 0 { v.push("real_egress"); }
    if w & W_DOWNGRADE != 0 { v.push("downgrade"); }
    if w & W_BASELINE != 0 { v.push("baseline"); }
    v
}

/// Por que se pide confirmar, en el idioma del operador.
fn reasons(w: u64) -> Vec<String> {
    let mut v = vec![];
    if w & W_LIVE_SESSIONS != 0 {
        v.push("Hay sesiones de atacante vivas. Cambiar la persona mueve los hechos globales del señuelo al instante (/etc/hosts, el reloj…) y una sesión que ya los vio puede notar el cambio.".into());
    }
    if w & W_REAL_EGRESS != 0 {
        v.push("«guarded» deja salir DNS REAL (puerto 53, solo hacia los resolvedores de sotOs) desde el señuelo. Es una decisión de despliegue, no un valor por defecto.".into());
    }
    if w & W_DOWNGRADE != 0 {
        v.push("Baja la contención de un proceso del atacante: puede escribir o salir donde antes no podía.".into());
    }
    v
}

/// El valor de un parametro como lo muestra la API.
fn label(param: u64, v: u64) -> J {
    match param {
        P_PERSONA => if v == PERSONA_AUTO { json!("auto") } else { json!(v) },
        P_EGRESS => match v { 0 => json!("off"), 3 => json!("guarded"), 1 => json!("open"), _ => json!(v) },
        _ => json!(v),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CfgError {
    #[error("{0}")]
    BadRequest(String),
    #[error("este cambio necesita confirmacion explicita")]
    NeedsConfirm { reasons: Vec<String>, warn: u64, digest: String },
    #[error("{0}")]
    Refused(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NotFound(String),
    #[error("el despliegue no habilito la escritura: el perfil necesita `[control] write = true` y la VM tiene que arrancar de nuevo")]
    WriteDisabled,
    #[error("{0}")]
    Guest(String),
    #[error("{0}")]
    Unknown(String),
    #[error("{0}")]
    Audit(String),
    #[error(transparent)]
    Ctl(CtlError),
    #[error("{0}")]
    Vm(String),
    /// Fase 7: la identidad no tiene el rol que exige lo que pide (el catalogo: persona/nivel = operator, egreso = admin).
    #[error("esto exige el rol {need} y vos sos {have}")]
    Forbidden { need: Role, have: Role },
}

impl From<CtlError> for CfgError {
    fn from(e: CtlError) -> Self {
        match e {
            CtlError::NotWritable(_) => CfgError::WriteDisabled,
            other => CfgError::Ctl(other),
        }
    }
}

impl From<VmError> for CfgError {
    fn from(e: VmError) -> Self {
        CfgError::Vm(e.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub param: u64,
    pub key: u64,
    pub value: u64,
    pub expect: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReq {
    pub param: String,
    #[serde(default)]
    pub key: Option<u64>,
    pub value: J,
    #[serde(default)]
    pub expect: Option<J>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ApplyReq {
    pub changes: Vec<ChangeReq>,
    #[serde(default)]
    pub confirm: bool,
    /// La PAGINA pregunta con `preflight: true`: si hace falta confirmar, la respuesta es 200 con `needs_confirm` en lugar de 428.  Chrome registra todo 4xx de un `fetch` en su
    /// consola como «Failed to load resource», y una consola llena de errores ESPERADOS es una consola donde no se ve el inesperado.  Los clientes de API siguen recibiendo 428.
    #[serde(default)]
    pub preflight: bool,
    /// La huella de lo que se PREVISUALIZO (la respuesta de `preflight` / 428 la trae).  Con `confirm`, si lo que se aplicaria ya no es eso, se rechaza (409): el «¿seguro?» confirma ESTO,
    /// no «lo que haya cuando llegue» (el pentest independiente mostro la carrera con un escenario reescrito mientras el admin miraba el dialogo).  Opcional: sin ella rige solo `confirm`.
    #[serde(default)]
    pub digest: Option<String>,
    #[serde(default)]
    pub ttl_ms: Option<u64>,
}

fn parse_value(param: u64, v: &J) -> Result<u64, CfgError> {
    let bad = |m: &str| Err(CfgError::BadRequest(m.into()));
    match param {
        P_PERSONA => match v {
            J::String(s) if s == "auto" => Ok(PERSONA_AUTO),
            J::Number(n) => match n.as_u64() {
                Some(x) if x < 256 => Ok(x),
                _ => bad("persona: un indice del catalogo (0..255) o \"auto\""),
            },
            _ => bad("persona: un indice del catalogo (0..255) o \"auto\""),
        },
        P_EGRESS => match v {
            J::String(s) if s == "off" => Ok(0),
            J::String(s) if s == "guarded" => Ok(3),
            J::Number(n) if n.as_u64() == Some(0) => Ok(0),
            J::Number(n) if n.as_u64() == Some(3) => Ok(3),
            J::String(s) if s == "open" => Err(CfgError::Refused(
                "el egreso total («open») no se abre desde el plano de gestion: es solo de desarrollo y no es seguro para un engagement. Se decide al desplegar (fw_cfg).".into(),
            )),
            J::Number(n) if n.as_u64() == Some(1) => Err(CfgError::Refused(
                "el egreso total («open») no se abre desde el plano de gestion: es solo de desarrollo y no es seguro para un engagement. Se decide al desplegar (fw_cfg).".into(),
            )),
            _ => bad("egress: \"off\" o \"guarded\""),
        },
        P_TIER => match v.as_u64() {
            Some(x) if x <= 2 => Ok(x),
            _ => bad("tier: 0, 1 o 2 (el nivel 3 es el egreso real de ese proceso y no se da desde aca)"),
        },
        _ => bad("parametro desconocido"),
    }
}

pub fn parse_changes(req: &[ChangeReq]) -> Result<Vec<Change>, CfgError> {
    if req.is_empty() || req.len() > 8 {
        return Err(CfgError::BadRequest("entre 1 y 8 cambios por transaccion".into()));
    }
    let mut out: Vec<Change> = vec![];
    for c in req {
        let param = match c.param.as_str() {
            "persona" => P_PERSONA,
            "egress" => P_EGRESS,
            "tier" => P_TIER,
            otro => return Err(CfgError::BadRequest(format!("parametro {otro:?}: persona, egress o tier"))),
        };
        let key = match (param, c.key) {
            (P_TIER, Some(k)) if k > 0 && k <= u32::MAX as u64 => k,
            (P_TIER, _) => return Err(CfgError::BadRequest("tier: hace falta `key` = el pid que muestra `sotctl process`".into())),
            (_, None | Some(0)) => 0,
            (_, Some(_)) => return Err(CfgError::BadRequest(format!("{}: no lleva `key`", c.param))),
        };
        let value = parse_value(param, &c.value)?;
        let expect = match &c.expect {
            Some(e) => Some(parse_value(param, e).or_else(|err| match (param, e) {
                (P_EGRESS, J::String(s)) if s == "open" => Ok(1),       // esperar «open» es legitimo (comparar contra lo vivo); fijarlo no
                _ => Err(err),
            })?),
            None => None,
        };
        if out.iter().any(|x| x.param == param && x.key == key) {
            return Err(CfgError::BadRequest("el mismo parametro dos veces en una transaccion".into()));
        }
        out.push(Change { param, key, value, expect });
    }
    Ok(out)
}

fn changes_json(c: &[Change]) -> J {
    J::Array(c.iter().map(|x| json!({"param": param_name(x.param), "key": x.key, "value": label(x.param, x.value), "expect": x.expect.map(|e| label(x.param, e))})).collect())
}

fn prepare_body(c: &[Change], force: bool, ttl_ms: u64) -> Value {
    let items: Vec<Value> = c
        .iter()
        .map(|x| {
            let mut m = vec![(0, Value::Uint(x.param)), (1, Value::Uint(x.key)), (2, Value::Uint(x.value))];
            if let Some(e) = x.expect {
                m.push((3, Value::Uint(e)));
            }
            Value::Map(m)
        })
        .collect();
    Value::Map(vec![(0, Value::Uint(force as u64)), (1, Value::Uint(ttl_ms)), (2, Value::Array(items))])
}

fn id_body(id: u64) -> Value {
    Value::Map(vec![(0, Value::Uint(id))])
}

fn u(v: &Value, k: u64) -> u64 {
    v.get(k).and_then(Value::as_u64).unwrap_or(0)
}

/// La vista de una transaccion (cuerpo de PREPARE/COMMIT/ROLLBACK/REVERT/TXN), a JSON con nombres.
pub fn view_json(v: &Value) -> J {
    let items: Vec<J> = v
        .get(10)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|it| {
                    let (p, o, n) = (u(it, 0), u(it, 2), u(it, 3));
                    json!({"param": param_name(p), "param_id": p, "key": u(it, 1), "old": label(p, o), "new": label(p, n), "old_raw": o, "new_raw": n})
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "id": u(v, 0), "state": state_name(u(v, 1)), "state_code": u(v, 1), "kind": if u(v, 2) == 1 { "revert" } else { "change" }, "link": u(v, 3),
        "sto_tx": u(v, 4), "sto_seq": u(v, 5), "t_ms": u(v, 6), "deadline_ms": u(v, 7), "warn": warn_names(u(v, 8)), "warn_mask": u(v, 8), "skipped": u(v, 9), "items": items,
    })
}

fn items_of(v: &Value) -> Vec<(u64, u64, u64, u64)> {
    v.get(10).and_then(Value::as_array).map(|a| a.iter().map(|it| (u(it, 0), u(it, 1), u(it, 2), u(it, 3))).collect()).unwrap_or_default()
}

pub fn valid_scenario_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 32 && n.starts_with(|c: char| c.is_ascii_lowercase()) && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub struct ConfigMgr {
    ctl: Option<Arc<Ctl>>,
    audit: Arc<Audit>,
    dir: PathBuf,
    op: Mutex<()>,
    /// Solo en pruebas: hace fallar la auditoria para comprobar que, sin constancia, no se confirma.
    #[cfg(test)]
    pub fail_audit: std::sync::atomic::AtomicBool,
}

impl ConfigMgr {
    pub fn new(ctl: Option<Arc<Ctl>>, audit: Arc<Audit>, instance_dir: &Path) -> ConfigMgr {
        ConfigMgr {
            ctl,
            audit,
            dir: instance_dir.join("scenarios"),
            op: Mutex::new(()),
            #[cfg(test)]
            fail_audit: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn ctl(&self) -> Result<&Arc<Ctl>, CfgError> {
        self.ctl.as_ref().ok_or_else(|| CfgError::BadRequest("el perfil no habilita [control]".into()))
    }

    fn log(&self, actor: &str, op: &str, args: J, ok: bool, detail: &str) -> Result<u64, CfgError> {
        #[cfg(test)]
        if self.fail_audit.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CfgError::Audit("no se pudo dejar constancia en la auditoria: (falla inyectada)".into()));
        }
        self.audit.append(actor, op, args, ok, detail).map(|e| e.seq).map_err(|e| CfgError::Audit(format!("no se pudo dejar constancia en la auditoria: {e}")))
    }

    /// Para un intento que falla: se audita, pero un fallo de la auditoria NO tapa el error original.
    fn log_best_effort(&self, actor: &str, op: &str, args: J, ok: bool, detail: &str) {
        let _ = self.audit.append(actor, op, args, ok, detail);
    }

    // ───────────────────────────── lecturas ─────────────────────────────

    pub async fn state(&self) -> Result<J, CfgError> {
        let c = self.ctl()?;
        let b = c.call(ctl::OP_CFG_GET, None).await?;
        let (persona, egress) = (u(&b, 0), u(&b, 2));
        let link = c.status_json();
        Ok(json!({
            "persona": label(P_PERSONA, persona), "persona_count": u(&b, 1), "egress": label(P_EGRESS, egress), "sessions": u(&b, 3), "pending": u(&b, 4),
            "boot_drift": u(&b, 5) != 0, "write_enabled": u(&b, 6) != 0, "ledger": u(&b, 7), "journaled": u(&b, 8),
            "write_available": link["write"], "boot_id": link["boot_id"],
        }))
    }

    pub async fn history(&self, cursor: Option<u64>) -> Result<J, CfgError> {
        let c = self.ctl()?;
        let b = c.call(ctl::OP_CFG_HISTORY, cursor).await?;
        let rows: Vec<J> = b
            .get(2)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|r| {
                        json!({"id": u(r, 0), "state": state_name(u(r, 1)), "kind": if u(r, 2) == 1 { "revert" } else { "change" }, "link": u(r, 3), "sto_seq": u(r, 4), "t_ms": u(r, 5),
                               "warn": warn_names(u(r, 6)), "skipped": u(r, 7), "n": u(r, 8)})
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(json!({"total": u(&b, 0), "cursor": u(&b, 1), "rows": rows}))
    }

    pub async fn txn(&self, id: u64) -> Result<J, CfgError> {
        let c = self.ctl()?;
        match c.call_read(ctl::OP_CFG_TXN, Some(id_body(id))).await {
            Ok(b) => Ok(view_json(&b)),
            Err(CtlError::Status("NOTFOUND", _)) => Err(CfgError::NotFound(format!("el guest no recuerda la transaccion {id} (¿reinicio?, o salio del ledger de 16)"))),
            Err(e) => Err(e.into()),
        }
    }

    // ───────────────────────────── aplicar ─────────────────────────────

    /// Aplica un conjunto de cambios como UNA transaccion: PREPARE -> verificar -> COMMIT, o ROLLBACK.  `scenario` solo se anota en la auditoria.
    pub async fn apply(&self, who: &Ident, req: ApplyReq, scenario: Option<&str>) -> Result<J, CfgError> {
        let actor = who.name.as_str();
        let changes = parse_changes(&req.changes)?;
        // El rol lo exige ESTE gestor, no la ruta ni la pagina: lo que se cambia decide (el egreso es admin).  Va antes de tocar nada, tambien antes de mirar el canal.
        require(who, required_role(&changes))?;
        let digest = digest_of(&changes);
        if let Some(d) = &req.digest {
            if *d != digest {
                return Err(CfgError::Conflict("lo que se previsualizo ya no es lo que se aplicaria (cambio el escenario o los cambios mientras se confirmaba): volve a previsualizar".into()));
            }
        }
        let c = self.ctl()?.clone();
        let ttl = req.ttl_ms.unwrap_or(DEFAULT_TTL_MS).min(60_000);
        let _g = self.op.lock().await;          // una transaccion a la vez en el host: el guest dice BUSY si no
        let boot = c.state().boot_id;
        let args = json!({"changes": changes_json(&changes), "confirm": req.confirm, "ttl_ms": ttl, "scenario": scenario, "boot_id": boot, "role": required_role(&changes).name()});

        // 1 · PREPARE: el guest valida TODO, aplica, relee y confirma en el STO; queda pendiente de nuestra confirmacion.
        let (st, view) = match c.call_cfg(ctl::OP_CFG_PREPARE, Some(prepare_body(&changes, req.confirm, ttl))).await {
            Ok(x) => x,
            Err(CtlError::NotWritable(_)) => return Err(CfgError::WriteDisabled),
            Err(e) => {
                // Sin respuesta: NO sabemos si el guest aplico algo.  Si aplico, revierte solo al vencer el plazo (nadie lo confirmo).
                let d = format!("resultado DESCONOCIDO ({e}): si el guest llego a aplicarlo, lo revierte solo al vencer el plazo de {ttl} ms");
                self.log_best_effort(actor, "cfg.prepare", args.clone(), false, &d);
                return Err(CfgError::Unknown(d));
            }
        };
        if st != 0 {
            let warn = u(&view, 8);
            if st == S_REFUSED && !req.confirm && warn != 0 {
                return Err(CfgError::NeedsConfirm { reasons: reasons(warn), warn, digest });         // el paso de «¿seguro?»: no se audita, no paso nada
            }
            let detail = format!("el guest rechazo el PREPARE: {} (advertencias: {:?})", ctl::status_name(st), warn_names(warn));
            self.log_best_effort(actor, "cfg.prepare", args.clone(), false, &detail);
            return Err(match st {
                S_REFUSED => CfgError::Refused(detail),
                S_CONFLICT | S_BUSY => CfgError::Conflict(detail),
                S_NOTFOUND => CfgError::NotFound(detail),
                S_BADARGS => CfgError::BadRequest(detail),
                S_DENIED => CfgError::WriteDisabled,
                _ => CfgError::Guest(detail),
            });
        }
        let id = u(&view, 0);
        let items = items_of(&view);

        // 2 · VERIFICAR por otra via: el guest ya releyo, pero con la misma pieza que escribio.  Aca se lee con operaciones de LECTURA distintas.
        if let Err(why) = self.verify(&c, &items).await {
            self.rollback_best_effort(&c, actor, id, &format!("verificacion independiente fallo: {why}"), &args).await;
            return Err(CfgError::Guest(format!("el guest dijo haber aplicado el cambio pero la verificacion independiente no lo ve: {why}. Se revirtio.")));
        }

        // 3 · CONSTANCIA antes de confirmar.  Sin ella no se confirma: un cambio sin rastro en la auditoria no existe.
        let pre = match self.log(actor, "cfg.prepare", json!({"txn": id, "boot_id": boot, "items": view_json(&view)["items"], "request": args, "warn": warn_names(u(&view, 8))}), true, "aplicado y verificado; pendiente de confirmacion") {
            Ok(s) => s,
            Err(e) => {
                let _ = c.call_cfg(ctl::OP_CFG_ROLLBACK, Some(id_body(id))).await;
                return Err(e);
            }
        };

        // 4 · COMMIT
        let (cst, cview) = match c.call_cfg(ctl::OP_CFG_COMMIT, Some(id_body(id))).await {
            Ok(x) => x,
            Err(e) => {
                let d = format!("resultado DESCONOCIDO del COMMIT ({e}): sin confirmacion el guest revierte solo al vencer el plazo");
                self.log_best_effort(actor, "cfg.commit", json!({"txn": id, "boot_id": boot}), false, &d);
                return Err(CfgError::Unknown(d));
            }
        };
        if cst != 0 {
            let d = format!("el guest no confirmo: {} ({})", ctl::status_name(cst), state_name(u(&cview, 1)));
            self.log_best_effort(actor, "cfg.commit", json!({"txn": id, "boot_id": boot}), false, &d);
            return Err(match cst {
                S_STATE => CfgError::Conflict(format!("{d}: el plazo vencio antes de que se confirmara y el guest revirtio el cambio")),
                S_CONFLICT => CfgError::Conflict(d),
                _ => CfgError::Guest(d),
            });
        }

        // 5 · constancia de la confirmacion.  Si FALLA, el cambio ya esta confirmado en el guest: se revierte (la direccion segura) en vez de dejarlo sin rastro.
        let items_j = view_json(&cview)["items"].clone();
        let post = self.log(actor, "cfg.commit", json!({"txn": id, "boot_id": boot, "items": items_j, "sto_seq": u(&cview, 5), "scenario": scenario}), true, "confirmado");
        let post = match post {
            Ok(s) => s,
            Err(e) => {
                let rv = c.call_cfg(ctl::OP_CFG_REVERT, Some(id_body(id))).await;
                return Err(CfgError::Audit(format!("{e}; el cambio estaba confirmado y se intento revertir ({})", match rv { Ok((0, _)) => "revertido".to_string(), Ok((s, _)) => format!("el guest dijo {}", ctl::status_name(s)), Err(x) => format!("no se pudo: {x}") })));
            }
        };
        Ok(json!({"ok": true, "txn": view_json(&cview), "boot_id": boot, "audit": {"prepare": pre, "commit": post}}))
    }

    /// Lee el estado por OPERACIONES DE LECTURA y lo compara con lo que el guest dijo haber aplicado.
    async fn verify(&self, c: &Arc<Ctl>, items: &[(u64, u64, u64, u64)]) -> Result<(), String> {
        let g = c.call(ctl::OP_CFG_GET, None).await.map_err(|e| format!("no se pudo leer CFG_GET: {e}"))?;
        let mut chain: Option<Value> = None;
        for &(param, key, _old, new) in items {
            match param {
                P_PERSONA => if u(&g, 0) != new { return Err(format!("persona: se aplico {new} y se lee {}", u(&g, 0))); },
                P_EGRESS => if u(&g, 2) != new { return Err(format!("egress: se aplico {new} y se lee {}", u(&g, 2))); },
                P_TIER => {
                    if chain.is_none() {
                        chain = Some(c.call(ctl::OP_CHAIN, None).await.map_err(|e| format!("no se pudo leer CHAIN: {e}"))?);
                    }
                    let rows: Vec<Value> = chain.as_ref().and_then(|b| b.get(2)).and_then(Value::as_array).map(|a| a.to_vec()).unwrap_or_default();
                    match rows.iter().find(|r| u(r, 2) == key) {
                        Some(r) if u(r, 4) == new => {}
                        Some(r) => return Err(format!("tier del pid {key}: se aplico {new} y se lee {}", u(r, 4))),
                        None => return Err(format!("tier: el pid {key} no aparece en CHAIN")),
                    }
                }
                _ => return Err("parametro desconocido".into()),
            }
        }
        Ok(())
    }

    async fn rollback_best_effort(&self, c: &Arc<Ctl>, actor: &str, id: u64, why: &str, args: &J) {
        let r = c.call_cfg(ctl::OP_CFG_ROLLBACK, Some(id_body(id))).await;
        let d = match r {
            Ok((0, v)) => format!("{why}; revertido ({})", state_name(u(&v, 1))),
            Ok((s, _)) => format!("{why}; el guest contesto {} al ROLLBACK (lo revierte solo al vencer el plazo)", ctl::status_name(s)),
            Err(e) => format!("{why}; no se pudo pedir el ROLLBACK ({e}): lo revierte solo al vencer el plazo"),
        };
        self.log_best_effort(actor, "cfg.rollback", json!({"txn": id, "request": args}), true, &d);
    }

    // ───────────────────────────── revertir ─────────────────────────────

    /// Deshace una transaccion CONFIRMADA (`STO_OP_UNDO` en el guest: compara versiones, asi que si hay un cambio mas nuevo sobre el mismo parametro, no se toca).
    pub async fn revert(&self, who: &Ident, id: u64) -> Result<J, CfgError> {
        let actor = who.name.as_str();
        let c = self.ctl()?.clone();
        // Revertir exige el rol de lo que se deshace: quien no podia fijar el egreso tampoco puede devolverlo.  Si no se puede leer la transaccion, no se revierte (cerrado).
        let orig = match self.txn(id).await {
            Ok(o) => o,
            Err(e) => {
                // sin la capacidad de escritura la respuesta honesta es esa, no «no encontrada»
                let st = c.state();
                return Err(if st.connected && !st.caps.iter().any(|x| x == "rw") { CfgError::WriteDisabled } else { e });
            }
        };
        let need = orig["items"].as_array().map(|a| a.iter().map(|i| rbac::cfg_param_role(i["param"].as_str().unwrap_or(""))).max().unwrap_or(Role::Admin)).unwrap_or(Role::Admin);
        require(who, need)?;
        let _g = self.op.lock().await;
        let boot = c.state().boot_id;
        let args = json!({"reverts": id, "boot_id": boot, "role": need.name()});
        let (st, view) = match c.call_cfg(ctl::OP_CFG_REVERT, Some(id_body(id))).await {
            Ok(x) => x,
            Err(CtlError::NotWritable(_)) => return Err(CfgError::WriteDisabled),
            Err(e) => {
                let d = format!("resultado DESCONOCIDO ({e}): se puede consultar la transaccion {id} en el guest");
                self.log_best_effort(actor, "cfg.revert", args.clone(), false, &d);
                return Err(CfgError::Unknown(d));
            }
        };
        if st != 0 {
            let d = format!("el guest rechazo el REVERT: {} ({})", ctl::status_name(st), state_name(u(&view, 1)));
            self.log_best_effort(actor, "cfg.revert", args.clone(), false, &d);
            return Err(match st {
                S_NOTFOUND => CfgError::NotFound(format!("el guest no recuerda la transaccion {id} (¿reinicio?, o salio del ledger): no se puede revertir con UNDO")),
                S_STATE => CfgError::Conflict(format!("la transaccion {id} no esta CONFIRMADA o ya se revirtio ({})", state_name(u(&view, 1)))),
                S_CONFLICT => CfgError::Conflict("no se puede revertir: hay un cambio MAS NUEVO sobre el mismo parametro (revertilo primero), o lo vivo cambio por fuera del plano de gestion".into()),
                S_BUSY => CfgError::Conflict("hay otra transaccion pendiente".into()),
                S_DENIED => CfgError::WriteDisabled,
                _ => CfgError::Guest(d),
            });
        }
        let seq = self.log(actor, "cfg.revert", json!({"reverts": id, "txn": u(&view, 0), "boot_id": boot, "items": view_json(&view)["items"], "role": need.name()}), true, "revertido (STO_OP_UNDO + estado vivo restaurado)");
        match seq {
            Ok(s) => Ok(json!({"ok": true, "txn": view_json(&view), "boot_id": boot, "audit": {"revert": s}})),
            // La reversion ya ocurrio y va en la direccion segura (devuelve lo que habia): no se deshace; se avisa a gritos.
            Err(e) => Err(CfgError::Audit(format!("{e}; el REVERT SI se hizo (transaccion {})", u(&view, 0)))),
        }
    }

    // ───────────────────────────── escenarios ─────────────────────────────

    fn scenario_path(&self, name: &str) -> Result<PathBuf, CfgError> {
        if !valid_scenario_name(name) {
            return Err(CfgError::BadRequest("nombre de escenario: minusculas, digitos, '-' y '_', empieza con letra, hasta 32".into()));
        }
        Ok(self.dir.join(format!("{name}.json")))
    }

    fn read_scenario(&self, name: &str) -> Result<J, CfgError> {
        let p = self.scenario_path(name)?;
        let t = std::fs::read_to_string(&p).map_err(|_| CfgError::NotFound(format!("no existe el escenario {name:?}")))?;
        serde_json::from_str(&t).map_err(|e| CfgError::Guest(format!("el escenario {name:?} esta danado: {e}")))
    }

    pub fn scenario_list(&self) -> Result<J, CfgError> {
        let mut out = vec![];
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if let Some(stem) = n.strip_suffix(".json") {
                    if stem.ends_with(".snapshot") || !valid_scenario_name(stem) { continue; }
                    if let Ok(mut s) = self.read_scenario(stem) {
                        if let Ok(t) = std::fs::read_to_string(self.dir.join(format!("{stem}.snapshot.json"))) {
                            s["snapshot"] = serde_json::from_str(&t).unwrap_or(J::Null);
                        }
                        out.push(s);
                    }
                }
            }
        }
        out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(json!({"scenarios": out}))
    }

    /// Define (o redefine) un escenario.  Los niveles NO entran: son de procesos vivos y un pid no significa nada en otra sesion.
    pub async fn scenario_save(&self, who: &Ident, name: &str, description: &str, changes: Vec<ChangeReq>, from_current: bool) -> Result<J, CfgError> {
        let actor = who.name.as_str();
        require(who, rbac::catalog_role("cfg.scenario.save"))?;
        let _g = self.op.lock().await;
        let p = self.scenario_path(name)?;
        let reqs = if from_current {
            let st = self.state().await?;
            let mut v = vec![ChangeReq { param: "persona".into(), key: None, value: st["persona"].clone(), expect: None }];
            if matches!(st["egress"].as_str(), Some("off" | "guarded")) {
                v.push(ChangeReq { param: "egress".into(), key: None, value: st["egress"].clone(), expect: None });
            }
            v
        } else {
            changes
        };
        let parsed = parse_changes(&reqs)?;
        if parsed.iter().any(|c| c.param == P_TIER) {
            return Err(CfgError::BadRequest("los niveles (tier) son de procesos vivos: no se guardan en un escenario".into()));
        }
        if description.len() > 200 || description.chars().any(|c| c.is_control()) {
            return Err(CfgError::BadRequest("descripcion: hasta 200 caracteres, sin controles".into()));
        }
        // Un escenario lo aplica OTRO (a menudo un admin, con `confirm`): no puede llevar mas de lo que su autor podia cambiar, y quien tiene menos rol no pisa el de quien tiene mas
        // (el pentest independiente: un operador reescribia el escenario de un admin con `egress: guarded` y el admin lo aplicaba con su confirmacion).
        require(who, required_role(&parsed))?;
        if p.exists() {
            let prev = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<J>(&b).ok());
            let owner = prev.as_ref().and_then(|d| d["author_role"].as_str()).and_then(Role::parse).unwrap_or(Role::Admin);      // sin autor registrado (de antes de la Fase 7): de admin
            if who.role < owner {
                return Err(CfgError::Forbidden { need: owner, have: who.role });
            }
        }
        let doc = json!({"name": name, "description": description, "changes": changes_json(&parsed).as_array().unwrap().iter().map(|c| json!({"param": c["param"], "value": c["value"]})).collect::<Vec<_>>(),
                         "saved_ms": crate::vm::now_ms(), "author": who.name, "author_role": who.role.name()});
        std::fs::create_dir_all(&self.dir).map_err(|e| CfgError::Guest(format!("no se pudo crear {}: {e}", self.dir.display())))?;
        std::fs::write(&p, serde_json::to_vec_pretty(&doc).unwrap()).map_err(|e| CfgError::Guest(format!("no se pudo escribir el escenario: {e}")))?;
        let seq = self.log(actor, "scenario.save", json!({"name": name, "changes": doc["changes"], "from_current": from_current}), true, "")?;
        Ok(json!({"ok": true, "scenario": doc, "audit": {"save": seq}}))
    }

    pub async fn scenario_delete(&self, who: &Ident, name: &str) -> Result<J, CfgError> {
        let actor = who.name.as_str();
        require(who, rbac::catalog_role("cfg.scenario.delete"))?;
        let _g = self.op.lock().await;
        let p = self.scenario_path(name)?;
        if !p.exists() {
            return Err(CfgError::NotFound(format!("no existe el escenario {name:?}")));
        }
        std::fs::remove_file(&p).map_err(|e| CfgError::Guest(e.to_string()))?;
        let _ = std::fs::remove_file(self.dir.join(format!("{name}.snapshot.json")));
        let seq = self.log(actor, "scenario.delete", json!({"name": name}), true, "")?;
        Ok(json!({"ok": true, "audit": {"delete": seq}}))
    }

    /// Aplica el escenario como UNA transaccion (todo o nada).
    pub async fn scenario_apply(&self, who: &Ident, name: &str, confirm: bool, digest: Option<String>) -> Result<J, CfgError> {
        let s = self.read_scenario(name)?;
        let changes: Vec<ChangeReq> = s["changes"]
            .as_array()
            .map(|a| a.iter().map(|c| ChangeReq { param: c["param"].as_str().unwrap_or("").into(), key: None, value: c["value"].clone(), expect: None }).collect())
            .unwrap_or_default();
        self.apply(who, ApplyReq { changes, confirm, ttl_ms: None, preflight: false, digest }, Some(name)).await
    }

    /// «Guardar el escenario como snapshot»: un snapshot de la VM (memoria + disco) asociado al escenario, con la configuracion viva en ese momento anotada al lado.
    /// Restaurarlo es `POST /snapshots/{tag}/load` (admin, destructivo: descarta el estado vivo).
    pub async fn scenario_snapshot(&self, who: &Ident, name: &str, vm: &Vm) -> Result<J, CfgError> {
        let actor = who.name.as_str();
        require(who, rbac::catalog_role("vm.snapshot.save"))?;
        self.read_scenario(name)?;
        let tag = format!("scn-{name}-{}", crate::vm::now_ms() / 1000);
        if !valid_tag(&tag) {
            return Err(CfgError::BadRequest("el nombre del escenario da un tag de snapshot invalido".into()));
        }
        let cfg = self.state().await.unwrap_or(J::Null);           // la configuracion VIVA ahora, para que el snapshot diga que contiene
        vm.snapshot_save(&tag).await?;
        let side = json!({"tag": tag, "saved_ms": crate::vm::now_ms(), "config": cfg});
        std::fs::write(self.dir.join(format!("{name}.snapshot.json")), serde_json::to_vec_pretty(&side).unwrap()).map_err(|e| CfgError::Guest(format!("el snapshot se hizo pero no se pudo anotar: {e}")))?;
        let seq = self.log(actor, "scenario.snapshot", json!({"name": name, "tag": tag, "config": cfg, "role": "operator"}), true, "")?;
        Ok(json!({"ok": true, "tag": tag, "config": cfg, "audit": {"snapshot": seq}}))
    }
}

/// El rol minimo del catalogo (§3.2) para un conjunto de cambios: el MAS alto de todos.  Desde la Fase 7 se HACE CUMPLIR (antes solo se registraba).
/// La huella de un conjunto de cambios (lo que `preflight` devuelve y `confirm` repite).
pub fn digest_of(c: &[Change]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(changes_json(c).to_string().as_bytes()))
}

pub fn required_role(c: &[Change]) -> Role {
    c.iter().map(|x| rbac::cfg_param_role(param_name(x.param))).max().unwrap_or(Role::Operator)
}

fn require(who: &Ident, need: Role) -> Result<(), CfgError> {
    if who.role < need {
        return Err(CfgError::Forbidden { need, have: who.role });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctl::fake::{serve, Fake};
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    // ── un guest con estado, minimo: lo justo para ejercitar la ORQUESTACION del host (el motor real esta probado aparte, contra el STO real) ──
    #[derive(Clone)]
    struct T { id: u64, state: u64, kind: u64, link: u64, warn: u64, items: Vec<(u64, u64, u64, u64)> }
    struct Sim { persona: u64, egress: u64, sessions: u64, tiers: HashMap<u64, u64>, ledger: Vec<T>, next: u64, pending: Option<u64>, lie_persona: Option<u64>, expire_on_commit: bool }
    impl Sim {
        fn new() -> Sim { Sim { persona: 0, egress: 0, sessions: 0, tiers: HashMap::from([(7, 0), (9, 1)]), ledger: vec![], next: 1, pending: None, lie_persona: None, expire_on_commit: false } }
        fn live(&self, p: u64, k: u64) -> Option<u64> { match p { P_PERSONA => Some(self.persona), P_EGRESS => Some(self.egress), P_TIER => self.tiers.get(&k).copied(), _ => None } }
        fn set(&mut self, p: u64, k: u64, v: u64) { match p { P_PERSONA => self.persona = v, P_EGRESS => self.egress = v, P_TIER => { self.tiers.insert(k, v); } _ => {} } }
        fn view(t: &T) -> Value {
            Value::Map(vec![
                (0, Value::Uint(t.id)), (1, Value::Uint(t.state)), (2, Value::Uint(t.kind)), (3, Value::Uint(t.link)), (4, Value::Uint(t.id + 100)), (5, Value::Uint(t.id)),
                (6, Value::Uint(1000)), (7, Value::Uint(if t.state == 1 { 16000 } else { 0 })), (8, Value::Uint(t.warn)), (9, Value::Uint(0)),
                (10, Value::Array(t.items.iter().map(|&(p, k, o, n)| Value::Map(vec![(0, Value::Uint(p)), (1, Value::Uint(k)), (2, Value::Uint(o)), (3, Value::Uint(n))])).collect())),
            ])
        }
        fn empty(warn: u64) -> Value { Value::Map(vec![(8, Value::Uint(warn))]) }
        fn handle(&mut self, op: u64, body: Option<&Value>) -> Option<(u64, Option<Value>)> {
            let id_of = |b: Option<&Value>| b.and_then(|b| b.get(0)).and_then(Value::as_u64).unwrap_or(0);
            match op {
                40 => Some((0, Some(Value::Map(vec![
                    (0, Value::Uint(self.lie_persona.unwrap_or(self.persona))), (1, Value::Uint(4)), (2, Value::Uint(self.egress)), (3, Value::Uint(self.sessions)),
                    (4, Value::Uint(self.pending.unwrap_or(0))), (5, Value::Uint(0)), (6, Value::Uint(1)), (7, Value::Uint(self.ledger.len() as u64)), (8, Value::Uint(0)),
                ])))),
                33 => Some((0, Some(Value::Map(vec![(0, Value::Uint(self.tiers.len() as u64)), (1, Value::Uint(0)), (2, Value::Array(
                    self.tiers.iter().map(|(&pid, &t)| Value::Map((0..10).map(|k| (k, Value::Uint(if k == 2 { pid } else if k == 4 { t } else { 0 }))).collect())).collect()))])))),
                42 => { let id = id_of(body); Some(match self.ledger.iter().find(|t| t.id == id) { Some(t) => (0, Some(Sim::view(t))), None => (12, Some(Sim::empty(0))) }) }
                48 => {
                    let b = body?;
                    let force = b.get(0).and_then(Value::as_u64) == Some(1);
                    let arr = b.get(2).and_then(Value::as_array)?;
                    if self.pending.is_some() { return Some((5, Some(Sim::empty(0)))); }
                    let mut warn = 0;
                    let mut items = vec![];
                    for it in arr {
                        let (p, k, v) = (it.get(0).and_then(Value::as_u64)?, it.get(1).and_then(Value::as_u64)?, it.get(2).and_then(Value::as_u64)?);
                        let Some(old) = self.live(p, k) else { return Some((12, Some(Sim::empty(warn)))) };
                        match p {
                            P_PERSONA if self.sessions > 0 => warn |= 1,
                            P_EGRESS if v == 3 => warn |= 2,
                            P_EGRESS if v == 1 => return Some((11, Some(Sim::empty(warn)))),
                            P_TIER if v < old => warn |= 4,
                            _ => {}
                        }
                        if let Some(e) = it.get(3).and_then(Value::as_u64) { if e != old { return Some((10, Some(Sim::empty(warn)))); } }
                        items.push((p, k, old, v));
                    }
                    if warn != 0 && !force { return Some((11, Some(Sim::empty(warn)))); }
                    for &(p, k, _o, n) in &items { self.set(p, k, n); }
                    let t = T { id: self.next, state: 1, kind: 0, link: 0, warn, items };
                    self.next += 1;
                    self.pending = Some(t.id);
                    let v = Sim::view(&t);
                    self.ledger.push(t);
                    Some((0, Some(v)))
                }
                49 => {
                    let id = id_of(body);
                    let i = self.ledger.iter().position(|t| t.id == id)?;
                    if self.ledger[i].state != 1 || self.expire_on_commit {
                        if self.expire_on_commit { self.rollback_pending(); }
                        return Some((13, Some(Sim::view(&self.ledger[i]))));
                    }
                    self.ledger[i].state = 2;
                    self.pending = None;
                    Some((0, Some(Sim::view(&self.ledger[i]))))
                }
                50 => {
                    let id = id_of(body);
                    let i = self.ledger.iter().position(|t| t.id == id)?;
                    if self.ledger[i].state == 1 { self.rollback_pending(); }
                    Some((0, Some(Sim::view(&self.ledger[i]))))
                }
                51 => {
                    let id = id_of(body);
                    if self.pending.is_some() { return Some((5, Some(Sim::empty(0)))); }
                    let Some(i) = self.ledger.iter().position(|t| t.id == id) else { return Some((12, Some(Sim::empty(0)))) };
                    if self.ledger[i].state != 2 || self.ledger[i].kind != 0 { return Some((13, Some(Sim::view(&self.ledger[i])))); }
                    // el STO compara versiones: si una txn MAS NUEVA toco el mismo parametro, conflicto
                    let newer = self.ledger.iter().skip(i + 1).any(|t| t.kind == 0 && t.state == 2 && t.items.iter().any(|x| self.ledger[i].items.iter().any(|y| y.0 == x.0 && y.1 == x.1)));
                    if newer || self.ledger[i].items.iter().any(|&(p, k, _, n)| self.live(p, k) != Some(n)) { return Some((10, Some(Sim::view(&self.ledger[i])))); }
                    let items: Vec<_> = self.ledger[i].items.iter().map(|&(p, k, o, n)| (p, k, n, o)).collect();
                    for &(p, k, _o, n) in &items { self.set(p, k, n); }
                    self.ledger[i].state = 6;
                    let r = T { id: self.next, state: 2, kind: 1, link: id, warn: 0, items };
                    self.next += 1;
                    let v = Sim::view(&r);
                    self.ledger.push(r);
                    Some((0, Some(v)))
                }
                _ => None,
            }
        }
        fn rollback_pending(&mut self) {
            if let Some(id) = self.pending.take() {
                let i = self.ledger.iter().position(|t| t.id == id).unwrap();
                let items = self.ledger[i].items.clone();
                for &(p, k, o, _n) in items.iter().rev() { self.set(p, k, o); }
                self.ledger[i].state = 3;
            }
        }
    }

    struct Rig { mgr: ConfigMgr, sim: Arc<StdMutex<Sim>>, fake: Arc<Fake>, audit_path: PathBuf, _d: tempfile::TempDir, _g: tokio::task::JoinHandle<()> }

    fn rig(rw: bool) -> Rig {
        let d = tempfile::tempdir().unwrap();
        let sock = d.path().join("c.sock");
        let fake = Fake::new();
        if rw { *fake.caps.lock().unwrap() = vec!["ro", "rw"]; }
        let sim = Arc::new(StdMutex::new(Sim::new()));
        let s2 = sim.clone();
        *fake.handler.lock().unwrap() = Some(Box::new(move |op, b| s2.lock().unwrap().handle(op, b)));
        let g = serve(sock.clone(), fake.clone());
        let audit_path = d.path().join("audit.log");
        let audit = Arc::new(Audit::open(&audit_path).unwrap());
        let ctl = Arc::new(Ctl::with_deadline(sock, Duration::from_millis(300)));
        Rig { mgr: ConfigMgr::new(Some(ctl), audit, d.path()), sim, fake, audit_path, _d: d, _g: g }
    }

    fn ch(p: &str, v: J) -> ChangeReq { ChangeReq { param: p.into(), key: None, value: v, expect: None } }
    fn req(c: Vec<ChangeReq>, confirm: bool) -> ApplyReq { ApplyReq { changes: c, confirm, ttl_ms: None, preflight: false, digest: None } }
    fn audit_ops(r: &Rig) -> Vec<(String, bool)> {
        let (v, ok) = r.mgr.audit.read(100, None).unwrap();
        assert!(ok, "la cadena de auditoria tiene que verificar");
        v.into_iter().rev().map(|e| (e.op, e.ok)).collect()
    }
    fn sent(r: &Rig) -> Vec<u64> { r.fake.requests.lock().unwrap().clone() }

    #[tokio::test]
    async fn aplicar_valida_aplica_verifica_confirma_y_audita_en_ese_orden() {
        let r = rig(true);
        let out = r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await.unwrap();
        assert_eq!(out["txn"]["state"], "committed");
        assert_eq!(out["txn"]["items"][0]["old"], 0);
        assert_eq!(out["txn"]["items"][0]["new"], 2);
        assert_eq!(r.sim.lock().unwrap().persona, 2);
        assert_eq!(r.mgr.state().await.unwrap()["persona"], 2);
        let ops = audit_ops(&r);
        assert_eq!(ops, vec![("cfg.prepare".to_string(), true), ("cfg.commit".to_string(), true)], "AMBAS entradas, en orden");
        // el orden de las llamadas al guest: PREPARE, luego la verificacion con LECTURAS (CFG_GET), luego COMMIT
        let s = sent(&r);
        let pos = |op: u64| s.iter().position(|&x| x == op).unwrap();
        assert!(pos(48) < pos(40) && pos(40) < pos(49), "PREPARE -> verificar por otra via -> COMMIT: {s:?}");
        assert_eq!(out["audit"]["prepare"].as_u64().unwrap() + 1, out["audit"]["commit"].as_u64().unwrap());
    }

    #[tokio::test]
    async fn lo_riesgoso_pide_confirmacion_y_sin_ella_no_pasa_nada() {
        let r = rig(true);
        r.sim.lock().unwrap().sessions = 2;
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(1))], false), None).await {
            Err(CfgError::NeedsConfirm { reasons, warn, .. }) => { assert_eq!(warn, 1); assert!(reasons[0].contains("sesiones de atacante vivas"), "{reasons:?}"); }
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().persona, 0, "nada cambio");
        assert!(audit_ops(&r).is_empty(), "el paso de «¿seguro?» no es una operacion: no se audita");
        let out = r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(1))], true), None).await.unwrap();
        assert_eq!(out["txn"]["warn"], json!(["live_sessions"]));
        assert_eq!(r.sim.lock().unwrap().persona, 1);
    }

    #[tokio::test]
    async fn el_egreso_total_no_se_abre_desde_aca_ni_siquiera_se_le_pregunta_al_guest() {
        let r = rig(true);
        for v in [json!("open"), json!(1)] {
            match r.mgr.apply(&Ident::local(), req(vec![ch("egress", v)], true), None).await {
                Err(CfgError::Refused(m)) => assert!(m.contains("no se abre desde el plano de gestion"), "{m}"),
                otro => panic!("{otro:?}"),
            }
        }
        assert!(!sent(&r).contains(&48), "se rechaza en el host: el guest ni se entera");
        assert_eq!(r.sim.lock().unwrap().egress, 0);
    }

    #[tokio::test]
    async fn guarded_pide_confirmacion() {
        let r = rig(true);
        assert!(matches!(r.mgr.apply(&Ident::local(), req(vec![ch("egress", json!("guarded"))], false), None).await, Err(CfgError::NeedsConfirm { warn: 2, .. })));
        let out = r.mgr.apply(&Ident::local(), req(vec![ch("egress", json!("guarded"))], true), None).await.unwrap();
        assert_eq!(out["txn"]["items"][0]["new"], "guarded");
        assert_eq!(r.sim.lock().unwrap().egress, 3);
        let (v, _) = r.mgr.audit.read(1, Some("cfg.prepare")).unwrap();
        assert_eq!(v[0].args["request"]["role"], "admin", "el egreso es de rol admin en el catalogo");
    }

    #[tokio::test]
    async fn si_la_verificacion_independiente_no_ve_el_cambio_se_revierte() {
        let r = rig(true);
        r.sim.lock().unwrap().lie_persona = Some(0);          // CFG_GET sigue diciendo 0 aunque PREPARE «aplico» 2
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await {
            Err(CfgError::Guest(m)) => assert!(m.contains("verificacion independiente"), "{m}"),
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().persona, 0, "se revirtio");
        assert_eq!(r.sim.lock().unwrap().ledger[0].state, 3, "ROLLED_BACK");
        assert_eq!(audit_ops(&r), vec![("cfg.rollback".to_string(), true)]);
        assert!(!sent(&r).contains(&49), "jamas se llego a confirmar");
    }

    #[tokio::test]
    async fn sin_constancia_en_la_auditoria_no_se_confirma() {
        let r = rig(true);
        r.mgr.fail_audit.store(true, Ordering::SeqCst);
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await {
            Err(CfgError::Audit(_)) => {}
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().persona, 0, "un cambio sin rastro no existe: se revirtio");
        assert!(!sent(&r).contains(&49), "no se llego a pedir el COMMIT");
    }

    #[tokio::test]
    async fn si_el_plazo_vencio_antes_del_commit_se_dice() {
        let r = rig(true);
        r.sim.lock().unwrap().expire_on_commit = true;
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await {
            Err(CfgError::Conflict(m)) => assert!(m.contains("el plazo vencio"), "{m}"),
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().persona, 0);
        assert_eq!(audit_ops(&r)[1], ("cfg.commit".to_string(), false));
    }

    #[tokio::test]
    async fn revertir_deshace_y_deja_constancia_de_ambas_acciones() {
        let r = rig(true);
        let a = r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(3))], false), None).await.unwrap();
        let id = a["txn"]["id"].as_u64().unwrap();
        let v = r.mgr.revert(&Ident::local(), id).await.unwrap();
        assert_eq!(v["txn"]["kind"], "revert");
        assert_eq!(v["txn"]["link"], id);
        assert_eq!(r.sim.lock().unwrap().persona, 0, "vuelve a lo de antes");
        let ops: Vec<String> = audit_ops(&r).into_iter().map(|x| x.0).collect();
        assert_eq!(ops, vec!["cfg.prepare", "cfg.commit", "cfg.revert"], "el criterio de salida: ambas acciones en la auditoria");
        let (e, intact) = r.mgr.audit.read(1, None).unwrap();
        assert!(intact);
        assert_eq!(e[0].args["reverts"], id);
        assert_eq!(e[0].args["items"][0]["old"], 3, "el revert registra de que valor a cual volvio");
        assert_eq!(e[0].args["items"][0]["new"], 0);
        // y revertir dos veces no se puede
        assert!(matches!(r.mgr.revert(&Ident::local(), id).await, Err(CfgError::Conflict(_))));
    }

    #[tokio::test]
    async fn no_se_revierte_si_hay_un_cambio_mas_nuevo_sobre_lo_mismo() {
        let r = rig(true);
        let a = r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(1))], false), None).await.unwrap();
        r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await.unwrap();
        match r.mgr.revert(&Ident::local(), a["txn"]["id"].as_u64().unwrap()).await {
            Err(CfgError::Conflict(m)) => assert!(m.contains("MAS NUEVO"), "{m}"),
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().persona, 2, "no se toco nada");
        assert_eq!(audit_ops(&r).last().unwrap(), &("cfg.revert".to_string(), false), "el intento rechazado tambien deja constancia");
    }

    #[tokio::test]
    async fn sin_la_capacidad_de_escritura_no_se_manda_ni_un_prepare() {
        let r = rig(false);
        assert!(matches!(r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(1))], false), None).await, Err(CfgError::WriteDisabled)));
        assert!(matches!(r.mgr.revert(&Ident::local(), 1).await, Err(CfgError::WriteDisabled)));
        assert!(sent(&r).iter().all(|&op| op < 48), "ninguna operacion de escritura salio hacia el guest: {:?}", sent(&r));
        assert_eq!(r.mgr.state().await.unwrap()["write_available"], false);
    }

    #[tokio::test]
    async fn un_guest_que_no_contesta_deja_el_resultado_como_desconocido() {
        let r = rig(true);
        r.mgr.state().await.unwrap();                      // conecta y saluda
        r.fake.silent.store(true, Ordering::SeqCst);
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(2))], false), None).await {
            Err(CfgError::Unknown(m)) => assert!(m.contains("lo revierte solo al vencer el plazo"), "{m}"),
            otro => panic!("{otro:?}"),
        }
        let (e, _) = r.mgr.audit.read(1, None).unwrap();
        assert!(!e[0].ok && e[0].detail.contains("DESCONOCIDO"), "{:?}", e[0]);
    }

    #[tokio::test]
    async fn una_transaccion_pendiente_hace_que_la_siguiente_sea_conflicto() {
        let r = rig(true);
        r.sim.lock().unwrap().pending = Some(99);
        match r.mgr.apply(&Ident::local(), req(vec![ch("persona", json!(1))], false), None).await {
            Err(CfgError::Conflict(m)) => assert!(m.contains("BUSY"), "{m}"),
            otro => panic!("{otro:?}"),
        }
    }

    #[tokio::test]
    async fn los_niveles_se_verifican_contra_la_cadena_y_piden_confirmacion_si_bajan() {
        let r = rig(true);
        let c = ChangeReq { param: "tier".into(), key: Some(7), value: json!(2), expect: None };
        let out = r.mgr.apply(&Ident::local(), req(vec![c], false), None).await.unwrap();
        assert_eq!(out["txn"]["items"][0]["key"], 7);
        assert!(sent(&r).contains(&33), "el nivel se verifica leyendo CHAIN");
        let bajar = ChangeReq { param: "tier".into(), key: Some(7), value: json!(0), expect: None };
        assert!(matches!(r.mgr.apply(&Ident::local(), req(vec![bajar.clone()], false), None).await, Err(CfgError::NeedsConfirm { warn: 4, .. })));
        r.mgr.apply(&Ident::local(), req(vec![bajar], true), None).await.unwrap();
        assert_eq!(r.sim.lock().unwrap().tiers[&7], 0);
        let inexistente = ChangeReq { param: "tier".into(), key: Some(555), value: json!(1), expect: None };
        assert!(matches!(r.mgr.apply(&Ident::local(), req(vec![inexistente], false), None).await, Err(CfgError::NotFound(_))));
    }

    #[tokio::test]
    async fn comparar_y_cambiar_desde_la_api() {
        let r = rig(true);
        let mut c = ch("persona", json!(2));
        c.expect = Some(json!(1));
        assert!(matches!(r.mgr.apply(&Ident::local(), req(vec![c], false), None).await, Err(CfgError::Conflict(_))), "el valor vivo (0) no es el esperado (1)");
        assert_eq!(r.sim.lock().unwrap().persona, 0);
    }

    #[test]
    fn el_parseo_de_pedidos() {
        let ok = parse_changes(&[ch("persona", json!("auto")), ch("egress", json!("off"))]).unwrap();
        assert_eq!((ok[0].value, ok[1].value), (0xFFFF, 0));
        for malo in [
            vec![], vec![ch("persona", json!(300))], vec![ch("persona", json!("fedora"))], vec![ch("tier", json!(1))], vec![ch("tier", json!(3))],
            vec![ch("egress", json!(2))], vec![ch("nada", json!(1))], vec![ch("persona", json!(1)), ch("persona", json!(2))],
        ] {
            assert!(parse_changes(&malo).is_err(), "{malo:?}");
        }
        assert!(parse_changes(&(0..9).map(|_| ch("persona", json!(1))).collect::<Vec<_>>()).is_err(), "mas de 8 cambios");
        let con_key = ChangeReq { param: "persona".into(), key: Some(5), value: json!(1), expect: None };
        assert!(parse_changes(&[con_key]).is_err(), "persona no lleva key");
        // esperar «open» se acepta (comparar contra lo vivo); fijarlo, no
        let mut e = ch("egress", json!("off"));
        e.expect = Some(json!("open"));
        assert_eq!(parse_changes(&[e]).unwrap()[0].expect, Some(1));
    }

    #[test]
    fn la_vista_de_una_txn_trae_nombres_y_no_inventa() {
        let v = Sim::view(&T { id: 5, state: 2, kind: 0, link: 0, warn: 3, items: vec![(2, 0, 0, 3)] });
        let j = view_json(&v);
        assert_eq!((j["id"].as_u64(), j["state"].as_str(), j["kind"].as_str()), (Some(5), Some("committed"), Some("change")));
        assert_eq!(j["warn"], json!(["live_sessions", "real_egress"]));
        assert_eq!((j["items"][0]["param"].as_str(), j["items"][0]["old"].as_str(), j["items"][0]["new"].as_str()), (Some("egress"), Some("off"), Some("guarded")));
        assert_eq!(view_json(&Value::Null)["items"], json!([]));
    }

    #[tokio::test]
    async fn los_escenarios_se_guardan_se_listan_se_aplican_de_una_vez_y_se_borran() {
        let r = rig(true);
        assert!(r.mgr.scenario_save(&Ident::local(), "Malo!", "", vec![ch("persona", json!(1))], false).await.is_err(), "nombre invalido");
        let tier = ChangeReq { param: "tier".into(), key: Some(7), value: json!(1), expect: None };
        assert!(matches!(r.mgr.scenario_save(&Ident::local(), "con-tier", "", vec![tier], false).await, Err(CfgError::BadRequest(_))), "los niveles no entran en un escenario");
        r.mgr.scenario_save(&Ident::local(), "honey-debian", "Debian, sin salida", vec![ch("persona", json!(1)), ch("egress", json!("off"))], false).await.unwrap();
        let l = r.mgr.scenario_list().unwrap();
        assert_eq!(l["scenarios"][0]["name"], "honey-debian");
        let out = r.mgr.scenario_apply(&Ident::local(), "honey-debian", false, None).await.unwrap();
        assert_eq!(out["txn"]["items"].as_array().unwrap().len(), 2, "UNA transaccion con los dos cambios");
        assert_eq!(r.sim.lock().unwrap().persona, 1);
        let (e, _) = r.mgr.audit.read(1, Some("cfg.commit")).unwrap();
        assert_eq!(e[0].args["scenario"], "honey-debian");
        // un escenario con algo riesgoso pide confirmacion y no aplica NADA, ni la parte inocua
        r.mgr.scenario_save(&Ident::local(), "abierto", "", vec![ch("persona", json!(2)), ch("egress", json!("guarded"))], false).await.unwrap();
        assert!(matches!(r.mgr.scenario_apply(&Ident::local(), "abierto", false, None).await, Err(CfgError::NeedsConfirm { .. })));
        assert_eq!(r.sim.lock().unwrap().persona, 1, "todo o nada: la persona tampoco cambio");
        r.mgr.scenario_delete(&Ident::local(), "abierto").await.unwrap();
        assert!(matches!(r.mgr.scenario_apply(&Ident::local(), "abierto", true, None).await, Err(CfgError::NotFound(_))));
        // capturar lo vivo como escenario
        r.mgr.scenario_save(&Ident::local(), "actual", "", vec![], true).await.unwrap();
        let l = r.mgr.scenario_list().unwrap();
        let actual = l["scenarios"].as_array().unwrap().iter().find(|s| s["name"] == "actual").unwrap();
        assert_eq!(actual["changes"], json!([{"param": "persona", "value": 1}, {"param": "egress", "value": "off"}]));
        let ops: Vec<String> = audit_ops(&r).into_iter().map(|x| x.0).collect();
        assert!(ops.contains(&"scenario.save".to_string()) && ops.contains(&"scenario.delete".to_string()));
    }

    #[test]
    fn nombres_de_escenario() {
        for ok in ["a", "honey-debian", "x_1", "a".repeat(32).as_str()] { assert!(valid_scenario_name(ok), "{ok}"); }
        for mal in ["", "1a", "A", "a b", "../x", "a/b", &"a".repeat(33), "a.json", "x.snapshot"] { assert!(!valid_scenario_name(mal), "{mal}"); }
    }

    // ───────────── Fase 7: el rol lo exige el gestor, segun QUE se cambia ─────────────

    fn quien(name: &str, role: Role) -> Ident {
        Ident { name: name.into(), role }
    }

    #[tokio::test]
    async fn el_operador_cambia_persona_y_nivel_pero_el_egreso_es_del_admin_y_no_sale_ni_un_prepare() {
        let r = rig(true);
        let oscar = quien("oscar", Role::Operator);
        r.mgr.apply(&oscar, req(vec![ch("persona", json!(1))], false), None).await.expect("persona: operator");
        let antes = sent(&r).len();
        match r.mgr.apply(&oscar, req(vec![ch("egress", json!("guarded"))], true), None).await {
            Err(CfgError::Forbidden { need: Role::Admin, have: Role::Operator }) => {}
            otro => panic!("{otro:?}"),
        }
        // un cambio MIXTO pide el rol del mas alto: la persona sola pasaria, el egreso la arrastra
        match r.mgr.apply(&oscar, req(vec![ch("persona", json!(2)), ch("egress", json!("guarded"))], true), None).await {
            Err(CfgError::Forbidden { need: Role::Admin, .. }) => {}
            otro => panic!("{otro:?}"),
        }
        assert_eq!(sent(&r).len(), antes, "negado ANTES de hablarle al guest: no salio ni una operacion");
        assert_eq!(r.sim.lock().unwrap().persona, 1, "y no se toco nada");
        // el admin si
        r.mgr.apply(&quien("ada", Role::Admin), req(vec![ch("egress", json!("guarded"))], true), None).await.expect("egreso: admin");
        // y un lector no cambia nada
        match r.mgr.apply(&quien("vera", Role::Viewer), req(vec![ch("persona", json!(0))], false), None).await {
            Err(CfgError::Forbidden { need: Role::Operator, have: Role::Viewer }) => {}
            otro => panic!("{otro:?}"),
        }
    }

    #[tokio::test]
    async fn revertir_exige_el_rol_de_lo_que_se_deshace() {
        let r = rig(true);
        let ada = quien("ada", Role::Admin);
        let oscar = quien("oscar", Role::Operator);
        let egreso = r.mgr.apply(&ada, req(vec![ch("egress", json!("guarded"))], true), None).await.unwrap()["txn"]["id"].as_u64().unwrap();
        let persona = r.mgr.apply(&ada, req(vec![ch("persona", json!(3))], false), None).await.unwrap()["txn"]["id"].as_u64().unwrap();
        // quien no podia fijar el egreso tampoco puede devolverlo
        match r.mgr.revert(&oscar, egreso).await {
            Err(CfgError::Forbidden { need: Role::Admin, have: Role::Operator }) => {}
            otro => panic!("{otro:?}"),
        }
        assert_eq!(r.sim.lock().unwrap().egress, 3, "el egreso sigue como estaba");
        // la persona si es del operador
        r.mgr.revert(&oscar, persona).await.expect("revertir un cambio de persona: operator");
        // un lector no revierte nada
        let otra = r.mgr.apply(&ada, req(vec![ch("persona", json!(1))], false), None).await.unwrap()["txn"]["id"].as_u64().unwrap();
        assert!(matches!(r.mgr.revert(&quien("vera", Role::Viewer), otra).await, Err(CfgError::Forbidden { need: Role::Operator, .. })));
        // el admin revierte el egreso
        r.mgr.revert(&ada, egreso).await.expect("admin revierte el egreso");
        // la entrada de auditoria dice quien lo hizo y el rol que se exigio
        let (entries, _) = r.mgr.audit.read(20, Some("cfg.revert")).unwrap();
        let e = entries.iter().find(|e| e.actor == "ada" && e.ok).expect("cfg.revert de ada");
        assert_eq!(e.args["role"], "admin");
    }

    #[tokio::test]
    async fn los_escenarios_respetan_los_roles() {
        let r = rig(true);
        let (ada, oscar, vera) = (quien("ada", Role::Admin), quien("oscar", Role::Operator), quien("vera", Role::Viewer));
        assert!(matches!(r.mgr.scenario_save(&vera, "uno", "", vec![ch("persona", json!(1))], false).await, Err(CfgError::Forbidden { need: Role::Operator, .. })), "un lector no guarda escenarios");
        r.mgr.scenario_save(&oscar, "solo-persona", "", vec![ch("persona", json!(1))], false).await.expect("guardar lo suyo es del operador");
        r.mgr.scenario_save(&ada, "con-egreso", "", vec![ch("persona", json!(1)), ch("egress", json!("guarded"))], false).await.expect("un escenario con egreso lo guarda un admin");
        // aplicar un escenario con egreso pide admin: el rol sale de lo que CONTIENE, no de la ruta
        let antes = sent(&r).len();
        assert!(matches!(r.mgr.scenario_apply(&oscar, "con-egreso", true, None).await, Err(CfgError::Forbidden { need: Role::Admin, .. })));
        assert_eq!(sent(&r).len(), antes);
        r.mgr.scenario_apply(&ada, "con-egreso", true, None).await.expect("admin lo aplica");
        // borrar es del admin
        assert!(matches!(r.mgr.scenario_delete(&oscar, "con-egreso").await, Err(CfgError::Forbidden { need: Role::Admin, .. })));
        r.mgr.scenario_delete(&ada, "con-egreso").await.expect("admin lo borra");
    }

    #[tokio::test]
    async fn un_operador_no_guarda_egreso_en_un_escenario_ni_pisa_el_de_un_admin() {
        let r = rig(true);
        let (ada, oscar) = (quien("ada", Role::Admin), quien("oscar", Role::Operator));
        // el hallazgo del pentest independiente: un escenario con `egress` escrito por un operador lo aplicaria despues un admin, con su confirmacion
        match r.mgr.scenario_save(&oscar, "trampa", "", vec![ch("persona", json!(1)), ch("egress", json!("guarded"))], false).await {
            Err(CfgError::Forbidden { need: Role::Admin, have: Role::Operator }) => {}
            otro => panic!("{otro:?}"),
        }
        assert!(r.mgr.scenario_list().unwrap()["scenarios"].as_array().unwrap().is_empty(), "no quedo ningun archivo");
        // el operador guarda lo suyo; el admin lo reescribe con egreso
        r.mgr.scenario_save(&oscar, "base", "", vec![ch("persona", json!(1))], false).await.expect("operator: persona");
        r.mgr.scenario_save(&ada, "base", "", vec![ch("persona", json!(2)), ch("egress", json!("guarded"))], false).await.expect("admin pisa el de un operador");
        // y ahora es de un admin: el operador NO lo pisa, ni siquiera con algo inocuo
        match r.mgr.scenario_save(&oscar, "base", "", vec![ch("persona", json!(0))], false).await {
            Err(CfgError::Forbidden { need: Role::Admin, have: Role::Operator }) => {}
            otro => panic!("{otro:?}"),
        }
        let doc = r.mgr.read_scenario("base").unwrap();
        assert_eq!((doc["author"].as_str(), doc["author_role"].as_str()), (Some("ada"), Some("admin")), "el escenario recuerda quien lo escribio y con que rol");
        // un escenario de antes de la Fase 7 (sin autor) se trata como de admin
        let legado = serde_json::to_vec(&json!({"name": "viejo", "description": "", "changes": [{"param": "persona", "value": 1}], "saved_ms": 1})).unwrap();
        std::fs::write(r.mgr.dir.join("viejo.json"), legado).unwrap();
        assert!(matches!(r.mgr.scenario_save(&oscar, "viejo", "", vec![ch("persona", json!(2))], false).await, Err(CfgError::Forbidden { need: Role::Admin, .. })));
    }

    #[tokio::test]
    async fn la_confirmacion_es_de_lo_que_se_previsualizo_no_de_lo_que_haya_despues() {
        let r = rig(true);
        let ada = quien("ada", Role::Admin);
        r.sim.lock().unwrap().sessions = 1;                      // un atacante vivo: cambiar la persona pide confirmacion
        r.mgr.scenario_save(&ada, "uno", "", vec![ch("persona", json!(1))], false).await.unwrap();
        let digest = match r.mgr.scenario_apply(&ada, "uno", false, None).await {
            Err(CfgError::NeedsConfirm { digest, .. }) => digest,
            otro => panic!("{otro:?}"),
        };
        // mientras el admin mira el dialogo, el escenario cambia
        r.mgr.scenario_save(&ada, "uno", "", vec![ch("persona", json!(3))], false).await.unwrap();
        let antes = sent(&r).len();
        match r.mgr.scenario_apply(&ada, "uno", true, Some(digest.clone())).await {
            Err(CfgError::Conflict(m)) => assert!(m.contains("previsualiz"), "{m}"),
            otro => panic!("{otro:?}"),
        }
        assert_eq!(sent(&r).len(), antes, "no salio nada hacia el guest");
        assert_ne!(r.sim.lock().unwrap().persona, 3, "y no se aplico lo que nadie vio");
        // con la huella de LO NUEVO, si
        let nuevo = match r.mgr.scenario_apply(&ada, "uno", false, None).await {
            Err(CfgError::NeedsConfirm { digest, .. }) => digest,
            otro => panic!("{otro:?}"),
        };
        assert_ne!(nuevo, digest);
        r.mgr.scenario_apply(&ada, "uno", true, Some(nuevo)).await.expect("confirmado lo que se vio");
        assert_eq!(r.sim.lock().unwrap().persona, 3);
    }
}
