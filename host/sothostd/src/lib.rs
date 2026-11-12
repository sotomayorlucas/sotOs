//! sothostd · daemon del host del plano de gestion de sotOs (Fase 1 del roadmap).
//!
//! Envuelve la VM (QEMU por QMP), sirve la consola web y deja un log de auditoria con hash encadenado.  Los
//! contratos que cumple estan en `docs/management-plane.md`; el modelo de amenaza, en §2.

pub mod api;
pub mod audit;
pub mod auth;
pub mod cfgtx;
pub mod config;
pub mod ctl;
pub mod ctl_proto;
pub mod designer;
pub mod fleet;
pub mod console;
pub mod qmp;
pub mod rbac;
pub mod sanitize;
pub mod telemetry;
pub mod textview;
pub mod vm;
