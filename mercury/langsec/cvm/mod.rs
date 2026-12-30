// comic-vm en tres modulos. Las pruebas y el kernel incluyen ESTE archivo dentro de un modulo:
//     mod cvm { include!(".../cvm/mod.rs"); }
//   vm_run     ruta caliente del IPC: interprete
//   vm_verify  plano de control: verify() y cvm_load()
//   sha256     plano de control: identidad del contenedor
// El crate que lo incluye pone #![no_std] y #![forbid(unsafe_code)] (tests/cvm_nostd.rs).
pub mod vm_run {
    include!("vm_run.rs");
}
pub mod sha256 {
    include!("sha256.rs");
}
pub mod vm_verify {
    use super::sha256::sha256;
    use super::vm_run::*;
    include!("vm_verify.rs");
}
pub use sha256::sha256;
pub use vm_run::*;
pub use vm_verify::*;
