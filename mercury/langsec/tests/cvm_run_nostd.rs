// Comprueba que la ruta caliente (cvm/vm_run.rs) compila sola, sin el verificador, el cargador ni SHA-256.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]
pub mod cvm {
    pub mod vm_run {
        include!(env!("COMIC_VM_RUN"));
    }
}
