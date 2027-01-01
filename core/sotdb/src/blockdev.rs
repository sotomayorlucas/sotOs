// SPDX-License-Identifier: MIT
//! La única puerta de sotDB hacia el almacenamiento: tres primitivas.
//!
//! El núcleo no conoce archivos, `fsync` ni virtio. Quien lo aloja le da algo
//! que cumpla este contrato: en el host, `adapters/file_dev.rs`; en las
//! pruebas, el disco hostil de `tests/simdisk.rs`; en el sistema, el PD
//! `sotfs`, a través de `ffi/` (sus tres funciones `sotdb_dev_*`).

use crate::format::Page;

/// Error del dispositivo. No lleva detalle: el núcleo no puede hacer nada
/// distinto según la causa, y el adaptador es quien la conoce y la cuenta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevError;

pub trait BlockDev {
    /// Lee la página `page_no` entera. Debe devolver lo último escrito en esa
    /// página por `write_page`, se haya hecho `barrier` o no.
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError>;

    /// Encola la escritura de una página entera. Hasta el próximo `barrier`
    /// no hay ninguna promesa de durabilidad ni de orden entre escrituras.
    fn write_page(&mut self, page_no: u64, buf: &Page) -> Result<(), DevError>;

    /// Vuelve cuando todo lo escrito antes está en medio estable. Es la única
    /// promesa de la que depende la atomicidad del commit: un dispositivo que
    /// devuelve `Ok` sin haber persistido rompe sotDB y sotDB no lo detecta.
    fn barrier(&mut self) -> Result<(), DevError>;
}

/// Un dispositivo prestado también es un dispositivo: quien aloja a sotDB
/// puede conservar el suyo y pasar `&mut`.
impl<T: BlockDev + ?Sized> BlockDev for &mut T {
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError> {
        (**self).read_page(page_no, buf)
    }

    fn write_page(&mut self, page_no: u64, buf: &Page) -> Result<(), DevError> {
        (**self).write_page(page_no, buf)
    }

    fn barrier(&mut self) -> Result<(), DevError> {
        (**self).barrier()
    }
}
