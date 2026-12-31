// SPDX-License-Identifier: MIT
//! Adaptador de host: un archivo como dispositivo de bloques de sotDB.
//!
//! Está fuera del núcleo a propósito: es el único lugar de sotDB que usa
//! `std` y llamadas de archivo. Traduce las tres primitivas así:
//!   read_page  -> lectura posicional de 4096 bytes (más allá del final: ceros)
//!   write_page -> escritura posicional de 4096 bytes
//!   barrier    -> `sync_data` (fdatasync)
//!
//! Qué no hace: no usa `O_DIRECT` ni `io_uring`, no bloquea el archivo contra
//! otro proceso, y la durabilidad real depende de que el sistema de archivos
//! y el disco de abajo cumplan `fdatasync`.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;

use sotdb::{BlockDev, DevError, Page, PAGE_SIZE};

pub struct FileDev {
    file: File,
}

impl FileDev {
    /// Abre el archivo para lectura y escritura, creándolo si no existe.
    pub fn open(path: &Path) -> io::Result<FileDev> {
        let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        Ok(FileDev { file })
    }
}

fn offset_of(page_no: u64) -> Result<u64, DevError> {
    page_no.checked_mul(PAGE_SIZE as u64).ok_or(DevError)
}

impl BlockDev for FileDev {
    fn read_page(&mut self, page_no: u64, buf: &mut Page) -> Result<(), DevError> {
        let offset = offset_of(page_no)?;
        let mut filled = 0;
        while filled < PAGE_SIZE {
            match self.file.read_at(&mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(DevError),
            }
        }
        buf[filled..].fill(0);
        Ok(())
    }

    fn write_page(&mut self, page_no: u64, buf: &Page) -> Result<(), DevError> {
        self.file.write_all_at(buf, offset_of(page_no)?).map_err(|_| DevError)
    }

    fn barrier(&mut self) -> Result<(), DevError> {
        self.file.sync_data().map_err(|_| DevError)
    }
}
