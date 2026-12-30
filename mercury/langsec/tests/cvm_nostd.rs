// Comprueba que la maquina, el cargador CVM1 y SHA-256 compilan como crate no_std sin unsafe.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code)]
include!(env!("COMIC_VM"));
