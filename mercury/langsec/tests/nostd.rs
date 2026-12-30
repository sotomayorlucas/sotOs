// Compila el modulo generado como crate no_std sin unsafe: si usara std, alloc o unsafe, no compila.
#![no_std]
#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]
pub mod g {
    include!(env!("COMIC_GEN"));
}
