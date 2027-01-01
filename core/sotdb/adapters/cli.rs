// SPDX-License-Identifier: MIT
//! `sotdb-cli`: sotDB sobre un archivo, desde la línea de comandos del host.
//!
//! Es una herramienta de desarrollo para mirar y tocar una base a mano. Cada
//! invocación abre el archivo, hace una sola cosa (las escrituras, en una
//! transacción propia) y sale. Claves y valores son los bytes del argumento.
//!
//!   sotdb-cli <archivo> format <páginas>
//!   sotdb-cli <archivo> put <clave> <valor>
//!   sotdb-cli <archivo> get <clave>
//!   sotdb-cli <archivo> del <clave>
//!   sotdb-cli <archivo> scan [desde]
//!   sotdb-cli <archivo> stat
//!
//! No es parte del núcleo ni del sistema que arranca.

mod file_dev;

use std::path::Path;
use std::process::ExitCode;

use file_dev::FileDev;
use sotdb::{Db, Error, Sha256, KEY_MAX, VAL_MAX};

type FileDb = Db<FileDev, Sha256>;

const USAGE: &str =
    "uso: sotdb-cli <archivo> format <páginas> | put <clave> <valor> | get <clave> | del <clave> \
     | scan [desde] | stat";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("sotdb-cli: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<(), String> {
    match words {
        [file, "format", pages] => format(file, pages),
        [file, "put", key, val] => put(file, key.as_bytes(), val.as_bytes()),
        [file, "get", key] => get(file, key.as_bytes()),
        [file, "del", key] => del(file, key.as_bytes()),
        [file, "scan"] => scan(file, b""),
        [file, "scan", from] => scan(file, from.as_bytes()),
        [file, "stat"] => stat(file),
        _ => Err(USAGE.to_string()),
    }
}

fn device(file: &str) -> Result<FileDev, String> {
    FileDev::open(Path::new(file)).map_err(|e| format!("{file}: {e}"))
}

/// Abre la base. El tope de páginas no se guarda en el formato: acá se usa
/// uno fijo y generoso (4 GiB), porque un archivo crece solo.
fn open(file: &str) -> Result<FileDb, String> {
    const MAX_PAGES: u64 = 1 << 20;
    Db::open(device(file)?, MAX_PAGES).map_err(explain)
}

fn explain(e: Error) -> String {
    format!("{e:?}")
}

fn format(file: &str, pages: &str) -> Result<(), String> {
    let pages: u64 = pages.parse().map_err(|_| "la cantidad de páginas tiene que ser un número".to_string())?;
    Db::<FileDev, Sha256>::format(device(file)?, pages).map_err(explain)?;
    println!("formateado: {pages} páginas de 4096 bytes como máximo");
    Ok(())
}

fn put(file: &str, key: &[u8], val: &[u8]) -> Result<(), String> {
    let mut db = open(file)?;
    db.begin().map_err(explain)?;
    db.put(key, val).map_err(explain)?;
    let gen = db.commit().map_err(explain)?;
    println!("confirmado en la generación {gen}");
    Ok(())
}

fn del(file: &str, key: &[u8]) -> Result<(), String> {
    let mut db = open(file)?;
    db.begin().map_err(explain)?;
    let existed = db.delete(key).map_err(explain)?;
    let gen = db.commit().map_err(explain)?;
    println!("{} (generación {gen})", if existed { "borrada" } else { "no existía" });
    Ok(())
}

fn get(file: &str, key: &[u8]) -> Result<(), String> {
    let mut db = open(file)?;
    let mut val = [0u8; VAL_MAX];
    match db.get(key, &mut val).map_err(explain)? {
        Some(len) => println!("{}", String::from_utf8_lossy(&val[..len])),
        None => return Err("no existe".to_string()),
    }
    Ok(())
}

fn scan(file: &str, from: &[u8]) -> Result<(), String> {
    let mut db = open(file)?;
    let mut key = [0u8; KEY_MAX];
    let mut val = [0u8; VAL_MAX];
    let mut cursor = from.to_vec();
    let mut inclusive = true;
    while let Some((klen, vlen)) = db.seek(&cursor, inclusive, &mut key, &mut val).map_err(explain)? {
        println!("{}\t{}", String::from_utf8_lossy(&key[..klen]), String::from_utf8_lossy(&val[..vlen]));
        cursor = key[..klen].to_vec();
        inclusive = false;
    }
    Ok(())
}

fn stat(file: &str) -> Result<(), String> {
    let db = open(file)?;
    let sb = db.committed();
    let root: String = sb.root_hash.iter().map(|b| format!("{b:02x}")).collect();
    println!("generación        {}", sb.gen);
    println!("claves            {}", sb.entry_count);
    println!("niveles del árbol {}", sb.height);
    println!("páginas usadas    {} (incluye los 2 superbloques)", sb.page_count);
    println!("libres sin usar   {}", sb.fl_next_seq - sb.fl_consumed);
    println!("raíz (SHA-256)    {root}");
    Ok(())
}
