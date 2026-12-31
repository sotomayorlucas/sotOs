// SPDX-License-Identifier: MIT
//! El adaptador de archivo (`adapters/file_dev.rs`) contra un archivo real.
//! Prueba el camino feliz y reabrir; los cortes se prueban con el disco
//! simulado, que es donde se pueden provocar.

use sotdb::{Db, Sha256, VAL_MAX};

use crate::file_dev::FileDev;

#[test]
fn file_backed_database_round_trips() {
    let dir = std::env::var_os("SOTDB_TMPDIR").map(std::path::PathBuf::from).unwrap_or_else(
        std::env::temp_dir,
    );
    let path = dir.join(format!("sotdb-file-backend-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let mut db: Db<FileDev, Sha256> = Db::format(FileDev::open(&path).unwrap(), 4096).unwrap();
        db.begin().unwrap();
        for i in 0..500u32 {
            db.put(&i.to_be_bytes(), format!("valor {i}").as_bytes()).unwrap();
        }
        db.commit().unwrap();
    }
    let mut db: Db<FileDev, Sha256> = Db::open(FileDev::open(&path).unwrap(), 4096).unwrap();
    let mut val = [0u8; VAL_MAX];
    for i in 0..500u32 {
        let len = db.get(&i.to_be_bytes(), &mut val).unwrap().unwrap();
        assert_eq!(&val[..len], format!("valor {i}").as_bytes());
    }
    assert_eq!(db.entry_count(), 500);
    std::fs::remove_file(&path).unwrap();
}
