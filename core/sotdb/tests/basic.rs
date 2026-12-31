// SPDX-License-Identifier: MIT
//! Comportamiento básico de la interfaz: lo que un lector espera que pase.

use sotdb::{Db, Digest, Error, PageHash, Sha256, KEY_MAX, VAL_MAX};

use crate::common::*;
use crate::simdisk::{Crash, SimDisk};

/// Un segundo hash, para probar que el identificador del superbloque se respeta.
struct OtherHash;

impl PageHash for OtherHash {
    const ID: u16 = 2;

    fn hash(data: &[u8]) -> Digest {
        let mut digest = sha(data);
        digest[0] ^= 0xff;
        digest
    }
}

#[test]
fn empty_database_has_nothing() {
    let mut db = fresh_db(16);
    assert_eq!(get_vec(&mut db, None, b"k").unwrap(), None);
    assert_eq!(scan_all(&mut db, None).unwrap(), vec![]);
    assert_eq!(db.entry_count(), 0);
    assert_matches_model(&mut db, &Model::new(), "base vacía");
}

#[test]
fn put_get_overwrite_delete() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    db.put(b"uno", b"1").unwrap();
    db.put(b"dos", b"2").unwrap();
    db.put(b"uno", b"uno otra vez").unwrap();
    assert_eq!(get_vec(&mut db, None, b"uno").unwrap().unwrap(), b"uno otra vez");
    assert!(db.delete(b"dos").unwrap());
    assert!(!db.delete(b"dos").unwrap());
    assert!(!db.delete(b"nunca estuvo").unwrap());
    assert_eq!(db.commit().unwrap(), 1);
    assert_eq!(get_vec(&mut db, None, b"dos").unwrap(), None);
    assert_eq!(db.entry_count(), 1);
    let model: Model = [(b"uno".to_vec(), b"uno otra vez".to_vec())].into();
    assert_matches_model(&mut db, &model, "después del primer commit");
}

#[test]
fn committed_data_survives_reopen_and_uncommitted_does_not() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    db.put(b"firme", b"si").unwrap();
    db.commit().unwrap();
    db.begin().unwrap();
    db.put(b"en el aire", b"no").unwrap();
    let mut db = reopen(db);
    assert_eq!(get_vec(&mut db, None, b"firme").unwrap().unwrap(), b"si");
    assert_eq!(get_vec(&mut db, None, b"en el aire").unwrap(), None);
    assert_eq!(db.committed().gen, 1);
}

#[test]
fn abort_discards_the_transaction() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    db.put(b"a", b"1").unwrap();
    db.commit().unwrap();
    db.begin().unwrap();
    db.put(b"a", b"2").unwrap();
    db.put(b"b", b"3").unwrap();
    db.abort();
    assert_eq!(get_vec(&mut db, None, b"a").unwrap().unwrap(), b"1");
    assert_eq!(get_vec(&mut db, None, b"b").unwrap(), None);
    let model: Model = [(b"a".to_vec(), b"1".to_vec())].into();
    assert_matches_model(&mut db, &model, "después de abortar");
}

#[test]
fn size_limits_and_transaction_state_are_errors_not_panics() {
    let mut db = fresh_db(64);
    assert_eq!(db.put(b"k", b"v"), Err(Error::NoTxn));
    assert_eq!(db.delete(b"k"), Err(Error::NoTxn));
    assert_eq!(db.commit(), Err(Error::NoTxn));
    db.begin().unwrap();
    assert_eq!(db.begin(), Err(Error::TxnActive));
    assert_eq!(db.put(&[0u8; KEY_MAX + 1], b"v"), Err(Error::KeyTooLong));
    assert_eq!(db.put(b"k", &[0u8; VAL_MAX + 1]), Err(Error::ValueTooLong));
    db.put(&[7u8; KEY_MAX], &[9u8; VAL_MAX]).unwrap();
    db.put(b"", b"clave vacia").unwrap();
    db.commit().unwrap();
    let mut small = [0u8; 4];
    assert_eq!(db.get(b"", &mut small), Err(Error::BufferTooSmall));
    assert_eq!(get_vec(&mut db, None, b"").unwrap().unwrap(), b"clave vacia");
    assert_eq!(get_vec(&mut db, None, &[7u8; KEY_MAX]).unwrap().unwrap(), vec![9u8; VAL_MAX]);
}

#[test]
fn seek_walks_keys_in_order() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    for word in ["delta", "alfa", "charlie", "bravo"] {
        db.put(word.as_bytes(), word.to_uppercase().as_bytes()).unwrap();
    }
    db.commit().unwrap();
    let mut key = [0u8; KEY_MAX];
    let mut val = [0u8; VAL_MAX];
    let (klen, vlen) = db.seek(b"b", true, &mut key, &mut val).unwrap().unwrap();
    assert_eq!((&key[..klen], &val[..vlen]), (&b"bravo"[..], &b"BRAVO"[..]));
    let (klen, _) = db.seek(b"bravo", false, &mut key, &mut val).unwrap().unwrap();
    assert_eq!(&key[..klen], b"charlie");
    assert_eq!(db.seek(b"delta", false, &mut key, &mut val).unwrap(), None);
    let all: Vec<Vec<u8>> = scan_all(&mut db, None).unwrap().into_iter().map(|(k, _)| k).collect();
    assert_eq!(all, [b"alfa".to_vec(), b"bravo".to_vec(), b"charlie".to_vec(), b"delta".to_vec()]);
}

#[test]
fn snapshot_keeps_reading_its_generation() {
    let mut db = fresh_db(128);
    db.begin().unwrap();
    db.put(b"k", b"viejo").unwrap();
    db.commit().unwrap();
    let old = db.snapshot().unwrap();
    for round in 0..6u8 {
        db.begin().unwrap();
        db.put(b"k", &[round; 900]).unwrap();
        db.put(&[round], b"otra").unwrap();
        db.commit().unwrap();
    }
    assert_eq!(old.generation(), 1);
    assert_eq!(old.entry_count(), 1);
    assert_eq!(get_vec(&mut db, Some(&old), b"k").unwrap().unwrap(), b"viejo");
    assert_eq!(scan_all(&mut db, Some(&old)).unwrap(), vec![(b"k".to_vec(), b"viejo".to_vec())]);
    assert_eq!(get_vec(&mut db, None, b"k").unwrap().unwrap(), vec![5u8; 900]);
    db.release(old);
}

#[test]
fn snapshot_table_is_bounded() {
    let mut db = fresh_db(16);
    let held: Vec<_> = (0..sotdb::db::MAX_SNAPSHOTS).map(|_| db.snapshot().unwrap()).collect();
    assert!(matches!(db.snapshot(), Err(Error::TooManySnapshots)));
    for snapshot in held {
        db.release(snapshot);
    }
    let again = db.snapshot().unwrap();
    db.release(again);
}

#[test]
fn blank_device_and_foreign_formats_are_rejected() {
    assert!(matches!(Db::<SimDisk, Sha256>::open(SimDisk::new(16), 16), Err(Error::NoSuperblock)));
    assert!(matches!(Db::<SimDisk, Sha256>::format(SimDisk::new(2), 2), Err(Error::Invalid)));
    let disk = fresh_db(16).into_device();
    assert!(matches!(Db::<SimDisk, OtherHash>::open(disk.clone(), 16), Err(Error::Unsupported)));
    let other = Db::<SimDisk, OtherHash>::format(SimDisk::new(16), 16).unwrap().into_device();
    assert!(matches!(Db::<SimDisk, Sha256>::open(other, 16), Err(Error::Unsupported)));
    assert!(matches!(Db::<SimDisk, Sha256>::open(disk, 8), Ok(_)));
}

#[test]
fn device_smaller_than_the_database_is_rejected() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    for i in 0..20u8 {
        db.put(&[i], &[i; 1000]).unwrap();
    }
    db.commit().unwrap();
    let used = db.committed().page_count;
    let disk = db.into_device();
    assert!(matches!(Db::<SimDisk, Sha256>::open(disk.clone(), used - 1), Err(Error::Invalid)));
    assert!(Db::<SimDisk, Sha256>::open(disk, used).is_ok());
}

#[test]
fn full_device_fails_cleanly_and_abort_recovers() {
    let mut db = fresh_db(24);
    db.begin().unwrap();
    db.put(b"base", b"confirmada").unwrap();
    db.commit().unwrap();
    db.begin().unwrap();
    let mut outcome = Ok(());
    for i in 0..200u32 {
        outcome = db.put(&i.to_be_bytes(), &[1u8; 1000]);
        if outcome.is_err() {
            break;
        }
    }
    assert_eq!(outcome, Err(Error::Full));
    assert_eq!(db.put(b"x", b"y"), Err(Error::TxnPoisoned));
    assert_eq!(db.commit(), Err(Error::TxnPoisoned));
    db.abort();
    let model: Model = [(b"base".to_vec(), b"confirmada".to_vec())].into();
    assert_matches_model(&mut db, &model, "después de llenar el disco y abortar");
    db.begin().unwrap();
    db.put(b"sigue", b"andando").unwrap();
    db.commit().unwrap();
}

#[test]
fn failed_superblock_write_demands_reopen() {
    let mut db = fresh_db(64);
    db.begin().unwrap();
    db.put(b"a", b"1").unwrap();
    db.commit().unwrap();
    db.begin().unwrap();
    db.put(b"b", b"2").unwrap();
    // Operaciones que faltan: volcado de libres (una escritura), barrera,
    // superbloque, barrera. Se corta justo antes de la última barrera.
    let ops_now = db.device_mut().ops;
    db.device_mut().cut_at = Some(ops_now + 3);
    assert!(!db.needs_reopen());
    assert_eq!(db.commit(), Err(Error::Io));
    assert!(db.needs_reopen());
    assert_eq!(db.begin(), Err(Error::NeedsReopen));
    // Vuelve la energía y el superbloque nuevo, que estaba pendiente, llegó entero:
    // reabrir en el lugar encuentra la transacción.
    db.device_mut().crash(Crash::KeepAll);
    db.open_in_place(64).unwrap();
    assert!(!db.needs_reopen());
    assert_eq!(db.committed().gen, 2);
    assert_eq!(get_vec(&mut db, None, b"b").unwrap().unwrap(), b"2");
}

#[test]
fn an_unopened_handle_is_an_empty_base_that_cannot_be_written() {
    let mut db: TestDb = Db::unopened(SimDisk::new(32));
    assert!(db.needs_reopen());
    assert_eq!(get_vec(&mut db, None, b"k").unwrap(), None);
    assert_eq!(db.verify(), Ok(0));
    assert_eq!(db.begin(), Err(Error::NeedsReopen));
    // Sobre un disco en blanco no hay nada que abrir, y el manejador sigue sin base.
    assert_eq!(db.open_in_place(32), Err(Error::NoSuperblock));
    assert_eq!(db.begin(), Err(Error::NeedsReopen));
}

#[test]
fn format_and_open_in_place_reuse_the_same_handle() {
    let mut db: TestDb = Db::unopened(SimDisk::new(64));
    db.format_in_place(64).unwrap();
    db.begin().unwrap();
    db.put(b"firme", b"si").unwrap();
    assert_eq!(db.commit().unwrap(), 1);
    let pinned = db.snapshot().unwrap();
    db.begin().unwrap();
    db.put(b"en el aire", b"no").unwrap();
    // Reabrir en el lugar: se pierde la transacción abierta y se sueltan los snapshots.
    db.open_in_place(64).unwrap();
    assert_eq!(db.committed().gen, 1);
    assert_eq!(get_vec(&mut db, None, b"firme").unwrap().unwrap(), b"si");
    assert_eq!(get_vec(&mut db, None, b"en el aire").unwrap(), None);
    for _ in 0..sotdb::db::MAX_SNAPSHOTS {
        let _ = db.snapshot().unwrap();
    }
    assert_eq!(pinned.generation(), 1);
    // Un tamaño que no alcanza para lo que el superbloque dice que hay: no abre y queda sin base.
    assert_eq!(db.open_in_place(2), Err(Error::Invalid));
    assert_eq!(db.begin(), Err(Error::NeedsReopen));
    assert_eq!(get_vec(&mut db, None, b"firme").unwrap(), None);
    assert_eq!(db.format_in_place(2), Err(Error::Invalid));
}

#[test]
fn verify_counts_every_key_of_the_committed_generation_and_of_a_snapshot() {
    let mut db = fresh_db(256);
    assert_eq!(db.verify(), Ok(0));
    db.begin().unwrap();
    for i in 0..300u64 {
        db.put(&key_of(i), &vec![i as u8; 200]).unwrap();
    }
    // Lo no confirmado no cuenta: verify mira la última generación confirmada.
    assert_eq!(db.verify(), Ok(0));
    db.commit().unwrap();
    let before = db.entry_count();
    assert!(before > 100 && db.committed().height >= 2);
    assert_eq!(db.verify(), Ok(before));
    let pinned = db.snapshot().unwrap();
    db.begin().unwrap();
    for i in 0..150u64 {
        db.delete(&key_of(i)).unwrap();
    }
    db.commit().unwrap();
    assert!(db.entry_count() < before);
    assert_eq!(db.verify(), Ok(db.entry_count()));
    assert_eq!(db.verify_at(&pinned), Ok(before));
    db.release(pinned);
}
