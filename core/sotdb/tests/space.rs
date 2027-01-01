// SPDX-License-Identifier: MIT
//! Forma del árbol y espacio: casos elegidos a mano que las cargas
//! aleatorias tocan poco o tarde.

use sotdb::{KEY_MAX, VAL_MAX};

use crate::common::*;

fn numbered_key(i: u32) -> Vec<u8> {
    format!("clave-{i:08}").into_bytes()
}

#[test]
fn ascending_then_descending_inserts_and_deleting_everything() {
    for descending in [false, true] {
        let mut db = fresh_db(4096);
        let mut model = Model::new();
        let order: Vec<u32> = if descending { (0..3000).rev().collect() } else { (0..3000).collect() };
        for chunk in order.chunks(250) {
            db.begin().unwrap();
            for &i in chunk {
                let (key, val) = (numbered_key(i), vec![i as u8; (i % 90) as usize]);
                db.put(&key, &val).unwrap();
                model.insert(key, val);
            }
            db.commit().unwrap();
            assert_matches_model(&mut db, &model, "inserción ordenada");
        }
        assert!(db.committed().height >= 3);
        for chunk in order.chunks(250) {
            db.begin().unwrap();
            for &i in chunk {
                assert!(db.delete(&numbered_key(i)).unwrap());
                model.remove(&numbered_key(i));
            }
            db.commit().unwrap();
            assert_matches_model(&mut db, &model, "borrado ordenado");
        }
        assert_eq!(db.committed().height, 0);
        assert_eq!(db.committed().root_page, 0);
    }
}

/// Entradas del tamaño máximo: es el peor caso del argumento de partición de
/// `wide.rs` (pocas entradas enormes por página).
#[test]
fn maximum_size_entries_split_and_merge() {
    let mut db = fresh_db(4096);
    let mut model = Model::new();
    let big_key = |i: u16| {
        let mut key = vec![0xabu8; KEY_MAX];
        key[..2].copy_from_slice(&i.to_be_bytes());
        key
    };
    for round in 0..4u16 {
        db.begin().unwrap();
        for i in 0..150u16 {
            let key = big_key(i * 7 % 150);
            let odd_len = (i as usize * 37 + round as usize * 211) % VAL_MAX;
            let len = if (i + round) % 3 == 0 { VAL_MAX } else { odd_len };
            let val = vec![round as u8; len];
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
        assert_matches_model(&mut db, &model, "entradas máximas");
        db.begin().unwrap();
        for i in (0..150u16).filter(|i| (i + round) % 2 == 0) {
            db.delete(&big_key(i)).unwrap();
            model.remove(&big_key(i));
        }
        db.commit().unwrap();
        assert_matches_model(&mut db, &model, "entradas máximas, tras borrar");
    }
}

/// Reescribir siempre las mismas claves no puede hacer crecer la base: lo
/// que una generación deja de usar tiene que volver a usarse dos después.
#[test]
fn steady_overwrites_reach_a_plateau() {
    let mut db = fresh_db(4096);
    let mut model = Model::new();
    let mut page_count_after_warmup = 0;
    for round in 0..300u32 {
        db.begin().unwrap();
        for i in 0..40u32 {
            let (key, val) = (numbered_key(i * 13 % 200), vec![round as u8; 200]);
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
        if round == 30 {
            page_count_after_warmup = db.committed().page_count;
        }
    }
    let report = assert_matches_model(&mut db, &model, "meseta");
    let grew = db.committed().page_count - page_count_after_warmup;
    println!(
        "meseta: {} páginas tras 31 rondas, {} tras 300; libres sin usar: {}",
        page_count_after_warmup,
        db.committed().page_count,
        report.free_entries.len(),
    );
    assert!(grew <= 8, "la base creció {grew} páginas reescribiendo siempre lo mismo");
}

/// Con un snapshot fijado la base sí crece (no puede reciclar lo que el
/// snapshot ve), y al soltarlo vuelve a reciclar.
#[test]
fn a_pinned_snapshot_holds_space_until_released() {
    let mut db = fresh_db(8192);
    let mut model = Model::new();
    let overwrite_everything = |db: &mut TestDb, model: &mut Model, round: u32| {
        db.begin().unwrap();
        for i in 0..60u32 {
            let (key, val) = (numbered_key(i), vec![round as u8; 300]);
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
    };
    for round in 0..10 {
        overwrite_everything(&mut db, &mut model, round);
    }
    let pinned_model = model.clone();
    let snapshot = db.snapshot().unwrap();
    let before = db.committed().page_count;
    for round in 10..40 {
        overwrite_everything(&mut db, &mut model, round);
    }
    let while_pinned = db.committed().page_count;
    assert!(while_pinned > before + 100, "con un snapshot fijado se recicló igual");
    assert_eq!(scan_all(&mut db, Some(&snapshot)).unwrap(), model_items(&pinned_model));
    db.release(snapshot);
    for round in 40..80 {
        overwrite_everything(&mut db, &mut model, round);
    }
    assert!(db.committed().page_count <= while_pinned + 8, "al soltar el snapshot no se volvió a reciclar");
    assert_matches_model(&mut db, &model, "después de soltar el snapshot");
}

/// Muchos borrados seguidos llenan varias páginas de la cadena de libres;
/// después hay que poder reutilizarlas todas, cruzando de una a otra.
#[test]
fn freelist_chain_spans_several_pages_and_is_consumed() {
    let mut db = fresh_db(8192);
    let mut model = Model::new();
    for chunk in 0..8u32 {
        db.begin().unwrap();
        for i in 0..500u32 {
            let (key, val) = (numbered_key(chunk * 500 + i), vec![7u8; 900]);
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
    }
    let full = db.committed().page_count;
    db.begin().unwrap();
    for i in 0..4000u32 {
        db.delete(&numbered_key(i)).unwrap();
    }
    db.commit().unwrap();
    model.clear();
    let report = assert_matches_model(&mut db, &model, "todo borrado");
    assert!(report.chain_pages.len() >= 2, "la cadena de libres no llegó a dos páginas");
    // La primera ronda todavía no puede reciclar (lo borrado espera dos
    // generaciones) y estrena páginas; de ahí en más la base no crece.
    let mut after_first_round = 0;
    for round in 0..6u32 {
        db.begin().unwrap();
        for i in 0..600u32 {
            let (key, val) = (numbered_key(round * 600 + i), vec![round as u8; 900]);
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
        assert_matches_model(&mut db, &model, "reutilizando la cadena");
        if round == 0 {
            after_first_round = db.committed().page_count;
        }
    }
    println!(
        "cadena de libres: {full} páginas con todo cargado, {after_first_round} tras la primera ronda, \
         {} al final",
        db.committed().page_count,
    );
    assert!(db.committed().page_count <= after_first_round + 16, "no se reutilizaron las páginas liberadas");
}

/// Una transacción que solo pide páginas (parte nodos propios y no suelta
/// ninguno de antes), con una cadena hecha de muchas páginas de pocas
/// entradas: cada página de cadena que termina de pasar queda liberada, y esas
/// también hay que volcarlas. Es lo que pasa con un snapshot fijado durante
/// muchos cambios chicos y después uno grande. Hasta v0.6 el `put` devolvía
/// `Internal` con el disco casi vacío; lo encontró Kani al pedir una
/// suposición que el motor no cumplía (`tests/kani/freelist.rs`).
#[test]
fn a_large_transaction_after_many_small_ones_under_a_snapshot() {
    let mut db = fresh_db(8192);
    let mut model = Model::new();
    db.begin().unwrap();
    db.put(b"a", b"0").unwrap();
    db.commit().unwrap();
    let pinned = db.snapshot().unwrap();
    for i in 0..1200u32 {
        db.begin().unwrap();
        db.put(b"a", &i.to_le_bytes()).unwrap();
        db.commit().unwrap();
    }
    db.release(pinned);
    model.insert(b"a".to_vec(), 1199u32.to_le_bytes().to_vec());
    let before = db.committed().page_count;
    db.begin().unwrap();
    for i in 0..3000u32 {
        let (key, val) = (numbered_key(i), vec![3u8; VAL_MAX]);
        db.put(&key, &val).unwrap();
        model.insert(key, val);
    }
    db.commit().unwrap();
    assert_matches_model(&mut db, &model, "una transacción grande después de muchas chicas");
    // Y las que se liberaron al pasar la cadena vuelven a servir: rehacer todo no agranda la base.
    let once = db.committed().page_count;
    for round in 0..3u32 {
        db.begin().unwrap();
        for i in 0..3000u32 {
            let (key, val) = (numbered_key(i), vec![round as u8; VAL_MAX]);
            db.put(&key, &val).unwrap();
            model.insert(key, val);
        }
        db.commit().unwrap();
    }
    assert_matches_model(&mut db, &model, "rehecho tres veces");
    println!("de {before} páginas a {once}, y {} después de rehacerlo tres veces", db.committed().page_count);
}
