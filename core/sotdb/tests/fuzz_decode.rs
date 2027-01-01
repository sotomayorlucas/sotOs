// SPDX-License-Identifier: MIT
//! Fuzzing del deserializado: páginas de nodo, de cadena de libres y
//! superbloques.
//!
//! En esta máquina no hay libFuzzer, AFL ni cargo-fuzz: este es un fuzzer
//! propio, por mutación y con semilla, sin guía de cobertura. Parte de
//! páginas válidas sacadas de una base real y les aplica mutaciones (bits,
//! bytes, campos de cabecera con valores de borde, trozos de otra página,
//! colas truncadas), más páginas totalmente aleatorias.
//!
//! El oráculo es diferencial y tiene tres partes:
//!   1. No entra en pánico (el núcleo no tiene `unsafe`, así que un acceso
//!      fuera de rango sería un pánico, no una lectura indebida; las pruebas
//!      corren con comprobación de desbordes aritméticos).
//!   2. El decodificador del núcleo y el independiente de `verify.rs`
//!      aceptan y rechazan exactamente las mismas páginas.
//!   3. Lo que el núcleo acepta se puede recorrer entero con sus funciones de
//!      lectura, y volver a emitirlo da los mismos 4096 bytes (el formato es
//!      canónico).

use sotdb::format::{KIND_BRANCH, KIND_LEAF};
use sotdb::superblock::Superblock;
use sotdb::wide::Wide;
use sotdb::{freelist, node, Page, Sha256, PAGE_SIZE};

use crate::common::*;
use crate::rng::Rng;
use crate::verify;

struct Corpus {
    nodes: Vec<Page>,
    chain: Vec<Page>,
    superblocks: Vec<Page>,
}

/// Páginas válidas de una base con árbol de varios niveles y cadena de libres.
fn build_corpus() -> Corpus {
    let mut rng = Rng::new(5);
    let mut db = fresh_db(2048);
    for txn in 0..10 {
        db.begin().unwrap();
        for _ in 0..(if txn < 3 { 500 } else { 60 }) {
            let key = key_of(rng.below(2500));
            if txn >= 3 && rng.chance(1, 2) {
                db.delete(&key).unwrap();
            } else {
                db.put(&key, &random_value(&mut rng)).unwrap();
            }
        }
        db.commit().unwrap();
    }
    let report = verify_disk(db.device_mut()).unwrap();
    assert!(report.sb.height >= 3);
    let disk = db.device_mut();
    Corpus {
        nodes: report.tree_pages.iter().map(|&p| disk.peek(p).unwrap()).collect(),
        chain: report.chain_pages.iter().map(|&p| disk.peek(p).unwrap()).collect(),
        superblocks: vec![disk.peek(0).unwrap(), disk.peek(1).unwrap()],
    }
}

const EDGE_VALUES: [u64; 12] = [0, 1, 2, 3, 15, 16, 17, 504, 505, 4095, 4096, u64::MAX];

/// Una página mutada a partir de `seeds` (o aleatoria, una de cada 40).
fn mutate(seeds: &[Page], header_len: usize, rng: &mut Rng) -> Page {
    if rng.chance(1, 40) {
        let mut page = [0u8; PAGE_SIZE];
        page.copy_from_slice(&rng.bytes(PAGE_SIZE));
        return page;
    }
    let mut page = seeds[rng.below(seeds.len() as u64) as usize];
    for _ in 0..rng.range(1, 3) {
        match rng.below(7) {
            0 => page[rng.range(0, PAGE_SIZE - 1)] ^= 1 << rng.below(8),
            1 => page[rng.range(0, PAGE_SIZE - 1)] = rng.next() as u8,
            // Un bit dentro de la cabecera: donde un cambio chico rompe más.
            2 => page[rng.range(0, header_len - 1)] ^= 1 << rng.below(8),
            // Un campo de la cabecera con un valor de borde.
            3 => {
                let width = [1usize, 2, 4, 8][rng.below(4) as usize];
                let off = rng.range(0, header_len - width);
                let value = EDGE_VALUES[rng.below(EDGE_VALUES.len() as u64) as usize].to_le_bytes();
                page[off..off + width].copy_from_slice(&value[..width]);
            }
            // Un trozo de otra página válida.
            4 => {
                let other = &seeds[rng.below(seeds.len() as u64) as usize];
                let len = rng.range(1, 600);
                let from = rng.range(0, PAGE_SIZE - len);
                let to = rng.range(0, PAGE_SIZE - len);
                page[to..to + len].copy_from_slice(&other[from..from + len]);
            }
            // Cola truncada.
            5 => page[rng.range(0, PAGE_SIZE - 1)..].fill(0),
            // Un campo de longitud de alguna entrada, probablemente.
            _ => {
                let off = rng.range(header_len, PAGE_SIZE - 2);
                page[off..off + 2].copy_from_slice(&(rng.below(1200) as u16).to_le_bytes());
            }
        }
    }
    page
}

/// Recorre un nodo aceptado con todas las funciones de lectura del núcleo y
/// lo vuelve a emitir. Devuelve la página reemitida.
fn walk_and_reemit(page: &Page, hdr: &node::NodeHeader, probe: &[u8]) -> Page {
    let payload = node::payload(page, hdr).unwrap();
    let mut off = 0;
    for index in 0..hdr.nkeys {
        assert_eq!(node::offset_of(hdr.kind, payload, index).unwrap(), off);
        let key = node::entry_key(hdr.kind, payload, off).unwrap();
        if hdr.kind == KIND_LEAF {
            let slot = node::leaf_search(payload, key).unwrap();
            assert!(slot.found && slot.index == index && slot.start == off);
        } else {
            assert_eq!(node::branch_search(payload, key).unwrap().index, index);
            assert_eq!(node::branch_child(payload, index).unwrap().index, index);
        }
        off = node::entry_end(hdr.kind, payload, off).unwrap();
    }
    assert_eq!(off, payload.len());
    if hdr.kind == KIND_LEAF {
        let slot = node::leaf_search(payload, probe).unwrap();
        assert!(slot.index <= hdr.nkeys && slot.start <= payload.len());
    } else {
        assert!(node::branch_search(payload, probe).unwrap().index < hdr.nkeys);
    }
    let mut wide = Wide::new();
    wide.push_raw(payload, hdr.nkeys).unwrap();
    let mut out = [0u8; PAGE_SIZE];
    wide.emit(hdr.kind, hdr.level, hdr.gen, 0, payload.len(), hdr.nkeys, &mut out).unwrap();
    out
}

fn fuzz_nodes(corpus: &Corpus, iterations: u64) -> (u64, u64) {
    let mut rng = Rng::new(0xf00d);
    let (mut accepted, mut rejected) = (0, 0);
    for i in 0..iterations {
        let page = mutate(&corpus.nodes, 16, &mut rng);
        let reference = verify::parse_node(&page, 0);
        match node::validate(&page) {
            Ok(hdr) => {
                let reference = reference.unwrap_or_else(
                    |why| panic!("iteración {i}: el núcleo aceptó un nodo que el verificador rechaza: {why}"),
                );
                assert_eq!(
                    (hdr.level as u32, hdr.gen, hdr.nkeys),
                    (reference.level, reference.gen, reference.keys().len()),
                );
                assert!(hdr.kind == KIND_LEAF || hdr.kind == KIND_BRANCH);
                let probe_len = rng.below(40) as usize;
                let probe = rng.bytes(probe_len);
                assert!(
                    walk_and_reemit(&page, &hdr, &probe) == page,
                    "iteración {i}: reemitir no da la misma página",
                );
                accepted += 1;
            }
            Err(_) => {
                assert!(
                    reference.is_err(),
                    "iteración {i}: el núcleo rechazó un nodo que el verificador acepta",
                );
                rejected += 1;
            }
        }
    }
    (accepted, rejected)
}

fn fuzz_chain_pages(corpus: &Corpus, iterations: u64) -> (u64, u64) {
    let mut rng = Rng::new(0xbeef);
    let (mut accepted, mut rejected) = (0, 0);
    for i in 0..iterations {
        let page = mutate(&corpus.chain, 64, &mut rng);
        let reference = verify::parse_chain_page(&page, 0);
        match freelist::validate(&page) {
            Ok(hdr) => {
                let reference = reference.unwrap_or_else(
                    |why| panic!(
                        "iteración {i}: el núcleo aceptó una página de cadena que el verificador \
                         rechaza: {why}",
                    ),
                );
                let entries: Vec<u64> = (0..hdr.count).map(|n| freelist::entry(&page, n).unwrap()).collect();
                assert_eq!(
                    (hdr.gen, hdr.first_seq, hdr.next_page, &entries),
                    (reference.gen, reference.first_seq, reference.next_page, &reference.entries),
                );
                let mut out = [0u8; PAGE_SIZE];
                freelist::encode(&mut out, hdr.gen, hdr.first_seq, hdr.next_page, &hdr.next_hash, &entries)
                    .unwrap();
                assert!(out == page, "iteración {i}: reemitir no da la misma página de cadena");
                accepted += 1;
            }
            Err(_) => {
                assert!(
                    reference.is_err(),
                    "iteración {i}: el núcleo rechazó una página de cadena que el verificador acepta",
                );
                rejected += 1;
            }
        }
    }
    (accepted, rejected)
}

/// La mitad de las veces se recalcula la suma después de mutar: si no, casi
/// todo moriría en la suma y los demás controles no se ejercitarían.
fn fuzz_superblocks(corpus: &Corpus, iterations: u64) -> (u64, u64) {
    let mut rng = Rng::new(0xcafe);
    let (mut accepted, mut rejected) = (0, 0);
    for i in 0..iterations {
        let mut page = mutate(&corpus.superblocks, 152, &mut rng);
        if rng.chance(1, 2) {
            let checksum = sha(&page[..4064]);
            page[4064..].copy_from_slice(&checksum);
        }
        let slot = rng.below(2);
        let reference = verify::parse_superblock(&page, slot, sha);
        match Superblock::decode::<Sha256>(&page, slot) {
            Ok(sb) => {
                let reference = reference.unwrap_or_else(
                    || panic!("iteración {i}: el núcleo aceptó un superbloque que el verificador rechaza"),
                );
                assert_eq!(
                    (sb.gen, sb.page_count, sb.root_page, sb.fl_top_page, sb.fl_consumed),
                    (
                        reference.gen,
                        reference.page_count,
                        reference.root_page,
                        reference.fl_top_page,
                        reference.fl_consumed,
                    ),
                );
                let mut out = [0u8; PAGE_SIZE];
                sb.encode::<Sha256>(&mut out).unwrap();
                assert!(out == page, "iteración {i}: reemitir no da el mismo superbloque");
                accepted += 1;
            }
            Err(_) => {
                assert!(
                    reference.is_none(),
                    "iteración {i}: el núcleo rechazó un superbloque que el verificador acepta",
                );
                rejected += 1;
            }
        }
    }
    (accepted, rejected)
}

#[test]
fn mutated_pages_never_panic_and_both_decoders_agree() {
    let corpus = build_corpus();
    let iterations = 400_000 * scale();
    let nodes = fuzz_nodes(&corpus, iterations);
    let chain = fuzz_chain_pages(&corpus, iterations);
    let superblocks = fuzz_superblocks(&corpus, iterations / 4);
    println!(
        "fuzz del deserializado (semillas fijas, sin guía de cobertura): nodos {iterations} \
         ({} aceptados, {} rechazados), cadena {iterations} ({} / {}), superbloques {} ({} / {})",
        nodes.0,
        nodes.1,
        chain.0,
        chain.1,
        iterations / 4,
        superblocks.0,
        superblocks.1
    );
    for (accepted, rejected) in [nodes, chain, superblocks] {
        assert!(accepted > 100 && rejected > 100, "el fuzzer no ejercitó los dos lados del decodificador");
    }
}
