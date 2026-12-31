// SPDX-License-Identifier: MIT
//! Verificador de invariantes de una base entera, con decodificador propio.
//!
//! No usa nada del núcleo salvo la función de hash: vuelve a interpretar cada
//! página a partir de las tablas del README (los offsets están acá como
//! números, a propósito). Si el núcleo y este archivo no coinciden en qué es
//! una página válida, alguna prueba lo va a mostrar.
//!
//! Qué comprueba, sobre el superbloque válido de mayor generación:
//!   - el árbol: hash de cada página contra el que guarda su padre, formato
//!     canónico, niveles (toda hoja a la misma profundidad), claves en orden
//!     estricto y dentro de los límites que impone el padre, clave del padre
//!     igual a la primera clave del hijo, relleno mínimo, cantidad de claves;
//!   - la cadena de libres: hashes, continuidad de secuencias, generaciones
//!     que no crecen hacia abajo;
//!   - la partición: cada página de datos es exactamente una de: página del
//!     árbol, página viva de la cadena, o entrada libre sin reutilizar. Ni
//!     ciclos, ni dos referencias a la misma página, ni huérfanas.
//!
//! Usa recursión y memoria dinámica: es una herramienta de prueba del host.

use std::collections::{BTreeMap, BTreeSet};

pub type Page = [u8; 4096];
pub type Hash = [u8; 32];
pub type HashFn = fn(&[u8]) -> Hash;

const PAGE: usize = 4096;
const NODE_HEADER: usize = 16;
const MIN_FILL: usize = 816;
const KEY_MAX: usize = 128;
const VAL_MAX: usize = 1024;
const MAX_HEIGHT: u32 = 12;
const FL_HEADER: usize = 64;
const FL_PER_PAGE: usize = 504;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sb {
    pub slot: u64,
    pub gen: u64,
    pub page_count: u64,
    pub root_page: u64,
    pub root_hash: Hash,
    pub height: u32,
    pub entry_count: u64,
    pub fl_top_page: u64,
    pub fl_top_hash: Hash,
    pub fl_next_seq: u64,
    pub fl_consumed: u64,
}

#[derive(Debug)]
pub struct Report {
    pub sb: Sb,
    pub entries: BTreeMap<Vec<u8>, Vec<u8>>,
    pub tree_pages: BTreeSet<u64>,
    pub chain_pages: BTreeSet<u64>,
    /// (página, generación que la liberó) de cada entrada sin reutilizar.
    pub free_entries: Vec<(u64, u64)>,
    pub leaf_pages: usize,
}

pub struct Verifier<'a> {
    read: &'a mut dyn FnMut(u64) -> Option<Page>,
    hash: HashFn,
}

fn u16_at(b: &[u8], off: usize) -> usize {
    u16::from_le_bytes([b[off], b[off + 1]]) as usize
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn hash_at(b: &[u8], off: usize) -> Hash {
    b[off..off + 32].try_into().unwrap()
}

fn ensure(condition: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(what())
    }
}

/// Decodifica un superbloque según el README. `None` si no es válido.
pub fn parse_superblock(page: &Page, slot: u64, hash: HashFn) -> Option<Sb> {
    if &page[0..8] != b"SOTDB\0SB" || hash(&page[..4064]) != page[4064..] {
        return None;
    }
    let params_ok = u32_at(page, 8) == 1
        && u32_at(page, 12) == 4096
        && u16_at(page, 16) == 1
        && u16_at(page, 18) == 32
        && u16_at(page, 20) == KEY_MAX
        && u16_at(page, 22) == VAL_MAX;
    let sb = Sb {
        slot,
        gen: u64_at(page, 24),
        page_count: u64_at(page, 32),
        root_page: u64_at(page, 40),
        root_hash: hash_at(page, 48),
        height: u32_at(page, 80),
        entry_count: u64_at(page, 88),
        fl_top_page: u64_at(page, 96),
        fl_top_hash: hash_at(page, 104),
        fl_next_seq: u64_at(page, 136),
        fl_consumed: u64_at(page, 144),
    };
    let padding_ok = u32_at(page, 84) == 0 && page[152..4064].iter().all(|&b| b == 0);
    let is_data = |p: u64| p >= 2 && p < sb.page_count;
    let tree_ok = if sb.root_page == 0 {
        sb.height == 0 && sb.entry_count == 0 && sb.root_hash == [0u8; 32]
    } else {
        is_data(sb.root_page) && (1..=MAX_HEIGHT).contains(&sb.height)
    };
    let chain_ok = if sb.fl_top_page == 0 {
        sb.fl_next_seq == 0 && sb.fl_consumed == 0 && sb.fl_top_hash == [0u8; 32]
    } else {
        is_data(sb.fl_top_page) && sb.fl_next_seq >= 1 && sb.fl_consumed <= sb.fl_next_seq
    };
    if params_ok && padding_ok && tree_ok && chain_ok && sb.page_count >= 2 && sb.gen % 2 == slot {
        Some(sb)
    } else {
        None
    }
}

impl<'a> Verifier<'a> {
    pub fn new(read: &'a mut dyn FnMut(u64) -> Option<Page>, hash: HashFn) -> Verifier<'a> {
        Verifier { read, hash }
    }

    /// Los superbloques válidos que hay en disco, el más nuevo primero.
    pub fn superblocks(&mut self) -> Vec<Sb> {
        let mut found: Vec<Sb> = (0..2u64)
            .filter_map(|slot| (self.read)(slot).and_then(|page| parse_superblock(&page, slot, self.hash)))
            .collect();
        found.sort_by(|a, b| b.gen.cmp(&a.gen));
        found
    }

    /// Verifica la base entera desde el superbloque más nuevo.
    pub fn check(&mut self) -> Result<Report, String> {
        let sb = self.superblocks().into_iter().next().ok_or("ningún superbloque válido")?;
        self.check_from(sb)
    }

    /// Verifica la base entera tal como la describe `sb`.
    pub fn check_from(&mut self, sb: Sb) -> Result<Report, String> {
        let mut report = Report {
            sb: sb.clone(),
            entries: BTreeMap::new(),
            tree_pages: BTreeSet::new(),
            chain_pages: BTreeSet::new(),
            free_entries: Vec::new(),
            leaf_pages: 0,
        };
        self.check_tree(&sb, &mut report)?;
        self.check_chain(&sb, &mut report)?;
        check_partition(&sb, &report)?;
        Ok(report)
    }

    fn fetch(&mut self, page_no: u64, expected: &Hash, sb: &Sb) -> Result<Page, String> {
        ensure(
            page_no >= 2 && page_no < sb.page_count,
            || format!("página {page_no} fuera de [2, {})", sb.page_count),
        )?;
        let page = (self.read)(page_no).ok_or(format!("no se pudo leer la página {page_no}"))?;
        ensure((self.hash)(&page) == *expected, || format!("hash de la página {page_no} no coincide"))?;
        Ok(page)
    }

    // ------------------------------------------------------------------ //
    // Árbol                                                               //
    // ------------------------------------------------------------------ //

    fn check_tree(&mut self, sb: &Sb, report: &mut Report) -> Result<(), String> {
        if sb.root_page == 0 {
            ensure(
                sb.height == 0 && sb.entry_count == 0 && sb.root_hash == [0u8; 32],
                || "superbloque de árbol vacío incoherente".into(),
            )?;
            return Ok(());
        }
        ensure(sb.height >= 1 && sb.height <= MAX_HEIGHT, || format!("altura {} inválida", sb.height))?;
        let bounds = Bounds { first_key: None, upper: None };
        self.check_node(sb, sb.root_page, sb.root_hash, sb.height - 1, true, &bounds, report)?;
        ensure(report.entries.len() as u64 == sb.entry_count, || {
            format!("el superbloque dice {} claves y hay {}", sb.entry_count, report.entries.len())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn check_node(
        &mut self,
        sb: &Sb,
        page_no: u64,
        hash: Hash,
        level: u32,
        is_root: bool,
        bounds: &Bounds,
        report: &mut Report,
    ) -> Result<(), String> {
        let page = self.fetch(page_no, &hash, sb)?;
        ensure(
            report.tree_pages.insert(page_no),
            || format!("la página {page_no} está dos veces en el árbol"),
        )?;
        let node = parse_node(&page, page_no)?;
        ensure(node.level == level, || format!("página {page_no}: nivel {} donde va {level}", node.level))?;
        ensure(
            node.gen <= sb.gen,
            || format!("página {page_no}: generación {} mayor que la del superbloque", node.gen),
        )?;
        ensure(
            is_root || node.payload_len >= MIN_FILL,
            || format!("página {page_no}: relleno {} bajo el mínimo", node.payload_len),
        )?;
        bounds.check(&node, page_no)?;
        match node.entries {
            Entries::Leaf(items) => {
                report.leaf_pages += 1;
                for (key, val) in items {
                    ensure(
                        report.entries.insert(key, val).is_none(),
                        || format!("página {page_no}: clave repetida en el árbol"),
                    )?;
                }
            }
            Entries::Branch(children) => {
                for (i, child) in children.iter().enumerate() {
                    let upper = children.get(i + 1).map(|next| next.key.clone()).or_else(
                        || bounds.upper.clone(),
                    );
                    let child_bounds = Bounds { first_key: Some(child.key.clone()), upper };
                    self.check_node(sb, child.page, child.hash, level - 1, false, &child_bounds, report)?;
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ //
    // Cadena de libres                                                    //
    // ------------------------------------------------------------------ //

    fn check_chain(&mut self, sb: &Sb, report: &mut Report) -> Result<(), String> {
        if sb.fl_top_page == 0 {
            return ensure(
                sb.fl_next_seq == 0 && sb.fl_consumed == 0,
                || "superbloque sin cadena pero con secuencias".into(),
            );
        }
        ensure(sb.fl_consumed <= sb.fl_next_seq, || "se reutilizaron más entradas de las que hay".into())?;
        let (mut page_no, mut hash) = (sb.fl_top_page, sb.fl_top_hash);
        let mut expected_end = sb.fl_next_seq;
        let mut gen_above = sb.gen;
        while expected_end > sb.fl_consumed {
            let page = self.fetch(page_no, &hash, sb)?;
            ensure(
                report.chain_pages.insert(page_no),
                || format!("la página de cadena {page_no} aparece dos veces"),
            )?;
            let link = parse_chain_page(&page, page_no)?;
            ensure(
                link.first_seq + link.entries.len() as u64 == expected_end,
                || format!("cadena {page_no}: salto de secuencia"),
            )?;
            ensure(
                link.gen <= gen_above,
                || format!("cadena {page_no}: generación {} sobre {gen_above}", link.gen),
            )?;
            for (i, &entry) in link.entries.iter().enumerate() {
                if link.first_seq + i as u64 >= sb.fl_consumed {
                    report.free_entries.push((entry, link.gen));
                }
            }
            expected_end = link.first_seq;
            gen_above = link.gen;
            page_no = link.next_page;
            hash = link.next_hash;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------- //
// Decodificador independiente de páginas                                  //
// ---------------------------------------------------------------------- //

pub struct ChildEntry {
    pub key: Vec<u8>,
    pub page: u64,
    pub hash: Hash,
}

pub enum Entries {
    Leaf(Vec<(Vec<u8>, Vec<u8>)>),
    Branch(Vec<ChildEntry>),
}

pub struct Node {
    pub level: u32,
    pub gen: u64,
    pub payload_len: usize,
    pub entries: Entries,
}

impl Node {
    pub fn keys(&self) -> Vec<&[u8]> {
        match &self.entries {
            Entries::Leaf(items) => items.iter().map(|(k, _)| k.as_slice()).collect(),
            Entries::Branch(children) => children.iter().map(|c| c.key.as_slice()).collect(),
        }
    }
}

/// Decodifica una página de nodo según el README, o dice por qué no lo es.
pub fn parse_node(page: &Page, page_no: u64) -> Result<Node, String> {
    let bad = |why: &str| format!("página {page_no}: {why}");
    let (kind, level, nkeys) = (page[0], page[1] as u32, u16_at(page, 2));
    let used = u32_at(page, 4) as usize;
    ensure((NODE_HEADER..=PAGE).contains(&used), || bad("campo used fuera de la página"))?;
    ensure(page[used..].iter().all(|&b| b == 0), || bad("bytes no nulos después de used"))?;
    let mut off = NODE_HEADER;
    let entries = match kind {
        1 => {
            ensure(level == 0 && nkeys >= 1, || bad("hoja con nivel o cantidad inválidos"))?;
            let mut items = Vec::new();
            for _ in 0..nkeys {
                ensure(off + 4 <= used, || bad("entrada de hoja cortada"))?;
                let (klen, vlen) = (u16_at(page, off), u16_at(page, off + 2));
                ensure(
                    klen <= KEY_MAX && vlen <= VAL_MAX && off + 4 + klen + vlen <= used,
                    || bad("entrada de hoja fuera de límites"),
                )?;
                let key = page[off + 4..off + 4 + klen].to_vec();
                let val = page[off + 4 + klen..off + 4 + klen + vlen].to_vec();
                items.push((key, val));
                off += 4 + klen + vlen;
            }
            Entries::Leaf(items)
        }
        2 => {
            ensure(
                (1..MAX_HEIGHT).contains(&level) && nkeys >= 2,
                || bad("interno con nivel o cantidad inválidos"),
            )?;
            let mut children = Vec::new();
            for _ in 0..nkeys {
                ensure(off + 42 <= used, || bad("entrada de interno cortada"))?;
                let klen = u16_at(page, off);
                ensure(
                    klen <= KEY_MAX && off + 42 + klen <= used,
                    || bad("entrada de interno fuera de límites"),
                )?;
                let child = ChildEntry {
                    key: page[off + 42..off + 42 + klen].to_vec(),
                    page: u64_at(page, off + 2),
                    hash: hash_at(page, off + 10),
                };
                ensure(child.page >= 2, || bad("hijo en una página de superbloque"))?;
                children.push(child);
                off += 42 + klen;
            }
            Entries::Branch(children)
        }
        _ => return Err(bad("tipo de página desconocido")),
    };
    ensure(off == used, || bad("las entradas no terminan en used"))?;
    let node = Node { level, gen: u64_at(page, 8), payload_len: used - NODE_HEADER, entries };
    ensure(node.keys().windows(2).all(|pair| pair[0] < pair[1]), || bad("claves fuera de orden"))?;
    Ok(node)
}

pub struct ChainPage {
    pub gen: u64,
    pub first_seq: u64,
    pub next_page: u64,
    pub next_hash: Hash,
    pub entries: Vec<u64>,
}

/// Decodifica una página de la cadena de libres según el README.
pub fn parse_chain_page(page: &Page, page_no: u64) -> Result<ChainPage, String> {
    let bad = |why: &str| format!("página de cadena {page_no}: {why}");
    let count = u16_at(page, 2);
    ensure(page[0] == 3 && page[1] == 0 && u32_at(page, 4) == 0, || bad("cabecera inválida"))?;
    ensure((1..=FL_PER_PAGE).contains(&count), || bad("cantidad de entradas inválida"))?;
    ensure(
        page[FL_HEADER + 8 * count..].iter().all(|&b| b == 0),
        || bad("bytes no nulos después de las entradas"),
    )?;
    let link = ChainPage {
        gen: u64_at(page, 8),
        first_seq: u64_at(page, 16),
        next_page: u64_at(page, 24),
        next_hash: hash_at(page, 32),
        entries: (0..count).map(|i| u64_at(page, FL_HEADER + 8 * i)).collect(),
    };
    ensure(link.first_seq.checked_add(count as u64).is_some(), || bad("secuencia desbordada"))?;
    let link_ok = if link.first_seq == 0 {
        link.next_page == 0 && link.next_hash == [0u8; 32]
    } else {
        link.next_page >= 2
    };
    ensure(link_ok, || bad("enlace incoherente con la secuencia"))?;
    ensure(link.entries.iter().all(|&e| e >= 2), || bad("entrada que apunta a un superbloque"))?;
    Ok(link)
}

// ---------------------------------------------------------------------- //
// Límites de claves y partición de páginas                                //
// ---------------------------------------------------------------------- //

/// Lo que el padre promete sobre un nodo: cuál es su primera clave (exacta) y
/// bajo qué clave quedan todas las suyas.
struct Bounds {
    first_key: Option<Vec<u8>>,
    upper: Option<Vec<u8>>,
}

impl Bounds {
    fn check(&self, node: &Node, page_no: u64) -> Result<(), String> {
        let keys = node.keys();
        if let Some(first) = &self.first_key {
            ensure(
                keys[0] == first.as_slice(),
                || format!("página {page_no}: su primera clave no es la que guarda el padre"),
            )?;
        }
        if let Some(upper) = &self.upper {
            ensure(
                keys.iter().all(|k| *k < upper.as_slice()),
                || format!("página {page_no}: clave fuera del rango del padre"),
            )?;
        }
        Ok(())
    }
}

fn check_partition(sb: &Sb, report: &Report) -> Result<(), String> {
    let mut owner: BTreeMap<u64, &str> = BTreeMap::new();
    let mut claim = |page_no: u64, who: &'static str| -> Result<(), String> {
        ensure(
            page_no >= 2 && page_no < sb.page_count,
            || format!("{who}: página {page_no} fuera de rango"),
        )?;
        match owner.insert(page_no, who) {
            None => Ok(()),
            Some(other) => Err(format!("la página {page_no} es a la vez '{other}' y '{who}'")),
        }
    };
    for &p in &report.tree_pages {
        claim(p, "árbol")?;
    }
    for &p in &report.chain_pages {
        claim(p, "cadena de libres")?;
    }
    for &(p, _) in &report.free_entries {
        claim(p, "entrada libre")?;
    }
    let orphans: Vec<u64> = (2..sb.page_count).filter(|p| !owner.contains_key(p)).collect();
    ensure(orphans.is_empty(), || format!("páginas huérfanas (ni árbol, ni cadena, ni libres): {orphans:?}"))
}
