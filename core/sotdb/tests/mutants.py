#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Defectos plantados: la batería tiene que detectar cada uno.

Una batería que pasa no dice nada si también pasaría con el motor roto. Este
script copia el núcleo, le planta UN defecto por vez (un reemplazo de texto
exacto, que tiene que aparecer una sola vez), compila la batería contra esa
copia y la corre. El resultado esperado es que FALLE. Si un mutante sobrevive,
este script termina con error: hay un agujero en las pruebas.

El núcleo real no se toca: los mutantes viven en build/sotdb/mutants/.

Uso:  make -C core/sotdb mutants        (variables: RUSTC, JOBS)
      tests/mutants.py NOMBRE...        solo esos mutantes
      tests/mutants.py --plant-only     solo comprobar que cada reemplazo se aplica
"""
import concurrent.futures
import os
import pathlib
import re
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
BUILD = HERE.parent.parent / "build" / "sotdb" / "mutants"
RUSTC = os.environ.get("RUSTC", "rustc")
FLAGS = ["--edition", "2021", "-C", "opt-level=2", "-C", "overflow-checks=on", "-C", "debug-assertions=on"]

# (nombre, qué defecto es, archivo, texto original, texto mutado)
MUTANTS = [
    ("sin_barrera_de_datos",
     "commit no hace barrier antes de escribir el superbloque",
     "db.rs",
     "        self.allocator().flush_all::<H>()?;\n        self.dev.barrier().map_err(|_| Error::Io)\n",
     "        self.allocator().flush_all::<H>()\n"),
    ("sin_barrera_final",
     "commit devuelve Ok sin barrier después del superbloque",
     "db.rs",
     "        self.dev.write_page(self.work.slot(), &self.out).map_err(|_| Error::Io)?;\n        self.dev.barrier().map_err(|_| Error::Io)\n",
     "        self.dev.write_page(self.work.slot(), &self.out).map_err(|_| Error::Io)\n"),
    ("superbloque_antes_que_los_datos",
     "el superbloque se escribe en la misma tanda que los datos, antes de la primera barrera",
     "db.rs",
     "        self.allocator().flush_all::<H>()?;\n        self.dev.barrier().map_err(|_| Error::Io)\n",
     "        self.allocator().flush_all::<H>()?;\n        self.work.encode::<H>(&mut self.out)?;\n"
     "        self.dev.write_page(self.work.slot(), &self.out).map_err(|_| Error::Io)?;\n"
     "        self.dev.barrier().map_err(|_| Error::Io)\n"),
    ("sobrescribe_en_el_lugar",
     "trata toda página como propia de la transacción: no hay copy-on-write",
     "db.rs",
     "let owned = hdr.gen == self.work.gen;",
     "let owned = hdr.gen <= self.work.gen;"),
    ("sin_verificar_hash",
     "read_verified acepta cualquier contenido",
     "io.rs",
     "if H::hash(buf) != *expected {",
     "if false && H::hash(buf) != *expected {"),
    ("sin_suma_del_superbloque",
     "se acepta un superbloque cuya suma no cierra",
     "superblock.rs",
     "if stored != computed {",
     "if false && stored != computed {"),
    ("recicla_lo_que_ve_un_snapshot",
     "el límite de reutilización ignora los snapshots fijados",
     "freelist.rs",
     "Some(pin) => two_back.min(pin),",
     "Some(_) => two_back,"),
    ("recicla_una_generacion_antes",
     "reutiliza lo liberado por la transacción anterior (T-1 en vez de T-2)",
     "freelist.rs",
     "let two_back = txn_gen.checked_sub(2)?;",
     "let two_back = txn_gen.checked_sub(1)?;"),
    ("no_libera_la_pagina_vieja",
     "al copiar un nodo no anota la página vieja como libre (fuga)",
     "db.rs",
     "            self.free_page(old.page)?;\n            self.alloc_page()?\n",
     "            self.alloc_page()?\n"),
    ("no_libera_al_hermano",
     "al fusionar no anota la página del hermano como libre (fuga)",
     "db.rs",
     "        self.free_page(sibling_ref.page)?;\n",
     ""),
    ("no_fusiona",
     "un nodo que queda chico no se junta con un hermano",
     "db.rs",
     "            if self.wide.len() < NODE_MIN_FILL {",
     "            if self.wide.len() < 1 {"),
    ("separador_equivocado",
     "al partir un nodo, la mitad derecha sube al padre con la clave de la izquierda",
     "db.rs",
     "ChildPtr::new(self.wide.key_at(kind, from)?, page_no, hash)",
     "ChildPtr::new(self.wide.key_at(kind, 0)?, page_no, hash)"),
    ("sin_orden_de_claves",
     "validar un nodo no exige claves estrictamente crecientes",
     "node.rs",
     "            if prev >= key {",
     "            if false && prev >= key {"),
    ("sin_ceros_al_final",
     "validar un nodo no exige ceros después de las entradas",
     "node.rs",
     "    if !is_zero_from(page, hdr.used) {",
     "    if false && !is_zero_from(page, hdr.used) {"),
    ("cursor_de_libres_no_avanza",
     "reutilizar una página libre no avanza fl_consumed: se entrega dos veces",
     "freelist.rs",
     "        self.work.fl_consumed = self.work.fl_consumed.checked_add(1).ok_or(CORRUPT_STRUCTURE)?;\n",
     ""),
    ("pedir_no_vuelca",
     "pedir una página no vuelca las liberadas (el defecto que había hasta v0.6)",
     "freelist.rs",
     "        self.make_room::<H>()?;\n        self.next_page::<H>()",
     "        self.next_page::<H>()"),
]


def plant(name, file, original, mutated):
    """Copia el núcleo y le aplica el reemplazo. Devuelve el directorio de la copia."""
    target = BUILD / name
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(HERE / "src", target / "src")
    path = target / "src" / file
    text = path.read_text()
    if text.count(original) != 1:
        raise SystemExit(f"mutante {name}: el texto a reemplazar aparece {text.count(original)} veces en {file}; "
                         "el núcleo cambió y hay que actualizar tests/mutants.py")
    path.write_text(text.replace(original, mutated))
    return target


def run_mutant(mutant):
    name, what, file, original, mutated = mutant
    target = plant(name, file, original, mutated)
    rlib = target / "libsotdb.rlib"
    binary = target / "sotdb_tests"
    # --cap-lints: el núcleo se compila con `deny(warnings)` y un defecto
    # plantado puede dejar código sin usar; eso no tiene que impedir probarlo.
    build_lib = subprocess.run([RUSTC, *FLAGS, "--cap-lints", "warn", "--crate-type", "rlib", "--crate-name", "sotdb",
                                str(target / "src" / "lib.rs"), "-o", str(rlib)], capture_output=True, text=True)
    if build_lib.returncode != 0:
        return name, what, "NO COMPILA", [build_lib.stderr[-400:]]
    build_tests = subprocess.run([RUSTC, *FLAGS, "--test", str(HERE / "tests" / "main.rs"),
                                  "--extern", f"sotdb={rlib}", "-o", str(binary)], capture_output=True, text=True)
    if build_tests.returncode != 0:
        return name, what, "NO COMPILA", [build_tests.stderr[-400:]]
    env = dict(os.environ, SOTDB_TMPDIR=str(target))
    try:
        run = subprocess.run([str(binary)], capture_output=True, text=True, env=env, timeout=3600)
    except subprocess.TimeoutExpired:
        return name, what, "DETECTADO", ["(la batería no terminó en una hora: cuelgue)"]
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", run.stdout, flags=re.M)))
    if run.returncode == 0:
        return name, what, "SOBREVIVE", []
    return name, what, "DETECTADO", failed or ["(la batería terminó con error sin listar pruebas)"]


def main():
    jobs = int(os.environ.get("JOBS", "4"))
    BUILD.mkdir(parents=True, exist_ok=True)
    if sys.argv[1:] == ["--plant-only"]:
        for name, _, file, original, mutated in MUTANTS:
            plant(name, file, original, mutated)
        print(f"los {len(MUTANTS)} reemplazos se aplican")
        return
    chosen = [m for m in MUTANTS if not sys.argv[1:] or m[0] in sys.argv[1:]]
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(run_mutant, chosen))
    survivors = 0
    for name, what, verdict, failed in results:
        print(f"{verdict:10} {name}: {what}")
        for test in failed:
            print(f"             lo detecta: {test}")
        survivors += verdict != "DETECTADO"
    print(f"\n{len(results) - survivors} de {len(results)} defectos plantados detectados")
    sys.exit(1 if survivors else 0)


if __name__ == "__main__":
    main()
