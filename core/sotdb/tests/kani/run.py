#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verificación acotada de sotDB con Kani: corre los arneses de tests/kani/.

Cada arnés compila el motor real (src/lib.rs) y le pide a Kani que busque una
ejecución que entre en pánico, desborde una cuenta, lea fuera de un objeto o
viole una aserción, para TODAS las entradas dentro de una cota. La cota está en
la tabla HARNESSES. Fuera de ella no se afirma nada: no es una prueba formal.

Un arnés pasa solo si Kani terminó, ninguna comprobación falló (tampoco las de
desenrollado, que son las que dicen que la cota alcanzó) y todos sus `cover!` se
alcanzan (que el caso interesante exista, y no se cumpla por vacío). Si venció
el tiempo o la memoria es NO CONCLUYENTE, y eso hace fallar la corrida.

Uso:  make -C core/sotdb kani            todos los arneses
      make -C core/sotdb kani-mutants    un defecto plantado por vez, sobre una copia de src/
      tests/kani/run.py [--mutants] [TEXTO...]   solo los que contienen TEXTO
Variables: KANI_JOBS (máximo y por defecto, 5), KANI_TIMEOUT (segundos por arnés, 150).
Sale con 0 si todo pasa, 1 si algo falla o no concluye, 77 si falta la herramienta.
"""
import concurrent.futures
import json
import os
import pathlib
import re
import resource
import shutil
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
SOTDB = HERE.parent.parent
ROOT = SOTDB.parent.parent
CACHE = ROOT / "third_party" / "_cache"
KANI = CACHE / "kani-0.69.0"
BUILD = ROOT / "build" / "verify" / "kani"
JOBS = min(5, int(os.environ.get("KANI_JOBS", "5")))
TIMEOUT = int(os.environ.get("KANI_TIMEOUT", "150"))
MEMORY = 2 * 1024 ** 3  # bytes de memoria virtual por proceso

# Cómo trata CBMC los arreglos largos. No cambia qué se comprueba. ARRAYS_UF (teoría de
# arreglos) relaciona menos lecturas de las que podría: puede inventar una falla, no taparla.
ARRAYS_UF = ["--arrays-uf-always"]
ARRAYS_FLAT = ["--arrays-uf-never"]
ARRAYS_SPLIT = ["--max-field-sensitivity-array-size", "8192"]


def memcmp(n):
    """Vueltas del memcmp de CBMC: comparar hasta n - 1 bytes."""
    return ["--unwindset", "memcmp.0:%d" % n]


# (arnés, qué comprueba, cotas, opciones de CBMC). Los más lentos primero.
HARNESSES = [
    ("wide::proofs::leaf_page_round_trip",
     "push_leaf + emit + validate + leer devuelve lo mismo",
     "2 entradas, claves de 1 y 2 bytes, valores de 2 y 1", memcmp(4) + ARRAYS_SPLIT),
    ("wide::proofs::branch_entries_round_trip",
     "push_branch + leer devuelve lo mismo (sin emit ni validate)",
     "2 entradas, claves de 1 y 2 bytes", memcmp(34) + ARRAYS_SPLIT),
    ("freelist::proofs::chain_page_round_trip",
     "encode + validate + entry devuelve lo mismo",
     "2 entradas", memcmp(34) + ARRAYS_SPLIT),
    ("node::proofs::branch_search_finds_the_child",
     "branch_search elige el ultimo hijo con clave <= la buscada, o el primero",
     "2 entradas bien formadas, payload <= 86, clave <= 1", memcmp(5)),
    ("node::proofs::leaf_accepts_only_well_formed",
     "si check_entries acepta una hoja: claves crecientes y el final justo",
     "3 entradas, payload <= 16", memcmp(6)),
    ("node::proofs::leaf_search_finds_the_slot",
     "leaf_search da la primera clave >= la buscada, y sus limites",
     "2 entradas bien formadas, payload <= 13, clave <= 2", memcmp(7)),
    ("node::proofs::branch_accepts_only_well_formed",
     "si check_entries acepta un interno: claves crecientes, hijos >= 2, el final justo",
     "2 entradas, payload <= 87", memcmp(5)),
    ("freelist::proofs::alloc_with_flush",
     "alloc vuelca antes de quedarse sin lugar donde anotar lo liberado",
     "504 liberadas pendientes; next_page abstraido", memcmp(34)),
    ("freelist::proofs::alloc_without_flush",
     "alloc deja lugar para la proxima liberada",
     "503 liberadas pendientes; next_page abstraido", memcmp(34)),
    ("freelist::proofs::next_page_keeps_invariant",
     "next_page conserva el invariante del asignador y entrega una pagina de datos, y a tiempo",
     "cualquier estado, <= 2 entradas por reciclar", memcmp(34) + ARRAYS_UF),
    ("freelist::proofs::free_with_flush",
     "free vuelca a una pagina de cadena bien enlazada y conserva el invariante",
     "504 liberadas pendientes; next_page abstraido", memcmp(34)),
    ("freelist::proofs::free_without_flush",
     "free anota la pagina y conserva el invariante",
     "503 liberadas pendientes", memcmp(34)),
    ("superblock::proofs::decode_any_page",
     "si decode acepta, valen las relaciones entre campos y el relleno es cero",
     "pagina entera cualquiera; cualquier hash", memcmp(34) + ARRAYS_FLAT),
    ("superblock::proofs::encode_then_decode",
     "encode + decode devuelve el mismo superbloque",
     "todos los valores; hash de juguete", memcmp(34) + ARRAYS_FLAT),
    ("node::proofs::walks_on_any_bytes",
     "offset_of, branch_child y las busquedas no entran en panico sobre bytes sin validar",
     "payload <= 11, clave <= 2, indice cualquiera", memcmp(5)),
    ("wide::proofs::leaf_halves_are_valid",
     "split_point en hojas: las dos mitades entran y superan el relleno minimo",
     "cualquier cantidad de entradas, total <= 5236", []),
    ("wide::proofs::branch_halves_are_valid",
     "split_point en internos: lo mismo",
     "cualquier cantidad de entradas, total <= 5236", []),
    ("freelist::proofs::validate_any_chain_page",
     "si validate acepta una pagina de cadena, valen sus invariantes",
     "pagina entera cualquiera con <= 3 entradas (de 504)", memcmp(34) + ARRAYS_UF),
    ("node::proofs::validate_any_page",
     "si validate acepta: cabecera coherente, ceros al final, y reviso las entradas",
     "pagina entera cualquiera; check_entries abstraida", ARRAYS_UF),
    ("node::proofs::leaf_entry_stays_inside",
     "leaf_entry_at: Ok solo si la entrada esta entera adentro",
     "payload <= 8192, offset cualquiera", ARRAYS_UF),
    ("node::proofs::branch_entry_stays_inside",
     "branch_entry_at: Ok solo si la entrada esta entera adentro",
     "payload <= 8192, offset cualquiera", ARRAYS_UF),
    ("format::proofs::reads_ok_iff_in_range",
     "rd_*: sin panico, y Ok si y solo si el rango entra",
     "buffer <= 40, offset cualquiera", []),
    ("format::proofs::writes_ok_iff_in_range",
     "wr_*: lo mismo; se relee lo escrito y no cambia nada mas",
     "buffer <= 40, offset cualquiera", []),
    ("format::proofs::is_zero_from_is_exact",
     "is_zero_from (la real, sin stub) es exacta",
     "buffer <= 16, offset cualquiera", []),
    ("io::proofs::only_data_pages_reach_the_device",
     "read_verified y write_hashed no piden paginas fuera de rango",
     "todos los valores; cualquier hash", memcmp(34) + ARRAYS_FLAT),
    ("freelist::proofs::reuse_limit_follows_both_rules",
     "reuse_limit cumple F <= T - 2 y F <= S",
     "todos los valores de 64 bits", []),
]

# (nombre, qué defecto es, archivo, original, mutado, arnés que lo tiene que detectar)
MUTANTS = [
    ("lectura_sin_limite", "rd_bytes suma sin comprobar el desborde", "format.rs",
     "    let end = off.checked_add(len).ok_or(CORRUPT_STRUCTURE)?;\n    buf.get(off..end)",
     "    let end = off + len;\n    buf.get(off..end)", "format::proofs::reads_ok_iff_in_range"),
    ("entrada_mas_larga", "leaf_entry_at dice que la entrada termina un byte despues", "node.rs",
     "        end: key_off + klen + vlen,", "        end: key_off + klen + vlen + 1,",
     "node::proofs::leaf_entry_stays_inside"),
    ("clave_sin_maximo", "branch_entry_at no compara klen con KEY_MAX", "node.rs",
     "    if klen > KEY_MAX {", "    if false && klen > KEY_MAX {", "node::proofs::branch_entry_stays_inside"),
    ("claves_repetidas", "check_entries acepta dos claves iguales", "node.rs",
     "            if prev >= key {", "            if prev > key {", "node::proofs::leaf_accepts_only_well_formed"),
    ("hijo_en_superbloque", "check_entries acepta un hijo que es la pagina 1", "node.rs",
     "?.child < FIRST_DATA_PAGE {", "?.child < FIRST_DATA_PAGE - 1 {",
     "node::proofs::branch_accepts_only_well_formed"),
    ("sin_ceros_al_final", "validate no exige ceros despues de las entradas", "node.rs",
     "    if !is_zero_from(page, hdr.used) {", "    if false && !is_zero_from(page, hdr.used) {",
     "node::proofs::validate_any_page"),
    ("busca_el_hijo_anterior", "branch_search no toma el hijo cuya clave es igual", "node.rs",
     "        if entry.key > key {", "        if entry.key >= key {", "node::proofs::branch_search_finds_the_child"),
    ("parte_tarde", "split_point corta a tres cuartos en vez de a la mitad", "wide.rs",
     "        let half = self.len / 2;", "        let half = self.len / 4 * 3;",
     "wide::proofs::leaf_halves_are_valid"),
    ("used_corto", "emit anota `used` sin contar la cabecera", "wide.rs",
     "(NODE_HEADER + entries.len()) as u32", "entries.len() as u32", "wide::proofs::leaf_page_round_trip"),
    ("recicla_una_generacion_antes", "reuse_limit usa T-1 en vez de T-2", "freelist.rs",
     "txn_gen.checked_sub(2)?", "txn_gen.checked_sub(1)?", "freelist::proofs::reuse_limit_follows_both_rules"),
    ("libres_sin_rango", "load_avail acepta entradas fuera del dispositivo", "freelist.rs",
     "            if !is_data_page(e, self.work.page_count) {", "            if false && !is_data_page(e, self.work.page_count) {",
     "freelist::proofs::next_page_keeps_invariant"),
    ("cursor_no_avanza", "take_reusable no avanza fl_consumed", "freelist.rs",
     "self.work.fl_consumed.checked_add(1)", "self.work.fl_consumed.checked_add(0)",
     "freelist::proofs::next_page_keeps_invariant"),
    ("pedir_no_vuelca", "alloc no vuelca (el defecto que habia hasta v0.6)", "freelist.rs",
     "        self.make_room::<H>()?;\n        self.next_page::<H>()", "        self.next_page::<H>()",
     "freelist::proofs::alloc_with_flush"),
    ("no_vuelca_a_tiempo", "deja pasar el limite antes de volcar", "freelist.rs",
     "        if self.space.freed_len >= FL_PER_PAGE {", "        if self.space.freed_len > FL_PER_PAGE {",
     "freelist::proofs::free_with_flush"),
    ("superbloque_en_otra_ranura", "check_consistency no mira la ranura", "superblock.rs",
     "    let in_its_slot = sb.slot() == slot;", "    let in_its_slot = sb.slot() == slot || true;",
     "superblock::proofs::decode_any_page"),
    ("lee_fuera_de_rango", "read_verified le pide al disco cualquier pagina", "io.rs",
     "    if !is_data_page(page_no, page_count) {", "    if false && !is_data_page(page_no, page_count) {",
     "io::proofs::only_data_pages_reach_the_device"),
]


def limit_memory():
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))


def verify(lib, harness, options, out):
    """Corre un arnés. Devuelve (veredicto, detalle, segundos)."""
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    report = out / "report.json"
    command = [str(KANI / "bin" / "kani-driver"), str(lib), "--target-dir", str(out), "--exact", "--harness", harness,
               "-Z", "stubbing", "-Z", "export-json", "--export-json", str(report), "-Z", "unstable-options",
               "--no-assertion-reach-checks", "--output-format", "terse"]
    if options:
        command += ["--cbmc-args", *options]
    env = dict(os.environ, RUSTUP_HOME=str(CACHE / "rustup"), CARGO_HOME=str(CACHE / "cargo"),
               PATH="%s:%s" % (KANI / "bin", os.environ.get("PATH", "")))
    start = time.monotonic()
    with open(out / "log.txt", "w", encoding="utf-8") as log:
        run = subprocess.Popen(command, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT,
                               start_new_session=True, preexec_fn=limit_memory)
        try:
            run.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(run.pid, signal.SIGKILL)
            run.wait()
            return "NO CONCLUYENTE", "vencio el tiempo (%d s)" % TIMEOUT, time.monotonic() - start
    verdict, detail = judge(report, harness, run.returncode)
    return verdict, detail, time.monotonic() - start


def judge(report, harness, status):
    """Lee el informe de Kani. Todo lo que no sea un sí claro no es un sí."""
    if not report.exists():
        return "ERROR", "Kani no llego a verificar (ver log.txt)"
    found = [h for h in json.loads(report.read_text())["harnesses"] if h["name"] == harness]
    if len(found) != 1:
        return "ERROR", "Kani no encontro el arnes"
    outcome = found[0]["outcome"]
    if outcome["kind"] != "COMPLETED":
        return "NO CONCLUYENTE", outcome["kind"]
    failed = found[0]["failed_properties"]
    real = [p for p in failed if p["class"] != "unwind"]
    if real:
        # Kani no arma el mensaje de un panico con formato (un unwrap, por ejemplo).
        texts = {"panico" if "placeholder message" in p["description"] else p["description"] for p in real}
        return "FALLA", "; ".join(sorted(texts))[:160]
    if failed:
        return "NO CONCLUYENTE", "la cota de desenrollado no alcanza"
    covers = found[0]["covers"]
    if covers["total"] and len(covers["satisfied"]) != covers["total"]:
        return "FALLA", "un cover! no se alcanza: el arnes se cumple por vacio"
    if outcome.get("verdict") != "SUCCESS" or status != 0:
        return "ERROR", "Kani termino con estado %d" % status
    return "OK", ""


def check_table():
    """La tabla y los fuentes tienen que nombrar los mismos arneses."""
    written = set()
    for path in HERE.glob("*.rs"):
        for name in re.findall(r"#\[kani::proof\]\n(?:#\[.*\]\n)*fn (\w+)", path.read_text()):
            written.add("%s::proofs::%s" % (path.stem, name))
    listed = {h[0] for h in HARNESSES}
    if written != listed:
        raise SystemExit("run.py: la tabla y los fuentes no coinciden: %s" % sorted(written ^ listed))


def run_all(chosen):
    lib = SOTDB / "src" / "lib.rs"

    def one(row):
        return row, verify(lib, row[0], row[3], BUILD / "run" / row[0].replace("::", "."))

    bad = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        for done in concurrent.futures.as_completed([pool.submit(one, row) for row in chosen]):
            (name, what, bounds, _), (verdict, detail, seconds) = done.result()
            bad += verdict != "OK"
            print("%-14s %5.1f s  %s: %s [%s]%s"
                  % (verdict, seconds, name.replace("::proofs", ""), what, bounds, " -- " + detail if detail else ""), flush=True)
    return bad


def plant(mutant):
    """Copia src/ y tests/kani/ y le planta el defecto a la copia. Devuelve su lib.rs."""
    name, _, file, original, mutated, _ = mutant
    target = BUILD / "mutants" / name
    shutil.rmtree(target, ignore_errors=True)
    shutil.copytree(SOTDB / "src", target / "src")
    shutil.copytree(HERE, target / "tests" / "kani", ignore=shutil.ignore_patterns("__pycache__"))
    path = target / "src" / file
    text = path.read_text()
    if text.count(original) != 1:
        raise SystemExit("mutante %s: el texto aparece %d veces en %s; hay que actualizar run.py"
                         % (name, text.count(original), file))
    # El motor se compila con deny(warnings), y un defecto puede dejar codigo sin usar.
    path.write_text(text.replace(original, mutated))
    lib = target / "src" / "lib.rs"
    lib.write_text(lib.read_text().replace("#![deny(warnings)]\n", ""))
    return lib


def run_mutants(chosen):
    options = {h[0]: h[3] for h in HARNESSES}

    def one(mutant):
        lib = plant(mutant)
        return mutant, verify(lib, mutant[5], options[mutant[5]], lib.parent.parent / "run")

    missed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        for done in concurrent.futures.as_completed([pool.submit(one, m) for m in chosen]):
            (name, what, _, _, _, harness), (verdict, detail, seconds) = done.result()
            # Solo cuenta una comprobacion que falla: ni un tiempo vencido ni una cota corta.
            detected = verdict == "FALLA" and "por vacio" not in detail
            missed += not detected
            print("%-12s %5.1f s  %s: %s -- %s: %s" % ("DETECTADO" if detected else "NO DETECTADO", seconds, name, what,
                  harness.replace("::proofs", ""), detail or verdict), flush=True)
    return missed


def main():
    words = sys.argv[1:]
    mutants = "--mutants" in words
    words = [w for w in words if w != "--mutants"]
    if not (KANI / "bin" / "kani-driver").exists() or not (KANI / "toolchain" / "bin" / "rustc").exists():
        print("kani: falta %s; correr third_party/fetch_verify.sh" % KANI.relative_to(ROOT))
        return 77
    check_table()
    table = MUTANTS if mutants else HARNESSES
    chosen = [row for row in table if not words or any(w in row[0] for w in words)]
    if not chosen:
        raise SystemExit("run.py: ningun nombre contiene %s" % " ".join(words))
    start = time.monotonic()
    bad = run_mutants(chosen) if mutants else run_all(chosen)
    what = "defectos plantados detectados" if mutants else "arneses sin contraejemplo dentro de sus cotas"
    print("kani: %d de %d %s, %.0f s (hasta %d a la vez, 2 GB cada uno)"
          % (len(chosen) - bad, len(chosen), what, time.monotonic() - start, JOBS))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
