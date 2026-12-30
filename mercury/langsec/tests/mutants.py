#!/usr/bin/env python3
"""Controles negativos: planta defectos conocidos y comprueba que cada prueba los detecta.
Una prueba que sigue en verde frente a su mutante no esta midiendo nada.

Mutantes del C generado (out/node_descriptor.h): se corre el diferencial y CBMC sobre cada uno.
Mutantes de comic-vm (cvm/vm_run.rs, vm_verify.rs, sha256.rs): se corre reject_vm, la carga de un .cvm1 real,
los vectores de SHA-256, la comparacion VM/nativo y el fuzz del verificador.
Mutantes de comic-rs (comic-rs/src/): se compila cada uno y se le corren el oraculo dual de los seis contratos,
reject.py dual, el fuzz dual, el interprete de comic-rs contra el de comic.py, y los artefactos que emite el
mutante (C, Rust, .cvm1) contra el interprete de comic.py.
uso: tests/mutants.py [--cbmc] [--solo-c | --solo-vm | --solo-rs]   (despues de ./build.sh)"""
import os, subprocess, sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

C_MUTANTS = [
    ("M1 sin chequeo de bytes sobrantes", "  if (c.pos != c.end) return COMIC_E_TRAIL;\n", ""),
    ("M2 lectura un byte fuera de rango", "  if (w > c->end - c->pos) return COMIC_E_TRUNC;\n  uint64_t x = 0;",
     "  if (w > c->end - c->pos + 1) return COMIC_E_TRUNC;\n  uint64_t x = 0;"),
    ("M3 relleno pad_zero sin chequear", ") return COMIC_E_PAD;", " && 0) return COMIC_E_PAD;"),
    ("M4 '>' cambiado por '>=' en un where", "(v_valid_until > v_valid_from)", "(v_valid_until >= v_valid_from)"),
    ("M5 endianness invertido", "x |= y << (8 * (le ? i : w - 1 - i));", "x |= y << (8 * (le ? w - 1 - i : i));"),
    ("M6 cota de endpoints 8 -> 9 (equivalente: el where ya corta antes)", "if (v_endpoint_count > UINT64_C(8)) return COMIC_E_COUNT;", "if (v_endpoint_count > UINT64_C(9)) return COMIC_E_COUNT;"),
    ("M7 rango de endpoint_count 1..8 -> 1..9", "comic_in(v_endpoint_count, UINT64_C(1), UINT64_C(8))", "comic_in(v_endpoint_count, UINT64_C(1), UINT64_C(9))"),
]
VM_MUTANTS = [
    ("V1 fuel: no multiplica por la cota del lazo", "iter_steps.checked_mul(ctx.max_bound)", "iter_steps.checked_mul(1)"),
    ("V2 acepta saltos al mismo pc", "if target <= pc || target >= n {", "if target < pc || target >= n {"),
    ("V3 no exige progreso en los lazos (L3)", "if cur_mb == 0 {\n                    return Err(VerifyError::ZeroProgressLoop { pc });\n                }", ""),
    ("V4 JMP_IF_CMP no valida el destino", "check_fwd(tgt, loop_depth, &loop_stack)?;\n                pending_targets.set(tgt);\n                propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;\n                // fallthrough", "pending_targets.set(tgt);\n                propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;\n                // fallthrough"),
    ("V5 JMP_IF_CMP no registra el destino como pendiente", "pending_targets.set(tgt);\n                propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;\n                // fallthrough", "propagate(tgt, cur_mask, cur_mb, next_st, &mut reachable, &mut init_regs, &mut min_bytes, &mut steps)?;\n                // fallthrough"),
    ("V6 JMP_IF_CMP: run() salta con la comparacion invertida", "pc = if taken { (fb >> 4) as usize } else { pc + 1 };", "pc = if !taken { (fb >> 4) as usize } else { pc + 1 };"),
    ("V7 no une las mascaras de registros en los destinos", "iregs[dst] &= mask;", "iregs[dst] |= mask;"),
    ("V8 cvm_load acepta bytes sobrantes", "if bytes.len() > total { return Err(CvmLoadError::TrailingBytes { extra: bytes.len() - total }); }", ""),
    ("V9 cvm_load no compara min_bytes con el de verify", "if min_bytes < vmin { return Err(CvmLoadError::MinBelowVerified { verified: vmin }); }", ""),
    ("V10 cvm_load no compara la cota de pasos declarada", "if declared < vsteps { return Err(CvmLoadError::StepsBelowVerified { verified: vsteps }); }", ""),
    ("V11 cvm_load no mira el relleno de la tabla de saltos", "if pad != [0u8; 6] { return Err(CvmLoadError::JumpPadNonZero { index: i }); }", ""),
    ("V12 un slot con carga fallida sigue entregando el programa anterior", "    slot.loaded = false;\n    if bytes.len() < CVM1_HEADER", "    if bytes.len() < CVM1_HEADER"),
    ("V13 check() no aplica la cota semantica min_bytes", "if len < self.min_bytes as usize {", "if false {"),
    ("V14 cvm_load acepta inmediatos sin referenciar", "if let Some(index) = first_unmarked(&used.imm, imm_count) { return Err(CvmLoadError::UnusedImm { index }); }", ""),
    ("V15 cvm_load acepta entradas de jump_table sin referenciar", "if let Some(index) = first_unmarked(&used.jump, jump_count) { return Err(CvmLoadError::UnusedJumpArm { index }); }", ""),
    ("V16 cvm_load acepta bytes de const_pool sin referenciar", "if let Some(index) = first_unmarked(&used.konst, const_len) { return Err(CvmLoadError::UnusedConstByte { index }); }", ""),
    ("V17 verify no marca el maximo de CHECK_RANGE como usado", "                mark(&mut used.imm, max_idx);\n", ""),
    ("V18 MAX_CONSTS vuelve a 16384", "pub const MAX_CONSTS: usize = 1024;", "pub const MAX_CONSTS: usize = 16_384;"),
    ("V19 sha256: relleno de un bloque con 56 bytes de resto", "if rest.len() >= 56 {", "if rest.len() > 56 {"),
    ("V20 sha256: largo en bytes en vez de bits", "(data.len() as u64).wrapping_mul(8)", "(data.len() as u64)"),
]


RS_MUTANTS = [
    ("R1 canon: limites de un rango en orden inverso", "canon.rs", 'Expr::In(x, a, b) => format!("(in {} {} {})", ex(x), ex(a), ex(b)),', 'Expr::In(x, a, b) => format!("(in {} {} {})", ex(x), ex(b), ex(a)),'),
    ("R1b plegado: la resta de constantes da la vuelta", "ast.rs", "Op::Sub => Val::I(a.checked_sub(b).ok_or(ArithFail)?),", "Op::Sub => Val::I(a.wrapping_sub(b)),"),
    ("R2 NNF: !(a < b) baja como a > b", "emit_cvm.rs", "Cmp::Lt => Cmp::Ge,\n            Cmp::Le => Cmp::Gt,", "Cmp::Lt => Cmp::Gt,\n            Cmp::Le => Cmp::Gt,"),
    ("R3 L5: no exige que el bitfield cubra el ancho", "parser.rs", "if total != 8 * base.width() as u128 {", "if false && total != 8 * base.width() as u128 {"),
    ("R4 emit_c: endianness invertido", "emit_c.rs", "let (w, le) = (prim.width(), prim.le() as u8);", "let (w, le) = (prim.width(), !prim.le() as u8);"),
    ("R4b emit_rs: where con el predicado sin negar", "emit_rs.rs", 'ls.push(format!("if !{} {{ return Err(E_WHERE); }}", ex(e)));', 'ls.push(format!("if {} {{ return Err(E_WHERE); }}", ex(e)));'),
    ("R5 emit_cvm1: declara un paso menos", "emit_cvm.rs", "h.extend_from_slice(&(st as u32).to_le_bytes());", "h.extend_from_slice(&(st as u32 - 1).to_le_bytes());"),
    ("R6 encode: acepta val != 0 en un evento de bytes", "eval.rs", "if e.len != n || e.val != 0 || end > self.src.len() as u128 {", "if e.len != n || end > self.src.len() as u128 {"),
    ("R7 L3: acepta arreglos de elementos de 0 bytes", "check.rs", "if s.min == 0 {", "if false && s.min == 0 {"),
    ("R8 intervalos: a < c toma c como cota inclusiva", "check.rs", "Op::Lt => iv.1 = iv.1.min(c - 1),", "Op::Lt => iv.1 = iv.1.min(c),"),
]


def rs_mutants():
    """Cada mutante de comic-rs contra todas las pruebas que usan a comic.py como segunda opinion."""
    here = os.getcwd()
    names = [f for f in os.listdir("comic-rs/src")]
    files = {f: open(f"comic-rs/src/{f}").read() for f in names}
    det = lambda r: "detecta" if r.returncode != 0 else "no detecta"
    for i, (name, f, a, b) in enumerate(RS_MUTANTS, 1):
        assert files[f].count(a) == 1, (name, files[f].count(a))
        d = f"out/crsmut{i}"
        os.makedirs(f"{d}/comic-rs/src", exist_ok=True)
        os.makedirs(f"{d}/cvm", exist_ok=True)
        for n, t in files.items():
            open(f"{d}/comic-rs/src/{n}", "w").write(t.replace(a, b) if n == f else t)
        open(f"{d}/cvm/sha256.rs", "w").write(open("cvm/sha256.rs").read())
        r = sh(f"rustc -O --edition 2021 -A warnings {d}/comic-rs/src/main.rs -o {d}/comic-rs-bin")
        assert r.returncode == 0, r.stderr[-2000:]
        rs = f"{here}/{d}/comic-rs-bin"
        res = [f"dual 6 contratos {det(sh(f'tests/dual.sh {rs}'))}", f"reject dual {det(sh(f'python3 tests/reject.py {rs}'))}",
               f"fuzz dual {det(sh(f'python3 tests/fuzz_dual.py 3000 4 {rs}'))}"]
        arts = []
        for n in ("node_descriptor", "torture"):
            g = f"grammars/{n}.comic"
            interp = sh(f"python3 tests/diff.py {g} {rs}+eval+{g} --n 300 --maxlen 6000")
            arts.append(f"interprete {'detecta' if interp.returncode != 0 else 'no detecta'}")
            P = sh(f"{rs} prefix {g}").stdout.strip()
            ok = sh(f"{rs} emit-c {g} > {d}/{n}.h && {rs} emit-rs {g} > {d}/{n}.rs && {rs} emit-cvm1 {g} > {d}/{n}.cvm1").returncode == 0
            if not ok:
                arts.append("no emite")
                continue
            c = sh(f"gcc -std=c11 -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -include {d}/{n}.h -DP={P} -DPU={P.upper()} tests/driver.c -o {d}/{n}.cdrv")
            r2 = sh(f"rustc -O -C overflow-checks=on --edition 2021 tests/driver.rs -o {d}/{n}.rdrv", env=dict(os.environ, COMIC_GEN=f"{here}/{d}/{n}.rs"))
            if c.returncode or r2.returncode:
                arts.append("lo emitido no compila")
                continue
            dc = sh(f"python3 tests/diff.py {g} {d}/{n}.cdrv --n 300 --maxlen 6000", env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
            dr = sh(f"python3 tests/diff.py {g} {d}/{n}.rdrv --n 300 --maxlen 6000")
            v = sh(f"out/{n}.cvm1drv {d}/{n}.cvm1 < out/{n}.corpus")
            arts.append(f"C {'detecta' if dc.returncode != 0 else 'no detecta'}, Rust {'detecta' if dr.returncode != 0 else 'no detecta'}, .cvm1 {'detecta' if v.returncode != 0 else 'no detecta'}")
        print(f"{name:50s} " + "; ".join(res) + f"; node_descriptor: {arts[0]}, {arts[1] if len(arts) > 1 else ''}; torture: " + ", ".join(arts[2:]), flush=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)


def main():
    if "--solo-rs" in sys.argv:
        return rs_mutants()
    src = open("out/node_descriptor.h").read()
    for i, (name, a, b) in enumerate([] if "--solo-vm" in sys.argv else C_MUTANTS, 1):
        assert src.count(a) >= 1, name  # solo la primera aparicion: el lector
        hdr = f"out/mut{i}.h"
        open(hdr, "w").write(src.replace(a, b, 1))
        P = "merkur_atina_descriptor_v1"
        r = sh(f"gcc -std=c11 -O2 -fsanitize=address,undefined -fno-sanitize-recover=all -include {hdr} -DP={P} -DPU={P.upper()} tests/driver.c -o out/mut{i}.cdrv")
        assert r.returncode == 0, r.stderr
        d = sh(f"python3 tests/diff.py grammars/node_descriptor.comic out/mut{i}.cdrv --n 600", env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
        print(f"{name:42s} diferencial: {'detecta' if d.returncode == 1 else 'NO detecta'}", flush=True)
    if "--cbmc" in sys.argv and "--solo-vm" not in sys.argv:  # lento: minutos por mutante
        ps = [(C_MUTANTS[i - 1][0], subprocess.Popen(f"tests/cbmc.sh node_descriptor parse out/mut{i}.h", shell=True, stdout=subprocess.PIPE, text=True)) for i in (1, 2, 3)]
        for name, p in ps:
            o = p.communicate()[0].strip()
            print(f"{name:42s} CBMC A1-A4: {'detecta' if 'FAILED' in o else ('no detecta' if 'SUCCESSFUL' in o else 'sin resultado')}  [{o}]", flush=True)
    if "--solo-c" in sys.argv:
        return
    files = {f: open(f"cvm/{f}").read() for f in ("mod.rs", "vm_run.rs", "vm_verify.rs", "sha256.rs")}
    here = os.getcwd()
    sh("python3 tests/sha_vectors.py > out/sha_vectors.txt")
    for i, (name, a, b) in enumerate(VM_MUTANTS, 1):
        assert sum(t.count(a) for t in files.values()) == 1, (name, [t.count(a) for t in files.values()])
        os.makedirs(f"out/vmmut{i}", exist_ok=True)
        for f, t in files.items():
            open(f"out/vmmut{i}/{f}", "w").write(t.replace(a, b))
        mv = f"{here}/out/vmmut{i}/mod.rs"
        res = []
        r = sh(f"rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 tests/reject_vm.rs -o out/vmmut{i}_reject", env=dict(os.environ, COMIC_VM=mv))
        assert r.returncode == 0, r.stderr[-2000:]
        rj = sh(f"out/vmmut{i}_reject")
        res.append(f"reject_vm {'detecta' if rj.returncode != 0 else 'NO detecta'}")
        r = sh(f"rustc -O --edition 2021 tests/cvm1_driver.rs -o out/vmmut{i}_cvm1", env=dict(os.environ, COMIC_VM=mv, COMIC_GEN=f"{here}/out/node_descriptor.rs"))
        assert r.returncode == 0, r.stderr[-2000:]
        c1 = sh(f"out/vmmut{i}_cvm1 out/node_descriptor.cvm1 < out/node_descriptor.corpus")
        r = sh(f"rustc -O --edition 2021 tests/sha_driver.rs -o out/vmmut{i}_sha", env=dict(os.environ, COMIC_VM=mv))
        assert r.returncode == 0, r.stderr[-2000:]
        sv = sh(f"out/vmmut{i}_sha < out/sha_vectors.txt")
        res.append(f".cvm1 real {'detecta' if c1.returncode != 0 else 'no detecta'}, vectores sha {'detecta' if sv.returncode != 0 else 'no detecta'}")
        for n in ("node_descriptor", "torture"):
            env = dict(os.environ, COMIC_VM=mv, COMIC_GEN=f"{here}/out/{n}.rs", COMIC_CVM=f"{here}/out/{n}.cvm.rs")
            r = sh(f"rustc -O -C overflow-checks=on -C debug-assertions=on --edition 2021 tests/cvm_driver.rs -o out/vmmut{i}_{n}", env=env)
            assert r.returncode == 0, r.stderr[-2000:]
            a1 = sh(f"out/vmmut{i}_{n} < out/{n}.corpus")
            a2 = sh(f"timeout 120 out/vmmut{i}_{n} fuzz 200000 1 < out/{n}.corpus")
            res.append(f"{n}: VM/nativo {'detecta' if a1.returncode != 0 else 'no detecta'}, fuzz {'detecta' if a2.returncode != 0 else 'no detecta'}")
        print(f"{name:42s} " + "; ".join(res), flush=True)
    rs_mutants()


main()
