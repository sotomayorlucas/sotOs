#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fuzzing acotado de la etapa de enlace de DNP3, en las dos arquitecturas y en el host.

tests/fuzz/dnp3_fuzz.c hace el trabajo y dice qué exige en cada vuelta. Acá se lo
corre compilado para el host, para aarch64 y para riscv64 (las dos últimas bajo la
emulación de usuario de QEMU) con las mismas semillas, y los tres resúmenes tienen
que coincidir. Como control, una copia del código con un defecto plantado tiene
que hacer fallar al programa.

Es acotado: vueltas y semillas fijas. Que no encuentre nada no es una prueba; lo
que está verificado para toda trama, dentro de sus cotas, es lo que comprueba CBMC
(docs/ARCHITECTURE.md, sección 6).

uso: dnp3_fuzz.py [vueltas por semilla] [semillas]
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import board

BUILD = os.path.join(board.ROOT, 'build')
PROGRAMS = (('host', [os.path.join(board.BUILD, 'host', 'dnp3_fuzz')]),
            ('aarch64', ['qemu-aarch64', os.path.join(BUILD, 'guest', 'dnp3_fuzz.elf')]),
            ('riscv64', ['qemu-riscv64', os.path.join(BUILD, 'riscv64', 'guest', 'dnp3_fuzz.elf')]))
SOURCE = os.path.join(board.ROOT, 'mercury', 'dnp3', 'dnp3_link.c')
FUZZER = os.path.join(board.ROOT, 'tests', 'fuzz', 'dnp3_fuzz.c')
# Un cambio por copia de dnp3_link.c, y por qué se tiene que notar.
MUTANTS = (
    ('if (1 + DNP3_LINK_HEADER + user_len > cap)', 'if (DNP3_LINK_HEADER + user_len > cap)'),        # un byte de mas en el registro
    ('if (len != dnp3_wire_size(user_len))', 'if (len < dnp3_wire_size(user_len))'),                # acepta una trama con cola
    ('if (!crc_matches(frame + in, take)) return DNP3_LINK_E_BLOCK_CRC;', ''),                      # no mira el CRC de los datos
    ('return n >= total ? (int)total : 0;', 'return (int)total;'),                                  # delimita mas de lo que hay
    ('if (len < DNP3_LINK_HEADER + DNP3_CRC || ', 'if ('),                                          # lee antes de saber si hay
)


def build_mutant(which, out):
    with open(SOURCE, encoding='utf-8') as f:
        text = f.read()
    old, new = MUTANTS[which]
    if text.count(old) != 1:
        raise SystemExit('dnp3_fuzz: el defecto %d ya no se puede plantar' % (which + 1))
    mutated = out + '.c'
    with open(mutated, 'w', encoding='utf-8') as f:
        f.write(text.replace(old, new))
    subprocess.run([shutil.which('gcc') or 'cc', '-O2', '-w', '-DFUZZ_ON_HOST', '-I', os.path.dirname(SOURCE), '-o', out, FUZZER, mutated], check=True)


def run(command, seed, rounds):
    done = subprocess.run([*command, str(seed), str(rounds)], capture_output=True, text=True)
    return done.returncode, (done.stdout + done.stderr).strip()


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 60000
    seeds = range(1, 1 + (int(sys.argv[2]) if len(sys.argv) > 2 else 2))
    here = [(name, command) for name, command in PROGRAMS if os.path.exists(command[-1]) and (len(command) == 1 or shutil.which(command[0]))]
    ok = len(here) >= 2
    if not ok:
        print('  FALLA hacen falta al menos dos de los tres programas, y estan: %s' % [name for name, _ in here])
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, os.cpu_count() or 2)) as pool:
        jobs = {(name, seed): pool.submit(run, command, seed, rounds) for name, command in here for seed in seeds}
    for seed in seeds:
        answers = {name: jobs[name, seed].result() for name, _ in here}
        same = len({text for _, text in answers.values()}) == 1 and all(code == 0 for code, _ in answers.values())
        ok &= same
        print(('  ok   ' if same else '  FALLA ') + 'semilla %d, igual en %s: %s' % (
            seed, ', '.join(answers), next(iter(answers.values()))[1] if same else answers))
    for name, _ in PROGRAMS:
        if name not in dict(here):
            board.omitted('el fuzzing de dnp3_link en ' + name, 'no esta compilado o falta su emulador de usuario')
    caught = 0
    with tempfile.TemporaryDirectory() as tmp:
        for which in range(len(MUTANTS)):
            program = os.path.join(tmp, 'mutant%d' % which)
            build_mutant(which, program)
            caught += run([program], 1, 20000)[0] < 0           # abort() o un acceso a la página sin permisos
    ok &= caught == len(MUTANTS)
    print(('  ok   ' if caught == len(MUTANTS) else '  FALLA ') + 'se detectan %d de los %d defectos plantados en dnp3_link.c' % (caught, len(MUTANTS)))
    print('dnp3_fuzz: ' + ('ok' if ok else 'FALLA'))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
