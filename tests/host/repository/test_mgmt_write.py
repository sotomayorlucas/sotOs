#!/usr/bin/env python3
"""sotOs · Fase 6 · la escritura transaccional del plano de gestion: las decisiones que NO pueden volver a cambiar en silencio.

Pruebas rapidas, sin VM, sin Docker y sin compilar nada.  Cada una guarda algo que se DECIDIO o se descubrio midiendo (docs/management-plane.md §11):

  * los numeros del protocolo (operaciones y estados) son LOS MISMOS en C (include/mgmt/mgmt.h), Rust (ctl.rs) y Python (tools/mgmt_client.py): tres implementaciones que
    no comparten codigo y que si discrepan en un numero hablan de cosas distintas sin que nada falle;
  * la escritura NACE APAGADA: ni el perfil de laboratorio ni el valor por defecto la habilitan, y el nombre de la clave de fw_cfg es el mismo en el daemon y en orch;
  * el motor es C PURO (solo <string.h>, <stdint.h>, <stddef.h> y dos cabeceras de constantes): es lo que permite probarlo en el host contra el registro STO real;
  * los MUTANTES que los gates exigen cazar son exactamente los ganchos que hay en el codigo (ni uno de mas ni uno de menos: un mutante que ya no existe no prueba nada);
  * cada operacion del protocolo STO que declara protocol.h tiene su rama en el servidor, y el registro WAL de configuracion tiene el numero documentado.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def text(p):
    return (ROOT / p).read_text(encoding="utf-8")


def c_enum(src, name):
    body = re.search(r"enum\s+" + name + r"\s*\{(.*?)\};", src, re.S).group(1)
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    body = re.sub(r"//[^\n]*", "", body)
    out, nxt = {}, 0
    for item in body.split(","):
        item = item.strip()
        if not item:
            continue
        m = re.fullmatch(r"(\w+)\s*(?:=\s*(0x[0-9a-fA-F]+|\d+))?", item)
        assert m, f"no entiendo el item del enum {name}: {item!r}"
        nxt = int(m.group(2), 0) if m.group(2) else nxt
        out[m.group(1)] = nxt
        nxt += 1
    return out


class MgmtWriteTest(unittest.TestCase):
    def test_los_numeros_del_protocolo_coinciden_en_las_tres_implementaciones(self):
        h = text("include/mgmt/mgmt.h")
        ops = c_enum(h, "mgmt_cfg_op")
        st = c_enum(h, "mgmt_status")
        rs = text("host/sothostd/src/ctl.rs")
        py = text("tools/mgmt_client.py")
        for name, n in ops.items():
            short = name.replace("MGMT_OP_", "")
            m = re.search(r"pub const OP_" + short + r": u64 = (\d+);", rs)
            self.assertTrue(m and int(m.group(1)) == n, f"{name}={n}: Rust dice {m and m.group(1)}")
            m = re.search(short + r"=(\d+)", py)
            self.assertTrue(m and int(m.group(1)) == n, f"{name}={n}: Python dice {m and m.group(1)}")
        names = re.search(r'status_name\(s: u64\).*?\[(.*?)\]\.get', rs, re.S).group(1)
        rust_names = re.findall(r'"([A-Z_]+)"', names)
        c_names = [k.replace("MGMT_E_", "").replace("MGMT_OK", "OK") for k, _ in sorted(st.items(), key=lambda kv: kv[1])]
        self.assertEqual(rust_names, c_names, "los nombres de estado de Rust son los de mgmt.h, en el mismo orden")
        py_names = re.search(r"STATUS = \[(.*?)\]", py, re.S).group(1)
        self.assertEqual(re.findall(r'"([A-Z_]+)"', py_names), c_names, "y los de Python tambien")
        for n in ("CONFLICT", "REFUSED", "NOTFOUND", "STATE"):
            self.assertIn(n, c_names)

    def test_las_operaciones_de_escritura_estan_en_el_rango_de_escritura_y_las_de_lectura_fuera_de_el(self):
        ops = c_enum(text("include/mgmt/mgmt.h"), "mgmt_cfg_op")
        for name, n in ops.items():
            es_escritura = name in ("MGMT_OP_CFG_PREPARE", "MGMT_OP_CFG_COMMIT", "MGMT_OP_CFG_ROLLBACK", "MGMT_OP_CFG_REVERT")
            self.assertEqual(48 <= n <= 63, es_escritura, f"{name}={n}: MGMT_OP_IS_WRITE tiene que coincidir con lo que escribe")
        self.assertIn("#define MGMT_OP_IS_WRITE(op)\t((op) >= 48u && (op) <= 63u)", text("include/mgmt/mgmt.h"))

    def test_las_escrituras_solo_salen_por_call_cfg_y_las_lecturas_no_las_aceptan(self):
        rs = text("host/sothostd/src/ctl.rs")
        lecturas = re.search(r"pub async fn call_read.*?matches!\(op, (.*?)\)\s*\{", rs, re.S).group(1)
        escrituras = re.search(r"pub async fn call_cfg.*?matches!\(op, (.*?)\)\s*\{", rs, re.S).group(1)
        for w in ("OP_CFG_PREPARE", "OP_CFG_COMMIT", "OP_CFG_ROLLBACK", "OP_CFG_REVERT"):
            self.assertNotIn(w, lecturas, f"{w} no puede salir por una lectura")
            self.assertIn(w, escrituras)
        for r in ("OP_CFG_GET", "OP_CFG_HISTORY", "OP_CFG_TXN"):
            self.assertIn(r, lecturas)
            self.assertNotIn(r, escrituras)
        self.assertIn('c == "rw"', rs, "la escritura exige que el guest haya anunciado `rw`")

    def test_la_escritura_nace_apagada_y_la_clave_de_fw_cfg_es_la_misma_en_daemon_y_orch(self):
        lab = text("host/profiles/lab.toml")
        self.assertNotRegex(lab, r"(?m)^\s*write\s*=\s*true", "el perfil de laboratorio NO habilita la escritura: es una decision de despliegue")
        cfg = text("host/sothostd/src/config.rs")
        self.assertRegex(cfg, r"(?s)pub struct ControlCfg \{.*?#\[serde\(default\)\]\s*pub write: bool", "control.write por defecto es false")
        claves = {re.search(r'"(opt/sotos/mgmt_write)', t).group(1) for t in (cfg + text("src/orch/mgmt_ro.c"), )}
        self.assertEqual(claves, {"opt/sotos/mgmt_write"})
        self.assertIn('name=opt/sotos/mgmt_write,string=1', cfg)
        self.assertIn('fwcfg_read_file("opt/sotos/mgmt_write"', text("src/orch/mgmt_ro.c"))

    def test_el_badge_de_escritura_existe_solo_si_el_despliegue_lo_pidio(self):
        sp = text("src/orch/spawn_native.c")
        self.assertRegex(sp, r"want_write \? nproc_give\(&child, ep_slot, MGMT_BADGE_ORCH_W\) : 0", "el cap de escritura solo se da con want_write")
        self.assertRegex(sp, r"char \*argv\[7\] = \{ \(char \*\)name, a1, a2, a3, a4, want_write \? a5 : NULL, NULL \};", "sin escritura, mgmtd no recibe argv[5]")
        w = text("include/mgmt/cfg_wire.h")
        r = text("include/mgmt/ro_wire.h")
        self.assertIn("#define MGMT_BADGE_ORCH_W\t0xA012u", w)
        self.assertIn("#define MGMT_BADGE_ORCH\t\t0xA010u", r)
        ro = text("src/orch/mgmt_ro.c")
        self.assertIn("orch_cfg_handle(&m, &r, m.badge == MGMT_BADGE_ORCH_W)", ro, "solo el badge de escritura habilita las ramas de escritura")
        cfg = text("src/orch/mgmt_cfg.c")
        self.assertIn("if (is_write && !can_write) { rsp_begin(r, MGMT_E_DENIED); return 1; }", cfg)

    def test_el_egreso_total_no_se_puede_abrir_desde_el_plano_de_gestion(self):
        cfg = text("src/orch/mgmt_cfg.c")
        self.assertIn("if (c->value == 1) return restore ? MGMT_OK : MGMT_E_REFUSED;", cfg, "el guest lo rechaza")
        rs = text("host/sothostd/src/cfgtx.rs")
        self.assertIn("no se abre desde el plano de gestion", rs, "y el host lo rechaza antes de preguntar")
        self.assertIn("el nivel 3 es el egreso real de ese proceso", rs)
        self.assertIn("if (c->value > 2) return MGMT_E_BADARGS;", cfg, "el nivel 3 (egreso real de esa caja) tampoco se da desde aca")

    def test_el_motor_es_c_puro(self):
        for f in ("src/orch/mgmt_cfg_core.c", "src/orch/mgmt_cfg_core.h"):
            incs = set(re.findall(r'#include\s+[<"]([^>"]+)[>"]', text(f)))
            self.assertLessEqual(incs, {"stdint.h", "stddef.h", "string.h", "mgmt/mgmt.h", "sto/status.h", "mgmt_cfg_core.h"}, f"{f} no puede depender de nada mas: {incs}")
        reg = {m for m in re.findall(r'#include\s+[<"]([^>"]+)[>"]', text("src/sto/registry.c"))}
        self.assertLessEqual(reg, {"registry.h", "string.h"}, "el registro STO tambien es C puro (sin malloc ni E/S)")

    def _mutantes(self, fuente, gate):
        usados = set(re.findall(r"MUT_[A-Z_]+", text(fuente)))
        pedidos = set(re.findall(r"MUT_[A-Z_]+", text(gate)))
        self.assertEqual(usados, pedidos, f"{gate}: los mutantes que exige cazar son EXACTAMENTE los ganchos de {fuente}")
        self.assertTrue(len(usados) >= 8)

    def test_los_mutantes_de_los_gates_son_los_ganchos_del_codigo(self):
        self._mutantes("src/sto/registry.c", "tools/sto-data-gate.sh")
        self.assertEqual(set(re.findall(r"MUT_[A-Z_]+", text("src/orch/mgmt_cfg_core.c"))), set(re.findall(r"MUT_[A-Z_]+", text("tools/mgmt-cfg-gate.sh"))))

    def test_cada_operacion_del_protocolo_sto_tiene_su_rama(self):
        ops = c_enum(text("include/sto/protocol.h"), "sto_op")
        ipc = text("src/sto/ipc.c")
        for name in ops:
            if name in ("STO_OP_UNWRAP", "STO_OP_BENCH_PING"):
                continue          # UNWRAP es INVOKE en v1; BENCH_PING tiene su rama aparte
            self.assertIn(f"case {name}:", ipc, f"{name} no tiene rama en el servidor")
        self.assertEqual({k: v for k, v in ops.items() if v >= 9 and v < 0xFFFF}, {"STO_OP_PUT": 9, "STO_OP_GET": 10, "STO_OP_UNDO": 11, "STO_OP_HIST": 12, "STO_OP_HIST_OBJ": 13})
        st = c_enum(text("include/sto/status.h"), "sto_status")
        self.assertEqual((st["STO_NOT_UNDOABLE"], st["STO_UNDO_CONFLICT"]), (7, 8))

    def test_el_registro_wal_de_configuracion(self):
        wal = text("include/sotfs/wal.h")
        self.assertRegex(wal, r"SOTFS_WAL_KIND_CONFIG\s*=\s*0x40")
        self.assertIn('_Static_assert(sizeof(sotfs_wal_payload_config_t)         == 40, "config");', wal)
        c = text("src/sotfs/wal.c")
        self.assertIn("#define WAL_CONFIG_KEEP 4u", c)
        self.assertIn("carried += wal_carry_config(old_base, safe_limit);", c, "la compactacion conserva la configuracion APARTE del presupuesto de la historia")

    def test_el_wal_se_levanta_antes_de_restaurar_la_configuracion(self):
        cfg = text("src/orch/mgmt_cfg.c")
        i, j = cfg.index("backends_sotfs_ensure_init();"), cfg.index("restore_from_wal();", cfg.index("int orch_cfg_start"))
        self.assertLess(i, j, "con el WAL sin inicializar no hay nada que restaurar y el journal falla (medido en la VM)")
        self.assertIn("void backends_sotfs_ensure_init(void)", text("src/lucas/backends_sotfs.c"))

    def test_el_egreso_persistido_nunca_se_aplica_al_arrancar(self):
        cfg = text("src/orch/mgmt_cfg.c")
        cuerpo = cfg[cfg.index("static void restore_from_wal"):cfg.index("/* ── arranque")]
        self.assertNotIn("lucas_net_policy_set", cuerpo)
        self.assertNotIn("lucas_egress_guarded_set", cuerpo)
        self.assertIn("NO se aplica", cuerpo)


if __name__ == "__main__":
    unittest.main()
