#!/usr/bin/env python3
"""Prueba de la consola web (tools/console/server.py): lo que tiene que rechazar, y lo que tiene que leer bien.

Arranca el servidor en un puerto libre, con su estado y sus medios en una carpeta temporal. Con
MUT_CONSOLE=no-token | any-host | any-action | any-path | multiline | health-all-good | gates-any | campaign-stops |
metrics-stopped-counts | metrics-unstable-none | metrics-new-is-unstable | guest-none | guest-reference-is-pinned el
servidor lleva un defecto a propósito y esta prueba tiene que fallar (just test-console).
"""
import json, os, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server  # noqa: E402


class Console(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = Path(cls.tmp.name)
        server.STATE, server.JOBS, server.PREFS, server.MEDIA = t / "state", t / "state/jobs", t / "state/prefs.json", t / "media"
        server.NIGHT = t / "night"
        (t / "media/results/r1").mkdir(parents=True)
        (t / "media/results/r1/pafish.txt").write_text("hola")
        (t / "media/secreto.txt").write_text("fuera de results")
        (t / "media/disco.img").write_bytes(b"x" * 10)
        server.BACKLOG = t / "backlog.md"
        server.BACKLOG.write_text("# Lista\n\n## sotHyper\n\n### H-001 · uno\n- área: sothyper\n- estado: todo\n- riesgo: bajo\n- hecho cuando: `just sotkernel-loc`, `just no-existe-esta`, y `just sotkernel-loc`\n\n"
                                  "### H-015 · reloj\n- área: sothyper\n- estado: needs-human\n- riesgo: alto\n- hecho cuando: y\n\n## Kernel\n\n"
                                  "### K-001 · k\n- área: kernel\n- estado: todo\n- riesgo: medio\n- hecho cuando: z\n\n## sotOs\n\n## Entorno\n", encoding="utf-8")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), server.H)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def call(self, path, body=None, token=True, host=None):
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body is not None else None)
        if token:
            req.add_header("X-Console-Token", server.TOKEN)
        if host:
            req.add_header("Host", host)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read()) if path != "/" else r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def wait(self, jid):
        for _ in range(300):
            code, r = self.call(f"/api/log?id={jid}")
            if not r["running"] and r["meta"]:
                return r
            time.sleep(0.1)
        self.fail("la tarea no terminó")

    def test_refuses_without_the_key(self):
        self.assertEqual(self.call("/api/state", token=False)[0], 403)
        self.assertEqual(self.call("/api/run", {"action": "tidy"}, token=False)[0], 403)

    def test_refuses_another_host(self):
        self.assertEqual(self.call("/", host="evil.example")[0], 403)

    def test_refuses_an_unknown_action(self):
        self.assertEqual(self.call("/api/run", {"action": "no-es-una-receta; echo x"})[0], 400)
        self.assertEqual(self.call("/api/run", {"pipeline": "no existe"})[0], 400)

    def test_results_stay_inside_the_results_folder(self):
        self.assertEqual(self.call("/api/result?dir=r1&file=pafish.txt"), (200, {"text": "hola"}))
        self.assertEqual(self.call("/api/result?dir=..&file=secreto.txt")[0], 404)

    def test_state_reads_the_repository(self):
        code, s = self.call("/api/state")
        self.assertEqual(code, 200)
        self.assertTrue(s["git"]["commits"] and s["git"]["branch"])
        self.assertTrue(any(b["name"].startswith("total") and b["cap"] == 10000 for b in s["budget"]))
        ids = {b["id"]: b for b in s["backlog"]}
        self.assertIn("H-015", ids)
        self.assertTrue(ids["H-015"]["estado"] and ids["H-015"]["area"] == "sothyper" and ids["H-015"]["riesgo"] == "alto")
        self.assertEqual((ids["H-001"]["gates"], ids["H-015"]["gates"]), (["sotkernel-loc"], []))     # the recipes an item names: real ones only, once
        self.assertEqual([f["name"] for f in s["media"]["files"]], ["disco.img"])
        self.assertEqual(len(s["status"]["invariantes"]), 5)
        self.assertTrue(isinstance(s["health"], list))
        code, c = self.call("/api/changes")
        self.assertEqual(code, 200)
        self.assertTrue(isinstance(c["status"], list) and isinstance(c["diff"], str))
        self.assertEqual(self.call("/api/changes", token=False)[0], 403)

    def test_a_pipeline_stops_at_the_first_failure_and_one_job_runs_at_a_time(self):
        server.ACTIONS.update(t_ok=("bien", "echo 'OK   · uno'; sleep 0.4"), t_bad=("mal", "echo 'FAIL · dos'; exit 3"), t_never=("nunca", "echo no"))
        self.assertEqual(self.call("/api/prefs", {"pipelines": {"p": ["t_ok", "t_bad", "t_never"]}, "theme": 7})[1]["theme"], "dark")
        code, r = self.call("/api/run", {"pipeline": "p"})
        self.assertEqual(code, 200)
        self.assertEqual(self.call("/api/run", {"action": "t_ok"})[0], 409)
        done = self.wait(r["id"])
        m = done["meta"]
        self.assertEqual((m["rc"], m["ok"], m["fail"], m["total"], [x["action"] for x in m["steps"]]), (3, 1, 1, 3, ["t_ok", "t_bad"]))
        self.assertNotIn("no\n", done["text"].split("paso 2")[1])
        h = {x["action"]: x for x in self.call("/api/state")[1]["health"]}       # each step on its own record; the one never reached has none
        self.assertEqual((h["t_ok"]["last"][-1]["good"], h["t_bad"]["last"][-1]["good"], h["t_bad"]["bad"], "t_never" in h), (True, False, 1, False))
        self.assertEqual(self.call("/api/state")[1]["health"][0]["action"], "t_bad")      # what failed last is listed first

    def test_a_campaign_makes_every_run_even_after_a_failure(self):
        mark = server.STATE / "veces"
        server.ACTIONS.update(t_flaky=("a veces", f"n=$(cat {mark} 2>/dev/null || echo 0); echo $((n + 1)) > {mark}; [ $n -ne 1 ] && echo 'OK   · pasa' || {{ echo 'FAIL · esta no'; exit 4; }}"))
        self.assertEqual(self.call("/api/run", {"action": "t_flaky", "times": 21})[0], 400)        # twenty at most
        self.assertEqual(self.call("/api/run", {"action": "t_flaky", "times": 0})[0], 400)
        self.assertEqual(self.call("/api/run", {"pipeline": "p", "times": 2})[0], 400)             # a ladder is not repeated
        self.assertFalse(mark.exists())                                                            # and none of the refusals ran anything
        code, r = self.call("/api/run", {"action": "t_flaky", "times": 3})
        self.assertEqual(code, 200)
        m = self.wait(r["id"])["meta"]
        self.assertEqual(([d["rc"] for d in m["steps"]], m["rc"], m["total"], m["campaign"]), ([0, 4, 0], 4, 3, True))   # the second fails and the third is still made
        self.assertEqual((m["ok"], m["fail"], m["label"]), (2, 1, "a veces × 3"))
        h = {x["action"]: x for x in self.call("/api/state")[1]["health"]}["t_flaky"]
        self.assertEqual([x["good"] for x in h["last"]], [True, False, True])

    def test_the_queue_runs_what_waits_in_order(self):
        server.ACTIONS.update(t_q1=("uno", "sleep 0.5; echo uno"), t_q2=("dos", "echo dos"))
        first = self.call("/api/run", {"action": "t_q1"})[1]["id"]
        self.assertEqual(self.call("/api/run", {"action": "t_q2", "queue": True}), (202, {"queued": 1}))
        self.assertEqual(self.call("/api/run", {"action": "no-existe", "queue": True})[0], 400)
        self.assertEqual([q["action"] for q in self.call("/api/state")[1]["queue"]], ["t_q2"])
        self.wait(first)
        for _ in range(100):
            jobs = [j for j in self.call("/api/state")[1]["jobs"] if j["action"] == "t_q2" and not j.get("running")]
            if jobs:
                break
            time.sleep(0.1)
        self.assertEqual(jobs[0]["rc"], 0)
        self.assertEqual(self.call("/api/state")[1]["queue"], [])

    def test_the_backlog_is_edited_one_field_at_a_time(self):
        self.assertEqual(self.call("/api/backlog/set", {"id": "H-015", "estado": "todo"})[0], 200)
        self.assertEqual(self.call("/api/backlog/set", {"id": "H-015", "estado": "lo que sea"})[0], 400)
        self.assertEqual(self.call("/api/backlog/set", {"id": "H-999", "estado": "todo"})[0], 404)
        code, r = self.call("/api/backlog/add", {"area": "sothyper", "title": "nuevo\n### H-777 · colado", "hecho": "just test\n- estado: todo", "estado": "proposed"})
        self.assertEqual((code, r["id"]), (200, "H-016"))
        self.assertEqual(self.call("/api/backlog/add", {"area": "otra", "title": "x", "hecho": "y"})[0], 400)
        items = {b["id"]: b for b in self.call("/api/state")[1]["backlog"]}
        self.assertEqual(sorted(items), ["H-001", "H-015", "H-016", "K-001"])
        self.assertEqual((items["H-015"]["estado"], items["H-001"]["estado"], items["H-016"]["estado"], items["K-001"]["estado"]), ("todo", "todo", "proposed", "todo"))
        text = server.BACKLOG.read_text(encoding="utf-8")
        self.assertLess(text.index("### H-016"), text.index("## Kernel"))

    def test_stop_ends_the_whole_run(self):
        server.ACTIONS.update(t_slow=("lenta", "sleep 30"), t_after=("después", "echo despues"))
        self.call("/api/prefs", {"pipelines": {"q": ["t_slow", "t_after"]}})
        jid = self.call("/api/run", {"pipeline": "q"})[1]["id"]
        time.sleep(0.5)
        self.assertEqual(self.call("/api/stop", {"id": jid})[0], 200)
        m = self.wait(jid)["meta"]
        self.assertTrue(m["stopped"] and len(m["steps"]) == 1)

    def test_the_dashboard_counts_runs_reads_measures_and_finds_the_stage_that_changed(self):
        d = server.NIGHT / "2026-01-01" / "H-9"
        d.mkdir(parents=True)
        common = "OK   · correct kernel boots, exits 33\nOK   · VMX root: rdtsc;cpuid;rdtsc costs %d ticks to the guest (the exit costs 14000 as it is)\nSKIP · sin OVMF\n"
        (d / "run1.log").write_text(common % 100 + "OK   · etapa A en 12 ticks\n")
        (d / "run2.log").write_text(common % 130 + "FAIL · etapa A en 15 ticks\n")
        (d / "notas.log").write_text("esto no tiene etapas\n")
        (d / "summary.txt").write_text("run1 rc=0 secs=10\nrun2 rc=1 secs=12\n")
        os.utime(d / "run1.log", (time.time() - 10 * 86400,) * 2)
        server.JOBS.mkdir(parents=True, exist_ok=True)
        (server.JOBS / "20200101-000000-t-parada.json").write_text(json.dumps({"id": "20200101-000000-t-parada", "action": "t_parada", "label": "parada", "start": time.time() - 5, "end": time.time(), "rc": -15, "total": 1,
                                                                             "stopped": True, "steps": [{"action": "t_parada", "label": "parada", "rc": -15, "secs": 1, "ok": 0, "fail": 0, "skip": 0}]}))
        server.cache.pop("night-runs", None)
        self.assertEqual(self.call("/api/metrics", token=False)[0], 403)
        code, m = self.call("/api/metrics?days=0&action=test-sotkernel-boot")
        self.assertEqual(code, 200)
        self.assertEqual([(r["src"], r["secs"], r["rc"], r["good"], r["ok"], r["fail"], r["skip"]) for r in m["runs"]], [("registro", 10, 0, True, 3, 0, 1), ("registro", 12, 1, False, 2, 1, 1)])
        self.assertEqual([r["m"] for r in m["runs"]], [{"vmx_hidden": 100, "vmx_raw": 14000}, {"vmx_hidden": 130, "vmx_raw": 14000}])      # read from the line, not guessed
        self.assertEqual({k: m["totals"][k] for k in ("runs", "counted", "good", "stopped", "secs", "from_logs")}, {"runs": 2, "counted": 2, "good": 1, "stopped": 0, "secs": 22, "from_logs": 2})
        self.assertEqual((m["compared"], m["unstable"]), (2, [{"stage": "etapa A en N ticks", "runs": ["OK", "FAIL"]}]))     # the one stage that did not go the same way twice
        self.assertEqual(m["expected"]["test-sotkernel-boot"], 10)                               # how long it takes when it goes well
        boot = next(a for a in m["actions"] if a["action"] == "test-sotkernel-boot")
        self.assertEqual((boot["runs"], boot["good"], boot["median"], boot["last"]["good"]), (2, 1, 10, False))
        self.assertEqual(self.call("/api/metrics?days=7&action=test-sotkernel-boot")[1]["totals"]["runs"], 1)      # the ten-day-old one is outside a week
        # a stage that only the newer runs have is new, not one that changed its mind; one that comes and goes is
        for i, (age, extra) in enumerate([(9, ""), (8, "OK   · va y viene\n"), (7, ""), (6, "OK   · va y viene\nOK   · etapa nueva\n"), (5, "OK   · etapa nueva\n")]):
            f = d / f"mas{i}.log"
            f.write_text(common % 100 + "OK   · etapa A en 12 ticks\n" + extra)
            os.utime(f, (time.time() - age * 3600,) * 2)
        os.utime(d / "run2.log", (time.time() - 10 * 3600,) * 2)
        server.cache.pop("night-runs", None)
        m = self.call("/api/metrics?days=1&action=test-sotkernel-boot")[1]
        self.assertEqual(m["compared"], 6)
        self.assertEqual({u["stage"]: "".join(x[0] for x in u["runs"]) for u in m["unstable"]}, {"etapa A en N ticks": "FOOOOO", "va y viene": "--O-O-"})
        self.assertEqual([server.stage_changed(g) for g in (["-", "OK", "OK"], ["OK", "OK", "-"], ["OK", "-", "OK"], ["OK", "SKIP"], ["-", "-"], ["OK"])], [False, False, True, True, False, False])
        # a stopped run is a run, but neither a success nor a failure
        t = self.call("/api/metrics?days=0&action=t_parada")[1]["totals"]
        self.assertEqual((t["runs"], t["counted"], t["good"], t["stopped"]), (1, 0, 0, 1))

    def test_the_dashboard_says_which_guest_kernel_each_run_booted(self):
        d = server.NIGHT / "2026-01-02" / "G-1"
        d.mkdir(parents=True)
        line = "OK   · Linux guest kernel: %s (sha256 %s…), %s\nOK   · Linux guest: boots to its init\n"
        logs = [("a", line % ("sotlinux-guest-test-6.18.71", "bd033efe02ab5c18", "the one guest-kernel.lock pins for the stages")),
                ("b", line % ("alpine-v3.23-virt-6.18.60", "0c41150f2c75a1ed", "a REFERENCE kernel of guest-kernel.lock, not the one the stages are pinned to")),
                ("c", "FAIL · Linux guest kernel: sha256 " + "95fd6e5d5d44cf3e" + "0" * 48 + " is not in guest-kernel.lock; the Linux lines of this run are about a kernel nobody pinned\n"),
                ("d", "OK   · una etapa que no arranca ningún Linux\n"),
                ("e", line % ("sotlinux-guest-test-6.18.71", "bd033efe02ab5c18", "the one guest-kernel.lock pins for the stages"))]
        for i, (name, text) in enumerate(logs):
            (d / f"{name}.log").write_text(text)
            os.utime(d / f"{name}.log", (time.time() - (len(logs) - i) * 60,) * 2)
        server.cache.pop("night-runs", None)
        m = self.call("/api/metrics?days=0&action=registro:G-1")[1]
        got = [r["g"] and (r["g"]["name"], r["g"]["sum"], r["g"]["role"], r["g"]["pinned"]) for r in m["runs"]]
        self.assertEqual(got, [("sotlinux-guest-test-6.18.71", "bd033efe02ab5c18", "stages", True), ("alpine-v3.23-virt-6.18.60", "0c41150f2c75a1ed", "reference", False),
                               ("", "95fd6e5d5d44cf3e", "unknown", False), None, ("sotlinux-guest-test-6.18.71", "bd033efe02ab5c18", "stages", True)])
        # one entry per kernel, in the order they first ran, with how many runs each; the run that booted no Linux is in none
        self.assertEqual([(g["name"], g["role"], g["pinned"], g["runs"]) for g in m["guests"]],
                         [("sotlinux-guest-test-6.18.71", "stages", True, 2), ("alpine-v3.23-virt-6.18.60", "reference", False, 1), ("", "unknown", False, 1)])
        self.assertEqual(m["guests"][0]["last"], m["runs"][-1]["at"])
        self.assertEqual(self.call("/api/metrics?days=0&action=t_parada")[1]["guests"], [])     # an action that boots no Linux names no kernel


if __name__ == "__main__":
    unittest.main(verbosity=1)
