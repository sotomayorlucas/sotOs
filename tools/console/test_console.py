#!/usr/bin/env python3
"""Prueba de la consola web (tools/console/server.py): lo que tiene que rechazar, y lo que tiene que leer bien.

Arranca el servidor en un puerto libre, con su estado y sus medios en una carpeta temporal. Con
MUT_CONSOLE=no-token | any-host | any-action | any-path el servidor lleva un defecto a propósito y esta
prueba tiene que fallar (just test-console).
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
        (t / "media/results/r1").mkdir(parents=True)
        (t / "media/results/r1/pafish.txt").write_text("hola")
        (t / "media/secreto.txt").write_text("fuera de results")
        (t / "media/disco.img").write_bytes(b"x" * 10)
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
        self.assertTrue(ids["H-015"]["estado"] and ids["H-015"]["area"] == "sothyper")
        self.assertEqual([f["name"] for f in s["media"]["files"]], ["disco.img"])
        self.assertEqual(len(s["status"]["invariantes"]), 5)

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

    def test_stop_ends_the_whole_run(self):
        server.ACTIONS.update(t_slow=("lenta", "sleep 30"), t_after=("después", "echo despues"))
        self.call("/api/prefs", {"pipelines": {"q": ["t_slow", "t_after"]}})
        jid = self.call("/api/run", {"pipeline": "q"})[1]["id"]
        time.sleep(0.5)
        self.assertEqual(self.call("/api/stop", {"id": jid})[0], 200)
        m = self.wait(jid)["meta"]
        self.assertTrue(m["stopped"] and len(m["steps"]) == 1)


if __name__ == "__main__":
    unittest.main(verbosity=1)
