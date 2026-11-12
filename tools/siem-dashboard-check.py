#!/usr/bin/env python3
"""Fase 4 · el dashboard del SIEM, en un Chrome real: carga, los cuatro paneles se dibujan CON DATOS y no hay errores.

Chrome headless por el protocolo DevTools (el mismo cliente que usa tools/sothostd-ui-gate.py).  La sesion se obtiene por la API de login de Dashboards (cookie), no
tipeando la contraseña en un formulario.  Sin Chrome sale SKIP.

Usage: tools/siem-dashboard-check.py [--shot salida.png] [--expect-rules "fork fantasma,sondeo"]   (el stack tiene que estar arriba: host/siem/siemctl.py up/setup)
"""
import argparse, importlib.util, json, os, shutil, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SIEM = os.path.join(os.path.dirname(HERE), "host", "siem")
sys.path.insert(0, SIEM)
import siemctl  # noqa: E402

_spec = importlib.util.spec_from_file_location("uigate", os.path.join(HERE, "sothostd-ui-gate.py"))
ui = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(ui)
FAILS = []


def check(name, ok, detail=""):
    print(("PASS · " if ok else "FAIL · ") + name + ((" · " + str(detail)) if detail and not ok else ""), flush=True)
    if not ok: FAILS.append(name)
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shot", default=""); ap.add_argument("--expect-rules", default=""); ap.add_argument("--expect-instance", default="")
    ap.add_argument("--debug-port", type=int, default=19333)
    a = ap.parse_args()
    chrome = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not chrome:
        print("SKIP · no hay Chrome/Chromium"); return 0
    env = siemctl.read_env(); port = siemctl.dash_port()
    # sesion: POST /auth/login -> cookie.  La contraseña no se imprime ni se escribe en ningun lado.
    req = urllib.request.Request(f"http://127.0.0.1:{port}/auth/login", data=json.dumps({"username": "admin", "password": env["OPENSEARCH_INITIAL_ADMIN_PASSWORD"]}).encode(),
                                 headers={"Content-Type": "application/json", "osd-xsrf": "true"}, method="POST")
    try:
        resp = urllib.request.urlopen(req, timeout=20)
    except Exception as e:  # noqa: BLE001
        check("login en Dashboards", False, e); return 1
    cookies = [c.split(";", 1)[0].split("=", 1) for c in resp.headers.get_all("Set-Cookie") or []]
    check("login en Dashboards (cookie de sesion)", len(cookies) >= 1, "sin Set-Cookie")
    cdir = tempfile.mkdtemp(prefix="siem-dash.chrome.")
    ch = subprocess.Popen([chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-extensions", f"--user-data-dir={cdir}",
                           f"--remote-debugging-port={a.debug_port}", "--window-size=1500,1100", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        c = ui.CDP(a.debug_port)
        c.call("Network.enable"); c.call("Runtime.enable"); c.call("Page.enable")
        for k, v in cookies:
            c.call("Network.setCookie", name=k, value=v, domain="127.0.0.1", path="/")
        c.call("Page.navigate", url=f"http://127.0.0.1:{port}/app/dashboards#/view/sotos-dashboard?_g=(time:(from:now-7d,to:now))")
        # El contenido se verifica por TEXTO (textContent incluye el SVG del grafico Vega), no contando elementos del DOM, que cambia con la version de Dashboards.
        def page():
            try:
                return c.js("(document.body||{}).textContent") or ""
            except RuntimeError:               # la pagina todavia esta navegando
                return ""
        want_all = ["sotOs · instancias", "sotOs · hallazgos por tipo", "sotOs · eventos por personalidad", "sotOs · linea de tiempo por sesion"]
        end = time.time() + 90
        body = ""
        while time.time() < end:
            body = page()
            if all(w in body for w in want_all) and "Loading" not in body[-3000:] and "ultimo evento" in body:
                time.sleep(4); body = page(); break
            time.sleep(1)
        for want in want_all:
            check(f"panel «{want}»", want in body)
        bad = [x for x in ("Error in visualization", "Could not locate that", "Saved object", "No matching indices", "Cannot read", "End of input", "No results found") if x in body]
        check("sin mensajes de error ni paneles vacios", not bad, bad)
        for rule in [r.strip() for r in a.expect_rules.split(",") if r.strip()]:
            check(f"el grafico de hallazgos muestra la regla «{rule}»", rule in body, "no aparece en pantalla")
        if a.expect_instance:
            check(f"la tabla de instancias muestra «{a.expect_instance}»", a.expect_instance in body)
        if a.shot:
            c.shot(a.shot); print(f"INFO · captura en {a.shot}")
        c.call("Page.navigate", url="about:blank")
    finally:
        ch.terminate()
        try: ch.wait(5)
        except Exception: ch.kill()
        shutil.rmtree(cdir, ignore_errors=True)
    print(f"\n=== DASHBOARD SIEM: {'FAIL (' + str(len(FAILS)) + '): ' + FAILS[0] if FAILS else 'PASS'} ===")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
