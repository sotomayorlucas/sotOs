#!/usr/bin/env python3
"""Fase 7 · un puente de «tunel» del lado del cliente: escucha en HTTP plano en 127.0.0.1:P y habla con el panel (HTTPS + certificado de cliente) con la identidad que se le da.

Para que sirve: la pagina de sothostd exige un navegador con un certificado de cliente instalado.  En un Chrome headless de prueba no hay forma de importar uno (no hay `certutil` ni
politicas de empresa sin root), asi que el gate de la pagina le pone adelante ESTE puente, que hace de la maquina del usuario: el navegador habla con el puente y el puente presenta el
certificado.  Es lo mismo que una persona con un tunel SSH o una VPN y su certificado en el navegador, salvo UN paso: el de «seleccionar el certificado» del propio navegador
(no es codigo nuestro y no se probo).  NO es parte del producto: no se instala.

Reescribe `Host` y `Origin` de cada peticion al par que el daemon espera (https://127.0.0.1:<puerto del daemon>), y por cada peticion normal cierra la conexion (asi no hay peticiones sin reescribir en una conexion reutilizada).
"""
import socket, ssl, threading


def _pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class Bridge:
    def __init__(self, daemon_port, ctx, listen_port=0):
        self.dport, self.ctx = daemon_port, ctx
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen_port))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.closed = True
        try:
            self.srv.close()
        except OSError:
            pass

    def _accept(self):
        while not self.closed:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                d = c.recv(65536)
                if not d:
                    c.close()
                    return
                head += d
            h, _, rest = head.partition(b"\r\n\r\n")
            lines = h.decode("latin-1").split("\r\n")
            upgrade = any(ln.split(":", 1)[0].lower() == "upgrade" for ln in lines[1:])     # ANTES de recorrer: Chrome manda `Connection` antes que `Upgrade`
            out = [lines[0]]
            for ln in lines[1:]:
                k = ln.split(":", 1)[0].lower()
                if k == "host":
                    ln = f"Host: 127.0.0.1:{self.dport}"
                elif k == "origin":
                    ln = f"Origin: https://127.0.0.1:{self.dport}"
                elif k == "connection" and not upgrade:
                    continue
                out.append(ln)
            if not upgrade:
                out.append("Connection: close")
            up = self.ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.dport), timeout=30), server_hostname="127.0.0.1")
            up.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + rest)
            t = threading.Thread(target=_pipe, args=(c, up), daemon=True)
            t.start()
            _pipe(up, c)
        except (OSError, ssl.SSLError):
            try:
                c.close()
            except OSError:
                pass
