"""Fase 5 · reglas Sigma GENERADAS a partir de lo que un atacante hizo dentro del engano.

Convierte los IoC (las IP publicas a las que una sesion intento llegar) en dos reglas, con la MISMA lista de destinos:

  * `sotos-gen-ioc-destino` · logsource `sotos`   un evento NET_CONNECT de sottrace a uno de esos destinos.  Cierra el ciclo DENTRO de sotOs: si el atacante (o su infraestructura)
                                                  vuelve, el hallazgo salta en Security Analytics sin que nadie escriba nada.
  * `sotos-gen-ioc-red`     · logsource `network` el mismo destino en el campo `dst_ip` del tipo de log `network` de Security Analytics (el de Zeek/NetFlow/firewall): la deteccion
                                                  para la RED REAL, que es para lo que existe la Fase 5.  Se carga en Security Analytics con `category=network`.

Cada regla lleva un id ESTABLE (uuid5 sobre su nombre, no sobre su contenido) y un TITULO estable (sin el conteo de destinos: Security Analytics busca la regla por titulo): al llegar un IoC
nuevo se regenera la misma regla con una lista mas larga y Security Analytics la ACTUALIZA en vez de acumular una por sesion.  La hora de la regla sale de las observaciones, no del reloj: regenerar sin cambios produce los mismos bytes.

Alcance, dicho: solo IP.  Un dominio o un hash darian reglas de DNS o de archivo, pero sottrace no emite ninguno de los dos (docs/management-plane.md §10).  Las reglas no llevan
modificadores (Security Analytics los convierte en texto libre): una lista de valores es una igualdad con OR.
"""
import datetime as dt
import ipaddress
import pathlib
import sys
import uuid

import yaml

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import attack  # noqa: E402

NS = uuid.UUID("5a0c6f3e-7f1d-4c2b-9a35-0b1d6c7e9f10")


def rid(name):
    return str(uuid.uuid5(NS, f"sigma|{name}"))


def day(ms):
    return dt.datetime.fromtimestamp(ms / 1000, tz=dt.timezone.utc).strftime("%Y/%m/%d")


def generate(obs, inds, misp_uuid=None):
    """[{name, category, text, match}] : las reglas, su tipo de log de Security Analytics y el ORACULO (match(evento) -> bool, sobre eventos de la vista de OpenSearch)."""
    if not inds:
        return []
    ips = sorted({i.value for i in inds}, key=lambda x: ipaddress.ip_address(x))
    first = min(i.first_ms for i in inds)
    last = max(i.last_ms for i in inds)
    techs = sorted({t for o in obs if o.behavior == "egress-attempt" for t in o.techniques})
    tags = ["sotos.generated", "sotos.ioc.ipv4"] + attack.sigma_tags(techs)
    refs = [f"https://localhost:18443/events/view/{misp_uuid}"] if misp_uuid else []
    desc = (f"GENERADA por host/intel/sigmagen.py a partir de {len(inds)} destino(s) a los que un atacante intento salir desde el senuelo: {', '.join(ips)}. "
            "Infraestructura elegida por el atacante (carga util o C2), observada en un solo punto: confianza media. "
            "Alcance, dicho: solo direcciones IP; sottrace no emite dominios ni hashes.")
    rules = []

    def make(name, title, category, product, selection, extra_desc, match):
        body = {"title": title, "id": rid(name), "status": "experimental", "description": desc + " " + extra_desc,
                "author": "sotOs (generado)", "date": day(first), "modified": day(last), "tags": tags,
                "logsource": product, "detection": {"selection": selection, "condition": "selection"},
                "falsepositives": ["trafico legitimo hacia esas direcciones: revisar si la direccion fue reasignada o es un servicio compartido antes de bloquear"],
                "level": "high"}
        if refs:
            body["references"] = refs
        text = yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=170, default_flow_style=False)
        rules.append({"name": name, "category": category, "text": text, "match": match, "ips": ips})

    ipset = set(ips)
    make("sotos-gen-ioc-destino", "sotOs generado - conexion a infraestructura de atacante", "sotos",
         {"product": "sotos", "category": "sottrace"}, {"sot_kind": 4, "dst_ip": ips},
         "Esta regla vigila los NET_CONNECT de sottrace: si el atacante o su infraestructura vuelven al senuelo, salta aca.",
         lambda e: e.get("unmapped", {}).get("sot_kind") == 4 and e.get("dst_endpoint", {}).get("ip") in ipset)
    make("sotos-gen-ioc-red", "sotOs generado - trafico hacia infraestructura de atacante en la red real", "network",
         {"category": "network"}, {"dst_ip": ips},
         "Esta regla es para la RED REAL: el campo dst_ip del tipo de log network (Zeek, NetFlow, firewall) de Security Analytics.",
         lambda e: e.get("dst_endpoint", {}).get("ip") in ipset)
    return rules


def boundary(rules, other_ip="198.51.100.99"):
    """Los casos de borde del `--test-rules` de Zircolite para cada regla generada: cada destino dispara, otro destino y otro tipo de evento no."""
    out = []
    for r in rules:
        d = yaml.safe_load(r["text"])
        tp = [({"sot_kind": 4, "dst_ip": ip} if r["category"] == "sotos" else {"dst_ip": ip}) for ip in r["ips"]]
        tn = [({"sot_kind": 4, "dst_ip": other_ip} if r["category"] == "sotos" else {"dst_ip": other_ip})]
        if r["category"] == "sotos":
            tn.append({"sot_kind": 3, "dst_ip": r["ips"][0]})                  # el mismo destino en un evento que no es NET_CONNECT
        out.append({"id": d["id"], "true_positive": tp, "true_negative": tn})
    return out
