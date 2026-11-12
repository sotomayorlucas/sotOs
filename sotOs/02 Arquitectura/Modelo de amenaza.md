---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura, seguridad]
estado: completo
---

# Modelo de amenaza

sotOs es un *honeypot de alta interacción*: deja que el atacante entre, se mueva, coseche credenciales y persista — y observa todo mientras lo contiene.

## El atacante

- Entra por SSH (o HTTP/TLS) a un **sotBox Tier-2** que se presenta como una distro real (Fedora/Debian/OpenSUSE/Alpine).
- Su `$SHELL` carga rc files reales, `/etc/passwd` es una *planta* fabricada, las escrituras se aíslan y se *reapean* al desconectar.

## Los tres niveles de contención

| Mecanismo | Qué contiene |
|---|---|
| **capabilities (sotKernel)** | sin token infalsificable no hay acceso a un recurso |
| **pledge** | compuerta de clases de operación estilo OpenBSD, estrechada monotónicamente |
| **tiers (funtores)** | 0 real · 1 silenciado · 2 aislado — la vista se falsifica sin que el proceso lo note |

## Lo que se observa (la "verdad")

- **Telemetría de syscalls** — el oráculo/`sottrace` ve cada syscall; el atacante no.
- **Procedencia (prov)** — daVE emite eventos de *procedencia* (sujeto → objeto → cap).
- **Anomalías** — curvatura del grafo del FS (ransomware/lateral/exfil), fork-bombs, lecturas canary, recon→exfil.
- **Inyección** — daVE detecta hilos que arrancan *fuera de todo módulo mapeado* (la firma de `CreateRemoteThread`/mapeo de secciones/APC).

## La asimetría es el punto

La promoción de tier es un **swap de puntero** entre funtores — el proceso **no puede saber en qué tier está; el operador sí**. Esa asimetría es la *killer feature*.

Ver [[Tiers y STAR (funtores)]], [[Modelo de capacidades]], [[04 LucAs/anomaly + antidos|anomaly · antidos]], [[08 daVE/telemetry|daVE · telemetría]].
