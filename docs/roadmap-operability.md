# sotOs operability roadmap

Fecha: 2026-06-29
Estado: roadmap maestro aprobado por operador

Cuánto de esto está hecho y en qué orden sigue: [guía de desarrollo](guia-de-desarrollo.md).
Este documento conserva la meta, los principios y las métricas.

## Norte

sotOs debe pasar de demo tecnica a sistema operable durante dias: menos features
nuevas, mas invariantes, mas red mediada, mas gates de larga duracion y mejor
experiencia de operador.

La meta no es que el sistema parezca magico. La meta es que un atacante pueda
usar sotOs durante horas con red aparentemente funcional, mientras el operador
puede observar todo, cortar todo, replayear todo y demostrar que nada escapo.

## Principios

1. Ningun sotbox hostil toca hardware, red real, disco real ni secretos reales
   directamente. Toda autoridad pasa por servicios explicitos.
2. Todo sotbox se puede matar y reclamar completamente mediante su arena de
   capacidades, sin cleanup manual fragil.
3. Toda observabilidad es out-of-band desde el punto de vista del guest.
4. Toda salida a Internet es mediada por politica, nunca por NAT bruto.
5. Cada mentira visible pertenece a una persona coherente: kernel, hostname,
   paquetes, red, logs, filesystem, usuarios, uptime y errores.
6. Todo claim importante tiene gate: compatibilidad, contencion, recursos,
   fidelidad, egress, replay y exportacion.

## Fase A: estabilizacion del nucleo

Congelar features nuevas salvo fixes de seguridad/contencion. Definir el set
pequeno de invariantes que no pueden romperse y convertirlas en gates.

Entregables:

- Diseño de la fase de operabilidad (spec interno).
- Inventario de invariantes y amenazas por servicio.
- Lifecycle canonico de sotbox.
- Resource accounting por sotbox y por servicio.
- Gates de reaping, fork bomb, syscall common surface, `/proc`, VFS, shell SSH,
  escape-deny y egress-deny.

Criterio de avance: ningun sotbox puede retener capacidades, memoria, sockets
virtuales, file handles ni trace buffers despues de ser reaped. Los gates live
que requieran KVM deben reportar `BLOCKED`, no falsos `FAIL`, cuando el host no
tiene `/dev/kvm`.

## Fase B: LucAs como Linux host creible

Expandir compatibilidad por corpus, no por intuicion. Cada workload genera una
matriz: syscall usada, implementacion actual, respuesta en Linux real, respuesta
en sotOs, divergencia, riesgo de fingerprint y riesgo de contencion.

Corpus minimo:

- busybox completo
- curl / wget
- openssh-client
- python / pip controlado
- tar / gzip / findutils / coreutils
- procps / iproute2
- netcat / nmap contenido
- git limitado
- binarios musl subidos por atacante

Entregables:

- Matriz de syscall por corpus.
- Politica "no ENOSYS visible para syscalls comunes".
- `/proc`, `/sys`, `/dev`, netlink superficial, tty/termios, signals, futexes,
  clocks, pids y errores mas coherentes.
- Gates minuto cero y minuto cinco contra referencia Alpine real.

Criterio de avance: la bateria de recon inicial no muestra divergencias
estructurales contra una Alpine real, salvo diffs permitidos y documentados.

## Fase C: egress broker e Internet segura

Internet se modela como broker, no como NAT directo. El guest usa sockets Linux,
pero LucAs traduce a una API de egress; `egress-srv` etiqueta cada flujo con
sotbox, tier, persona, sesion y politica; `policy-srv` decide; servicios synth o
live responden; `sottrace` registra pcap, eventos y grafo.

Modos:

- `No-Net`: solo inbound.
- `SimNet`: Internet falsa para DNS, HTTP(S), NTP, SMTP, FTP, IRC, package
  mirrors, IP-check services y errores plausibles.
- `CacheNet`: respuestas de capturas o mirrors controlados.
- `AllowNet`: acceso real limitado por dominio, IP, puerto, protocolo, tasa y
  tipo de sesion.
- `LiveNet Quarantine`: opt-in, exit node aislado, rate limits, bloqueo de
  RFC1918, metadata endpoints cloud, SMTP saliente y scanning, con kill switch.

Entregables:

- `egress-srv` como unico dueno de salida externa.
- DNS policy, fake package mirrors, NTP, HTTP(S) simulado y pcap completo.
- Kill switch global y limites de conexiones.
- Gates de `curl`, `wget`, `apk`, DNS y TCP sin salida no autorizada.

Criterio de avance: el guest puede usar red de forma creible, pero no puede
escanear, atacar terceros ni tocar redes internas.

## Fase D: persona packs

Construir pocas personas profundas, no muchas superficiales. Cada pack tiene
referencia real capturada y bateria diferencial.

Packs iniciales:

- Alpine minima tipo `prod-db-01`.
- Ubuntu/Debian web server descuidada.
- Appliance/IoT Linux.

Cada pack incluye:

- sistema operativo, kernel, libc, hostname, usuarios, grupos
- shell history, logs, `/etc`, `/proc`, `/sys`
- paquetes instalados, timezone, locale, IPs privadas, DNS, rutas, ARP
- uptime, carga, cron, servicios, errores historicos
- certificados SSH, banners HTTP/TLS, fingerprints TCP/TLS/SSH/HTTP
- politica de salida
- canaries, configs trampa, repos falsos, vecinos falsos y timestamps coherentes

Entregables:

- Bundle reproducible por persona: pcaps, outputs, configs y expected diffs.
- Gates de minuto cero, minuto cinco, minuto treinta, hora tres y dia uno.

Criterio de avance: cada persona resiste recon comun y fingerprint
multiprotocolo sin contradicciones estructurales.

## Fase E: operacion prolongada

Pasar de gate verde a sistema que envejece bien.

Entregables:

- Soak concurrente con SSH, HTTP, recon, uploads, procesos vivos, descargas
  simuladas, conexiones cortadas, shells idle, fork bombs, timeouts, logs
  creciendo y reaping continuo.
- Chaos interno: matar trace, reiniciar egress, llenar pcap, simular DNS lento,
  colgar compositor, forzar errores VFS, suspender un sotbox a mitad de syscall.
- Trace backpressure por politica: samplear, comprimir, spooling, cortar sesion,
  subir tier o preservar solo eventos criticos.

Criterio de avance: memoria en banda, capabilities sin drift, cero egress no
autorizado, colas acotadas, latencia p95 estable, trace spool sin perdida
silenciosa critica, sotboxes reapeables y dashboard usable.

## Fase F: integracion y publicacion

Hacer que otro operador pueda desplegar, correr bateria, generar evidencia y
comparar contra honeypots o VMs Linux sin asistencia.

Entregables:

- CLI: `sotosctl sessions`, `sotosctl egress mode`, `sotosctl trace export`,
  `sotosctl persona validate`, `sotosctl gates`, `sotosctl reap`.
- Dashboard centrado en investigacion: terminal replay, comandos, archivos,
  procesos, sockets, DNS, HTTP/TLS, binarios, hashes, credenciales, honeytokens,
  intentos de escape, cambios de tier y grafo temporal.
- Exportaciones: pcap, NDJSON propio, EVE-compatible JSON, OTel metrics/logs,
  STIX/MISP/OpenCTI.
- Docs de threat model, safe deployment, abuse handling, limitations y
  reproducibility.

Criterio de avance: un operador puede desplegar un sensor, operar sesiones,
exportar evidencia y explicar contencion sin leer serial logs.

## Fuera de camino critico

- Wine queda experimental hasta que Linux deception prolongada con egress mediado
  sea estable.
- No soportar diez distros; tres personas profundas valen mas.
- No Internet real directo por comodidad.
- No TLS/SSH nuevo sin fuzzing, corpus negativo y gates de fingerprint.

## Metricas

Fidelidad:

- porcentaje de comandos sin divergencia estructural
- fingerprints iguales a referencia
- tells conocidos cerrados
- personas validadas

Compatibilidad:

- binarios reales ejecutados
- syscalls cubiertas por corpus
- fallos por syscall, VFS y procfs
- workloads completados

Contencion:

- escapes bloqueados
- egress no autorizado bloqueado
- secretos reales expuestos, objetivo cero
- capacidades y recursos residuales post-reap

Estabilidad:

- sesiones concurrentes
- horas de soak
- memoria maxima/minima
- colas de trazas
- latencia p95 de shell
- crashes recuperables/fatales
- tiempo hasta degradacion

Operabilidad:

- tiempo para desplegar
- pasos manuales
- calidad de replay
- exportaciones generadas
- integracion SIEM/CTI
- claridad de errores

## Orden exacto

1. Invariantes y resource accounting.
2. LucAs/recon fidelity.
3. Egress broker.
4. Persona packs.
5. Soak prolongado.
6. Dashboard/exportacion.
7. Wine.
