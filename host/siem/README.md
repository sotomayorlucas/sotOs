# host/siem · el SIEM del lab (Fase 4)

OpenSearch + OpenSearch Dashboards con **Security Analytics**, un shipper (Fluent Bit) y las reglas Sigma de sotOs. sotOs es una **fuente de señal, no un SOC**: esto
es el consumidor open source del NDJSON que exporta `sothostd` (Fase 3). **Nada de esto corre dentro de sotOs.**

Contratos, mediciones y límites: [`docs/management-plane.md`](../../docs/management-plane.md) §9.

## Uso

```bash
just siem-up                                   # OpenSearch + Dashboards (la primera vez genera las credenciales en ~/.local/state/sotos-siem/siem.env, 0600)
just siem-setup                                # plantilla estricta, pipeline, tipo de log, reglas Sigma, detector y dashboard (idempotente)
just siem-ship ~/.local/state/sothostd/lab-01/export     # el shipper lee export/events-*.ndjson de la instancia
# → http://127.0.0.1:15601/app/dashboards#/view/sotos-dashboard   (usuario admin; la contraseña está en siem.env)

just test-siem-rules                           # CI de las reglas con Zircolite sobre sesiones grabadas (sin VM ni Docker; entra en la línea de base)
just test-siem                                 # el criterio de salida EN VIVO: VM real → hallazgo en OpenSearch, con la latencia medida (~20 min)
just siem-record                               # regraba las sesiones de fixtures/ desde la VM real
```

Todo escucha **solo en `127.0.0.1`** (OpenSearch `:19200`, Dashboards `:15601`); acceso remoto: túnel SSH, como el daemon del host. Versiones **fijadas** (OpenSearch 3.9.0,
Fluent Bit 5.1.3): un gate que depende de `latest` no es reproducible. Necesita ~4,5 GB de RAM libres para el stack y no es compatible con el barrido paralelo de gates (ese
corre cada gate en un sandbox sin el socket de Docker).

## Qué hay

| Archivo | Qué es |
|---|---|
| `siemctl.py` | levanta, endurece y carga el stack (`init up setup ship reset findings down`). Solo biblioteca estándar. |
| `docker-compose.yml` | OpenSearch (1 nodo, seguridad activada), Dashboards y el shipper (perfil `ship`). |
| `opensearch_dashboards.yml` | la configuración de la imagen con dos cambios marcados (host, multi-tenencia apagada). |
| `index-template.json`, `ingest-pipeline.json`, `rule-fields.json` | **GENERADOS** por `tools/sottrace_schema.py` desde el contrato: el mapping estricto del índice, el pipeline de ingesta y la tabla campo-de-regla → campo-del-índice. No se editan a mano; `sottrace_schema.py sync` falla si se desfasan. |
| `fluent-bit/` | el shipper: `tail` del archivo exportado → `_id` determinista `<instancia>-<seq>` (Lua) → `_bulk create`. |
| `rules/*.yml` | las reglas Sigma. |
| `rules/tests/boundary.json` | casos de borde para el `--test-rules` de Zircolite. |
| `oracle.py` | la semántica de cada regla escrita aparte, en Python: lo contra lo que se comparan Zircolite **y** Security Analytics. |
| `fixtures/*.ndjson` | sesiones grabadas de la VM real (vista del host, tal cual las exporta `sothostd`). |
| `dashboards.py` | el dashboard **como código** (objetos guardados de Dashboards). |
| `zircolite.lock` | versión y sha256 de Zircolite (se baja a `~/.cache/sotos-siem`, solo para CI). |

## Agregar una regla

1. `rules/<nombre>.yml`: Sigma con `logsource: {product: sotos, category: sottrace}`, **sin modificadores** (`|gte`, `|contains`… ver abajo) y con campos de `rule-fields.json`.
   Si necesita un umbral numérico, se calcula en el pipeline (`OS_DERIVED` en `tools/sottrace_schema.py`) y la regla compara por igualdad.
2. Su oráculo en `oracle.py` (`match` y `near_miss`: un evento del mismo tipo que **no** debe detectar).
3. Si hace falta una sesión que la ejercite: `just siem-record` (o un escenario nuevo en `tools/siem-record.py`).
4. `just test-siem-rules`; después `just siem-setup` y `just test-siem`.

## Lo que se descubrió midiendo (cada punto tiene una prueba que lo guarda)

- **Un campo `query` objeto cuelga la creación del detector.** El índice interno de consultas de Security Analytics reserva `query`, `index` y `monitor_id`; OCSF define `query` como
  objeto en la actividad DNS. El detector no responde al cliente y el nodo queda en un bucle de reintentos (>10 000 errores, 150 % de CPU). El pipeline renombra `query` → `dns_query`.
- **Un modificador numérico se acepta sin error y nunca dispara.** `probe_rdtsc|gte: 2` se convierte en la consulta de texto `("probe_rdtsc" "gte" 2)`.
- **Dos disparadores en un detector duplican cada hallazgo.** Aunque el segundo no coincida con ninguna regla.
- **Reindexar el mismo `_id` vuelve a disparar el monitor** (nuevo `seq_no`): con `write_operation index` reenviar todo pasaba de 4 a 8 hallazgos. Con `create` el duplicado
  recibe un 409 (que Fluent Bit cuenta como aceptado) y el documento no se toca.
- **`queries` es un campo `nested` en los hallazgos**: una agregación `terms` común devuelve vacío; el gráfico «hallazgos por tipo» es un Vega con agregación anidada.
- **El patrón de índice creado por API necesita su lista de campos** o el campo de tiempo «no se encuentra»; sale del mismo mapping.

## Límites

- `kibanaserver` es un usuario **reservado** de la configuración de demostración: la API no deja cambiarle la contraseña (ni borrarlo). Queda con la de demostración, alcanzable
  solo desde esta máquina. Reemplazar la configuración de seguridad (certificados propios, hashes, `securityadmin`) es la Fase 7.
- El certificado es el de demostración autofirmado y el shipper no lo verifica (`tls.verify: off`) dentro de la red del compose. En un despliegue separado, CA propia (Fase 7).
- El roadmap deja abierto si el SIEM comparte máquina con sotOs; esto lo despliega en contenedores en la misma máquina. Separarlo cambia el host en `fluent-bit.yaml`, la
  publicación de puertos y los certificados.
- Una instancia, un índice (`sotos-events`), sin retención ni rollover (ISM).
