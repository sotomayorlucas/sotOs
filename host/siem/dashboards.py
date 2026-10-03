"""Fase 4 · el dashboard basico del SIEM de sotOs: instancias, hallazgos por tipo y linea de tiempo por sesion de atacante.

Son objetos guardados de OpenSearch Dashboards definidos COMO CODIGO (no un export binario de la UI): `siemctl.py setup` los importa por la API, es idempotente
y un cambio se revisa en un diff.  Los campos son los del indice `sotos-events` (el contrato, ver tools/sottrace_schema.py) y los de los hallazgos de Security Analytics.
"""
import json

EVENTS, FINDINGS = "sotos-events", "sotos-findings"

_KIND = {"keyword": "string", "boolean": "boolean", "date": "date", "ip": "ip", "long": "number", "integer": "number", "unsigned_long": "number"}


def index_pattern_fields(mappings):
    """La lista de campos de un patron de indice, que Dashboards guarda COMO ATRIBUTO: un patron creado por la API sin ella no resuelve ni el campo de tiempo
    («Could not locate that index-pattern-field»).  Sale del mismo mapping del contrato que crea el indice."""
    out = [{"name": n, "type": t, "esTypes": [e], "count": 0, "scripted": False, "searchable": s, "aggregatable": s, "readFromDocValues": s}
           for n, t, e, s in (("_id", "string", "_id", True), ("_index", "string", "_index", True), ("_score", "number", "", False), ("_source", "_source", "_source", False), ("_type", "string", "", False))]
    out[2]["esTypes"], out[3]["esTypes"], out[4]["esTypes"] = [], ["_source"], []

    def walk(props, prefix):
        for k, v in props.items():
            if "properties" in v:
                walk(v["properties"], f"{prefix}{k}.")
                continue
            typ = v["type"]
            if typ == "alias":                       # un alias de regla Sigma: no es un campo del documento
                continue
            out.append({"name": f"{prefix}{k}", "type": _KIND.get(typ, "string"), "esTypes": [typ], "count": 0, "scripted": False,
                        "searchable": True, "aggregatable": True, "readFromDocValues": True})
    walk(mappings["properties"], "")
    return sorted(out, key=lambda f: f["name"])




VEGA_FINDINGS = json.dumps({
    "$schema": "https://vega.github.io/schema/vega-lite/v5.json",
    "data": {"url": {"index": ".opensearch-sap-sotos-findings",
                     "body": {"size": 0, "aggs": {"q": {"nested": {"path": "queries"}, "aggs": {"n": {"terms": {"field": "queries.name", "size": 20}}}}}}},
             "format": {"property": "aggregations.q.n.buckets"}},
    "config": {"kibana": {"renderer": "svg"}},          # SVG y no canvas: el texto del grafico queda en el DOM (accesible y verificable)
    "mark": {"type": "bar", "color": "#c0392b"},
    "encoding": {"y": {"field": "key", "type": "nominal", "title": "regla", "sort": "-x", "axis": {"labelLimit": 360}},
                 "x": {"field": "doc_count", "type": "quantitative", "title": "hallazgos", "axis": {"tickMinStep": 1}}}})


def build_objects(mappings):
    """OBJECTS con la lista de campos del patron de indice resuelta a partir del mapping."""
    objs = json.loads(json.dumps(OBJECTS))
    for o in objs:
        if o["type"] == "index-pattern" and o["id"] == EVENTS:
            o["attributes"]["fields"] = json.dumps(index_pattern_fields(mappings))
    return objs


def _src(index_ref, query="", language="kuery"):
    return json.dumps({"query": {"query": query, "language": language}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def _vis(vid, title, desc, vis_state, index, query=""):
    return {"type": "visualization", "id": vid,
            "attributes": {"title": title, "description": desc, "visState": json.dumps(vis_state), "uiStateJSON": "{}", "version": 1,
                           "kibanaSavedObjectMeta": {"searchSourceJSON": _src(index, query)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": index}]}


def _agg(i, typ, schema, **params):
    return {"id": str(i), "enabled": True, "type": typ, "schema": schema, "params": params}


TABLE_PARAMS = {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False, "sort": {"columnIndex": None, "direction": None}, "showTotal": False, "totalFunc": "sum"}
AXES = {"type": "histogram", "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "style": {}, "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": "eventos"}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "eventos", "id": "1"}, "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "showCircles": True}],
        "addTooltip": True, "addLegend": True, "legendPosition": "right", "times": [], "addTimeMarker": False, "labels": {"show": False}}

OBJECTS = [
    {"type": "index-pattern", "id": EVENTS, "attributes": {"title": EVENTS, "timeFieldName": "time"}, "references": []},

    _vis("sotos-vis-instances", "sotOs · instancias", "Una fila por instancia (VM): cuantos eventos llegaron y cuando fue el ultimo.",
         {"title": "sotOs · instancias", "type": "table",
          "aggs": [_agg(1, "count", "metric"), _agg(2, "max", "metric", field="time", customLabel="ultimo evento"),
                   _agg(3, "terms", "bucket", field="unmapped.sotos.instance", orderBy="1", order="desc", size=20, otherBucket=False, missingBucket=False, customLabel="instancia")],
          "params": TABLE_PARAMS}, EVENTS),
    _vis("sotos-vis-personality", "sotOs · eventos por personalidad", "100 = Windows (daVE) · 200 = Linux (lucAs).",
         {"title": "sotOs · eventos por personalidad", "type": "pie",
          "aggs": [_agg(1, "count", "metric"), _agg(2, "terms", "segment", field="device.os.type_id", orderBy="1", order="desc", size=5, otherBucket=False, missingBucket=False)],
          "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True,
                     "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}}}, EVENTS),
    # Los hallazgos de Security Analytics guardan `queries` como campo NESTED: una agregacion `terms` comun sobre `queries.name` devuelve vacio (hace falta una
    # agregacion nested) y las visualizaciones clasicas no la expresan; por eso este es un grafico Vega con la consulta explicita.
    {"type": "visualization", "id": "sotos-vis-findings",
     "attributes": {"title": "sotOs · hallazgos por tipo", "description": "Una barra por regla Sigma: cuantos hallazgos produjo. Salen de Security Analytics (`queries` es un campo nested: por eso Vega).",
                    "visState": json.dumps({"title": "sotOs · hallazgos por tipo", "type": "vega", "aggs": [], "params": {"spec": VEGA_FINDINGS}}),
                    "uiStateJSON": "{}", "version": 1, "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
     "references": []},
    _vis("sotos-vis-timeline", "sotOs · linea de tiempo por sesion", "Eventos en el tiempo, una serie por conexion (`conn_id`); 0 = sin conexion de red (consola del operador, cajas de daVE).",
         {"title": "sotOs · linea de tiempo por sesion", "type": "histogram",
          "aggs": [_agg(1, "count", "metric"), _agg(2, "date_histogram", "segment", field="time", useNormalizedOpenSearchInterval=True, scaleMetricValues=False, interval="auto",
                                                    drop_partials=False, min_doc_count=1, extended_bounds={}),
                   _agg(3, "terms", "group", field="unmapped.conn_id", orderBy="1", order="desc", size=10, otherBucket=True, otherBucketLabel="otras", missingBucket=False)],
          "params": AXES}, EVENTS),

    {"type": "dashboard", "id": "sotos-dashboard",
     "attributes": {"title": "sotOs · telemetria y hallazgos", "description": "Instancias, hallazgos por tipo y linea de tiempo por sesion de atacante (Fase 4).",
                    "hits": 0, "version": 1, "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 10000},
                    "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
                    "panelsJSON": json.dumps([
                        {"version": "3.9.0", "gridData": {"x": 0, "y": 0, "w": 16, "h": 14, "i": "1"}, "panelIndex": "1", "embeddableConfig": {}, "panelRefName": "panel_0"},
                        {"version": "3.9.0", "gridData": {"x": 16, "y": 0, "w": 16, "h": 14, "i": "2"}, "panelIndex": "2", "embeddableConfig": {}, "panelRefName": "panel_1"},
                        {"version": "3.9.0", "gridData": {"x": 32, "y": 0, "w": 16, "h": 14, "i": "3"}, "panelIndex": "3", "embeddableConfig": {}, "panelRefName": "panel_2"},
                        {"version": "3.9.0", "gridData": {"x": 0, "y": 14, "w": 48, "h": 18, "i": "4"}, "panelIndex": "4", "embeddableConfig": {}, "panelRefName": "panel_3"}]),
                    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
     "references": [{"name": "panel_0", "type": "visualization", "id": "sotos-vis-instances"}, {"name": "panel_1", "type": "visualization", "id": "sotos-vis-findings"},
                    {"name": "panel_2", "type": "visualization", "id": "sotos-vis-personality"}, {"name": "panel_3", "type": "visualization", "id": "sotos-vis-timeline"}]},
]
