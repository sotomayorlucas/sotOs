// Fase 5 · un binario minimo de HUNTING sobre Graph Hunter, para verificar sin la interfaz que el grafo de procedencia de sotOs responde a hipotesis.
// Usa lo mismo que su API de plataforma: ingesta con el parser generico, `parse_dsl` y `search_temporal_pattern` (con monotonia causal).
// Uso: gh_hunt generic:<a.json> [sysmon:<b.json>] "<hipotesis DSL>" ["<hipotesis DSL>" ...]   ->  una linea de JSON con las entidades, las relaciones y los caminos de cada hipotesis.
// Los conjuntos de datos se ingieren en UNA sesion y las entidades iguales (el mismo nombre de proceso) se fusionan.
// No es parte de Graph Hunter: se compila aparte (host/intel/gh_client.py) contra su repositorio, sin modificarlo.
use graph_hunter_core::{GenericParser, GraphHunter, SysmonJsonParser};
use graph_hunter_dsl::parse_dsl;
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (files, dsls): (Vec<&String>, Vec<&String>) = args.iter().partition(|a| a.starts_with("generic:") || a.starts_with("sysmon:"));
    if files.is_empty() || dsls.is_empty() {
        eprintln!("uso: gh_hunt generic:<a.json> [sysmon:<b.json>] \"<hipotesis>\" ...");
        std::process::exit(2);
    }
    let mut g = GraphHunter::new();
    for f in &files {
        let (fmt, path) = f.split_once(':').unwrap();
        let contents = std::fs::read_to_string(path).expect("no se pudo leer el archivo");
        let ds = Some(format!("sotos-{fmt}"));
        let r = match fmt {
            "sysmon" => g.ingest_logs_chunked(&contents, &SysmonJsonParser, ds, 500, |_, _, _, _| {}),
            _ => g.ingest_logs_chunked(&contents, &GenericParser, ds, 500, |_, _, _, _| {}),
        };
        r.expect("fallo la ingesta");
    }
    let _ = g.sort_edges_by_timestamp();
    let mut hunts = Vec::new();
    for dsl in &dsls {
        match parse_dsl(dsl, None) {
            Ok(p) => match g.search_temporal_pattern(&p.hypothesis, None, Some(10_000)) {
                Ok((paths, truncated)) => {
                    let paths: Vec<Vec<String>> = paths.iter().map(|p| p.iter().map(|s| s.to_string()).collect()).collect();
                    hunts.push(json!({"dsl": dsl, "count": paths.len(), "truncated": truncated, "paths": paths}));
                }
                Err(e) => hunts.push(json!({"dsl": dsl, "error": format!("{e}")})),
            },
            Err(e) => hunts.push(json!({"dsl": dsl, "error": format!("{e}")})),
        }
    }
    println!("{}", json!({"entities": g.entity_count(), "relations": g.relation_count(), "hunts": hunts}));
}
