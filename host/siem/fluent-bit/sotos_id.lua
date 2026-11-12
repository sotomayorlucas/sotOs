-- `_id` determinista de cada documento: <instancia>-<seq>.  `seq` es la secuencia de recepcion POR INSTANCIA, a traves de los arranques
-- (unmapped.sotos.seq), asi que identifica un evento de forma unica y estable; la exportacion «al menos una vez» y una relectura del archivo producen el MISMO
-- `_id` y el segundo envio sobrescribe en vez de duplicar.  Una linea sin ese sello (no deberia existir: sothostd solo exporta registros sellados) se indexa
-- igual, con `_id` automatico: se ve en vez de perderse.
function add_id(tag, timestamp, record)
  local u = record["unmapped"]
  local s = u and u["sotos"]
  if s and s["instance"] and s["seq"] then
    record["doc_id"] = string.format("%s-%d", s["instance"], s["seq"])
    return 1, timestamp, record
  end
  return 0, timestamp, record
end
