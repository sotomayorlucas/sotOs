/* sotOs · el prefijo de la API de ESTA pagina: la instancia por defecto (`/api/v1`) o una de la flota (`?instance=NOMBRE` → `/api/v1/instances/NOMBRE`).
 * Se carga PRIMERO.  El nombre se valida con la misma regla que el servidor (minusculas, digitos, guiones): lo que no la cumple se ignora, no se interpola en ninguna URL. */
(() => {
  "use strict";
  const raw = new URLSearchParams(location.search).get("instance");
  const instance = raw && /^[a-z][a-z0-9-]{0,31}$/.test(raw) ? raw : null;
  window.SOT = { instance, api: instance ? "/api/v1/instances/" + instance : "/api/v1" };
  // los enlaces fijos del HTML (ver como texto, estadisticas) apuntan a la instancia elegida
  document.querySelectorAll('a[href^="/api/v1/"]').forEach((a) => { a.setAttribute("href", SOT.api + a.getAttribute("href").slice("/api/v1".length)); });
})();
