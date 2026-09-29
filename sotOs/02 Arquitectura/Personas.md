---
tipo: concepto
area: arquitectura
tags: [concepto, arquitectura, personas]
estado: completo
---

# Personas

Una **persona** es la identidad de una **distro Linux** que un sotBox presenta al atacante. No es un dato global: es un registro **por sesión**, para que varios sotBoxes presenten distros distintas sin contradecirse.

## Las distros

| Persona | os_id | Gestor de paquetes |
|---|---|---|
| Alpine | `alpine` | `apk` |
| Debian | `debian` | `apt`/`dpkg` |
| Fedora | `fedora` | `dnf`/`rpm` |
| openSUSE Leap | `opensuse-leap` | `zypper`/`rpm` |

## Qué define una persona

- `os-release`, `uname`, `hostname`, banner, `PS1`
- `pkg_bins` (qué binarios le pertenecen) y la lista de paquetes (`rpm -qa`/`dpkg -l`)
- `layout` (qué rutas pertenecen a esa distro)
- `buildhost`, `machine-id`

Todo sale de **manifiestos importados de los repos oficiales** (`src/test/personas/*.manifest`, con su sha256), generado en tiempo de compilación — la lista de paquetes es *cierta y trazable*, no inventada.

## El principio

> Una persona es **una fila = una distro**. Ningún renderer (`uname`, `os-release`, `/proc/version`, `rpm -qa`) se contradice, porque todos leen el mismo registro.

Esto mata los *tells* clásicos: un box que dice ser SUSE pero responde paquetes `.fc42` (Fedora) se delata en una sola línea.

## Cómo se elige

La sesión SSH (el `cow_session`) se vincula a una persona; la identidad viaja con la sesión. El operador puede elegir la persona al lanzar una sesión (`persona <nombre>`).

Ver [[04 LucAs/persona_session + functor|persona_session]], [[04 LucAs/backends_static|backends_static]], [[10 Referencias/Binstore y personas|Binstore y personas]].
