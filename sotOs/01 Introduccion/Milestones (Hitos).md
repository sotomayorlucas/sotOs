---
tipo: hito
area: introduccion
tags: [hito, daVE]
estado: completo
---

# Milestones (Hitos)

El trabajo de **daVE** (el emulador NT) se organiza en *hitos* numerados. Cada hito es un hito de capacidad verificable contra el oráculo de Wine.

## Hitos de daVE

| Hito | Qué demuestra |
|---|---|
| **Hito 1a** | un `.exe` imprime (hello_syscall.exe) y termina |
| **Hito 2** | objetos NT sincronizables (mutex/event) |
| **Hito 3** | waits alertables / APCs |
| **Hito 4** | superficie NT completa |
| **Hito 5** | anti-VM / anti-debug → políticas de engaño (`antivm.exe`) |
| **Hito 6** | una ventana (WIN32K, ciclo crear/mostrar/pintar/cerrar) |
| **Hito 7** | WoW64 · PE32 de 32 bits (`wow32.exe`) |
| **Hito 8** | .NET · CLR (`dotnet64.exe` / InstallUtil) |
| **Hito 9** | Mach-O · se *reconoce*, no se carga (`hello.macho`) |

## Líneas de release

- **`v1.4.0-labyrinth`** — validación de laberinto: engañar, contener, resistir (batería de 5 partes).
- **`v1.5`** — resistencia 24 h sobre KVM real.
- **`v2.x`** — línea de compatibilidad (software real sobre Wayland nativo).

## Trabajo reciente (rama `demo/arsenal`)

- **Correr `.exe` sueltos por nombre** — `dave <nombre.exe>` carga del binstore.
- **Superficie NT completa + correr .exe sueltos** (`00df31a`).
- **Cierre de hallazgos del oráculo** — `88→82→79→76→74→71→66→62`.

Ver [[Estado actual]], [[08 daVE/daVE|daVE]], [[09 Validacion/Gates|Gates]].
