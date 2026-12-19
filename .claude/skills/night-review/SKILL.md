---
name: night-review
description: Revisión matutina de un turno nocturno de sotOs - leer el informe, revisar los commits de la rama night/…, decidir cuáles se incorporan a main y promover o descartar las propuestas del auditor. Úsala cuando se pregunte "qué hizo el turno de anoche", "revisar la rama night", "incorporar lo de la noche" o al empezar el día después de un just night.
---

# Revisar un turno nocturno

El turno deja dos cosas: una rama `night/<fecha>` en un árbol de trabajo aparte y una carpeta
`build/night/<fecha>/` con `report.md`, `session.log` y un `.patch` por cada intento que no
se confirmó. Nada de eso tocó `main` ni salió de la máquina.

## 1 · Ubicarse

```
just night-status                      # última noche: rama, commits, ruta del informe
git log --oneline <base>..night/<fecha>
```

`<base>` está en la primera línea del informe y en `build/night/<fecha>/base`. Si la noche
empezó con cambios sin confirmar en `main`, la base es un commit de **instantánea** (`noche ·
instantánea del árbol de trabajo…`) cuyo padre es el `HEAD` de entonces: contiene ese trabajo
sin confirmar, y no se incorpora.

## 2 · Leer antes de incorporar

Lee `report.md` entero y preséntale a la persona, en este orden:

1. Lo que quedó **bloqueado o pendiente de una persona**, con su motivo. Es lo que necesita
   una decisión.
2. Los commits, uno por línea, con lo que el informe dice que **no** se verificó (etapas
   `SKIP`, Intel/AMD, hardware).
3. Las propuestas nuevas del auditor.

Después revisa cada commit como revisarías el de un compañero: `git show <commit>`. El
verificador nocturno ya lo aprobó, pero aprobó contra el criterio del ítem. Si el ítem estaba
mal planteado, el commit puede estar bien hecho y sobrar igual.

Si el informe no existe o está a medias, la sesión se cortó: `session.log` dice dónde, y los
commits que haya en la rama siguen siendo válidos uno por uno.

## 3 · Incorporar

Pregunta qué se incorpora. No hagas `merge`, `rebase`, `cherry-pick` ni `push` sin que la
persona lo pida para esos commits.

Caso simple, `main` no cambió desde la base y la base no es una instantánea:

```
git merge --ff-only night/<fecha>
```

Caso habitual, la base es una instantánea o `main` avanzó: los commits de la noche se llevan
encima del `main` de hoy, dejando fuera la instantánea.

```
git cherry-pick <base>..night/<fecha>          # todos
git cherry-pick <commit> <commit>              # o solo los elegidos
```

Si `main` todavía tiene sin confirmar el mismo trabajo que la instantánea, los commits de la
noche aplican limpio sobre el árbol de trabajo, pero `cherry-pick` exige un árbol sin cambios
en los archivos que toca. Lo normal es confirmar primero ese trabajo y después traer la noche.

Después de incorporar, corre el escalón T1 de `sotos-verify` en `main`: los commits se
verificaron sobre otra base.

## 4 · La lista de trabajo

`tools/night/backlog.md` viaja con los commits de la noche. Con la persona:

- Cada `proposed` pasa a `todo` (se acepta), se reescribe, o se borra.
- Cada `blocked` se reformula en algo más chico, pasa a `needs-human`, o se borra.
- Se añaden los ítems nuevos que la persona quiera para la noche siguiente.

Un ítem sirve para la noche si cabe en un cambio pequeño y su «hecho cuando» es un comando.
«Mejorar el rendimiento de sotFS» no sirve; «`sotfs_wal_replay` no revisa la longitud del
marco contra el tamaño del registro: prueba de host con un marco de longitud 0xFFFFFFFF y su
mutante» sí.

## 5 · Limpiar

Cuando la rama ya no hace falta, y solo si la persona lo pide:

```
git worktree remove ../sotOs-ramas/night/<fecha>
git branch -d night/<fecha>          # -D si no se incorporó todo, tras confirmarlo
```

`build/night/<fecha>/` se puede conservar: los registros de campaña son evidencia fechada.
