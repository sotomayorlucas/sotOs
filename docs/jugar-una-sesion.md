# Jugar una sesion · atacante adentro, operador detras

Tres paneles en una sola ventana: vos de operador, vos de atacante, y la traza
en vivo entre los dos.  Es la forma de ver la caja como la ve cada lado a la
vez.

```sh
just build          # si tocaste algo
just run-3pane      # tmux + socat · abre los tres paneles
```

| panel | que es | como llegar |
|---|---|---|
| 0 (arriba izq.) | **consola del operador** · el plano de la verdad | `Ctrl-b o` |
| 1 (abajo izq.) | **el atacante** · SSH a la caja | idem |
| 2 (derecha) | **sottrace** en vivo por COM2 | idem |

`Ctrl-b z` agranda el panel donde estes · `Ctrl-a x` en el panel 0 apaga QEMU.

## 1 · Elegir con que identidad se presenta la caja

En el panel del OPERADOR, antes de que entre nadie:

```
sotos:/> persona                  # el catalogo + la politica vigente
sotos:/> persona fedora           # las sesiones NUEVAS son Fedora
sotos:/> persona auto             # round-robin · una distro distinta por sesion
sotos:/> persona default          # volver a la de fabrica
```

Afecta a las sesiones **nuevas**, asi que va antes de conectarse.  Un nombre que
no existe se rechaza listando los que hay, sin cambiar nada.

## 2 · Entrar como atacante

El panel 1 espera a que el puerto abra y se conecta solo.  A mano, desde
cualquier terminal:

```sh
ssh -p 18022 -o StrictHostKeyChecking=no root@localhost
```

Cualquier usuario y cualquier contraseña: **el tercer intento entra**.  Esta
asi a proposito, para que parezca un bruteforce exitoso
(`auth_fails >= 2` en `src/net-synth/ssh_transport.c`).

Adentro sos un atacante en un prod box.  Lo que vale la pena tipear, por orden
de lo que hace alguien de verdad:

```sh
id; uname -a; cat /etc/os-release          # donde caí
ps aux; top -bn1; free -m; df -h           # que corre
cat /etc/passwd; ls -la /home/*            # a quien tengo
ip addr; mount; crontab -l                 # como salgo
rpm -qa | head          # o: dpkg -l       # que hay instalado
cat /home/*/.ssh/id_rsa                    # el cebo · esto DEJA RASTRO
echo BACKDOOR >> /root/.ssh/authorized_keys   # la persistencia · contenida
```

Las dos ultimas son las que importan para el panel del operador.

## 3 · Mirar desde atras, mientras el otro teclea

En el panel del OPERADOR, con la sesion viva:

```
sotos:/> sotctl sessions       # quien esta adentro y con que persona
sotos:/> sotctl process        # la lista de procesos VERDADERA (no /proc)
sotos:/> sotctl canary list    # los cebos, y cuales leyo
sotos:/> sotctl overlay        # lo que escribio · contenido, no aplicado
sotos:/> sotctl anomaly        # el anillo de eventos de seguridad
sotos:/> watch                 # el monitor de deception en vivo
```

La diferencia que hay que ver: `sotctl process` lee el plano de la verdad, no
el `/proc` que el atacante ve.  Los dos no coinciden, y esa es toda la idea.

`sotctl sessions` dice `fedora-42` mientras la sesion vive y `(reaped)` cuando
termina — nunca el nombre de otra distro.

## 4 · Intervenir sin que se note

```
sotos:/> sotctl promote <pid>       # subirle el tier a esa caja
sotos:/> sotctl quarantine <pid>    # contencion maxima
sotos:/> sotctl policy net off      # cortarle la salida
sotos:/> sotctl reap <sesion>       # soltar su overlay
```

## 5 · Dos personas a la vez

```
sotos:/> persona auto
```

y abrir sesiones SSH seguidas: la primera es Alpine, la segunda Debian, la
tercera Fedora, la cuarta openSUSE — cada una con su kernel, su libc, su gestor
y su prompt.  `sotctl sessions` las muestra juntas.

Ojo con lo que eso significa: **en un despliegue real esto NO se usa**.  Una
misma IP que cambia de distro entre conexiones es una delacion por si sola.  El
round-robin es la demo de que la costura por sesion existe; el despliegue va
pineado (`persona default`).

## Sin ventana · medir en vez de jugar

```sh
tools/persona-coherence-gate.sh fedora     # ¿cuenta UNA sola historia?
tools/syscall-coverage.sh alpine debian fedora   # ¿que le falta al kernel?
tools/persona-provenance-gate.sh           # ¿de donde salio cada binario?
```

El de cobertura corre 68 usos reales por persona y **falla si midio de menos** —
aprendio a hacerlo despues de mentir tres veces.
