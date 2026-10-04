# ¿libvirt en lugar de QMP directo? · evaluación (Fase 8)

> El roadmap dice: «evaluar libvirt en lugar de QMP directo **si la flota crece más allá de un host**». Esta es esa evaluación. **Es una evaluación de escritorio: libvirt no está instalado en esta máquina y no se probó nada con él.**
> Lo que sí se midió es lo que `sothostd` hace hoy con QEMU, y eso es lo que manda la conclusión.

## Conclusión

**No ahora.** Con un host, la flota de la Fase 8 se resuelve con el mismo QMP directo (un daemon, N procesos QEMU, un directorio por instancia). libvirt resolvería mejor tres cosas que hoy no existen:
(1) **más de un host** (URIs remotas, migración, pools de almacenamiento), (2) **confinamiento de QEMU** (sVirt / AppArmor, cgroups, un usuario distinto del daemon), (3) **límites de recursos** por dominio. Cuesta, a cambio, **seis cosas** que
el diseño actual usa a propósito (abajo). El argumento más fuerte a favor **no es la escala sino el confinamiento**: el límite de la Fase 7 «la CA y las claves de cliente viven bajo el mismo usuario que QEMU» se cierra con QEMU bajo otro
usuario y confinado, y eso se puede lograr **sin libvirt** (QEMU lanzado por `systemd-run` con otro usuario, o dentro de `bwrap`); es un costo mucho menor que cambiar de backend.

## Qué usa `sothostd` de QEMU (medido en `config.rs`, `vm.rs`, `qmp.rs`)

| Uso | Dónde | ¿Lo da libvirt? |
|---|---|---|
| Arranque directo `-kernel/-initrd` | `qemu_args` | Sí (`<os><kernel>`, `<initrd>`) |
| `-cpu host` con KVM (el perfil de CPU por celda y el sondeo dependen de CPUID faulting) | `vm.cpu` | Sí (`host-passthrough`); el faulting es de KVM, no del frontend |
| **UART ISA extra en `0x2E8` sin crear un COM3** (`-device isa-serial,iobase=0x2e8,irq=3`): el canal de control | `control.enabled` | **No verificado.** libvirt asigna `iobase` por número de puerto y puede crear los intermedios; hay que probarlo. Alternativa: `<qemu:commandline>` |
| `-serial file:` por arranque para el export de COM2 (que **cambia el modo de arranque** del guest) | `serial.audit` | Sí (`<serial type='file'>`), pero el orden de COM1/COM2 hay que fijarlo |
| `-fw_cfg name=opt/sotos/egress` y `.../mgmt_write` (decisiones de despliegue) | `net.egress`, `control.write` | Sí (`<sysinfo type='fwcfg'>` en versiones recientes) |
| Red `user` con **`restrict=on`** y `hostfwd` solo a loopback | `net.restrict`, `net.forward` | **No directo**: `restrict` no está expuesto; `<portForward>` solo con el backend `passt`. `<qemu:commandline>` |
| **QMP propio**: `snapshot-save/load/delete` como TRABAJOS (`job-dismiss`) con `vmstate`+`devices` explícitos, `query-named-block-nodes` | `qmp.rs` | **Parcial.** libvirt es dueño del monitor: su API de snapshots internos con memoria existe pero con otra semántica; el paso crudo (`qemu-monitor-command`) «mancha» el dominio y no está soportado |
| **Readopción**: la VM sobrevive al daemon y se vuelve a tomar por pidfile + QMP | `Vm::adopt` | Sí, y mejor: las VM no dependen de `libvirtd` |
| Nombre de proceso `sothostd-<instancia>` (los gates cuentan procesos así) | `-name …,process=` | **No**: libvirt nombra `qemu-system-x86_64` y pone el dominio en `-name guest=`. Los gates (`ps -C qemu-system-x86`, ya débiles) se reescriben |
| El overlay qcow2 por instancia sobre una imagen dorada raw, con la huella de la dorada | `prepare_overlay` | Sí (`<disk><backingStore>`), pero la política «se niega a arrancar si la dorada cambió» es nuestra |
| Clonar copiando el overlay con sus snapshots y restaurando al arrancar | `fleet::clone_instance` | **No como tal**: `virDomainSnapshot` + `virDomainRevert` sobre el dominio nuevo; la copia del overlay con snapshots internos hay que hacerla igual |

## Lo que se perdería o habría que rehacer

1. **El control fino de QMP** (los trabajos de snapshot, `query-status` con plazo, los eventos que alimentan el panel). Detrás de libvirt se pierde o se pasa por el canal «no soportado».
2. **El modelo de readopción** por pidfile (cambia a «preguntarle a libvirt»; es más simple, pero es otro código y otras pruebas).
3. **El QEMU de mentira de las pruebas** (`tests/fake_qemu.py`): hoy habla QMP real; con libvirt habría que simular el API de libvirt o probar contra libvirt de verdad (`qemu:///session` sin root).
4. **El nombre de proceso** en gates y en `process_is_ours`.
5. **`restrict=on`** y el ISA serial, hoy en argumentos que controlamos; pasarían a `<qemu:commandline>` (salir del modelo declarativo, que era el motivo para usar libvirt).
6. **Privilegios.** `qemu:///system` pide root o el grupo `libvirt`; `qemu:///session` no, pero entonces no hay confinamiento sVirt (que era el argumento a favor).

## Cuándo volver a mirarlo (disparadores concretos)

- **Un segundo host** que se gestione desde el mismo panel (hoy: otro `sothostd` con su propia PKI; el panel común sería un agregador).
- **Un requisito de confinamiento de QEMU** que no se pueda cubrir con otro usuario + `bwrap`/`systemd-run` (p. ej. una auditoría que exija sVirt).
- **Migración en vivo o almacenamiento compartido** (no son necesarios para un laboratorio de honeypots de un host).

## Qué probaría yo primero si se decidiera (una tarde, sin root)

`libvirtd` en modo sesión, un dominio con el XML equivalente al `qemu_args` de `lab.toml`, y tres preguntas con respuesta de sí/no: **¿el ISA serial en `0x2e8` no crea un COM3?**, **¿`snapshot-create` interno con memoria restaura igual que `snapshot-load` por QMP?**,
**¿`restrict=on` pasa por `qemu:commandline`?** Si las tres dan sí, el costo es de reescritura de `vm.rs`/`qmp.rs`, no de diseño.
