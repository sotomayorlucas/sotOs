# sotOs: un host de engaño y compatibilidad sobre seL4, evaluado por capacidades y cargas concretas

**Fuente canónica reconciliada · 5 de septiembre de 2026 · borrador de trabajo**\
Autor del proyecto: Lucas Sotomayor. Esta edición consolida los dos borradores anteriores sin sustituir evidencia por narrativa. La relación con los originales y las decisiones editoriales están en [RECONCILIATION.md](RECONCILIATION.md). No es una versión lista para envío académico: faltan la revisión bibliográfica y una evaluación congelada en un commit limpio.

**English title:** sotOs: A Deception and Compatibility Host on seL4, Evaluated Through Explicit Capabilities and Workloads

**Abstract.** High-interaction deception benefits from running real software while limiting the authority available to an adversarial workload. sotOs combines seL4 capability confinement with a user-level Linux ABI supervisor, per-workload resource arenas, tiered deception policies, and an operator observation plane. Repository evidence supports real SSH/BusyBox interaction, selected CPython and graphical workloads, and Wine console milestones. Focused gates test containment and resource reclamation. Network comparisons support specific TLS fingerprints and a Linux-family active TCP/IP classification; the last retained 30-command shell comparison still records seven structural divergences. A historical one-hour endurance campaign consists of 241 relaunches, not a continuously running 24-hour guest. We describe the architecture and distinguish direct measurements, checkpoint reports, and unverified claims. The system uses modified kernel entry paths; seL4's verification results must not be presented as formal verification of sotOs or its privileged services. Compatibility, containment, and fidelity are reported at the scope of the workloads and probes actually evaluated.

**Resumen.** La decepción de alta interacción se beneficia de ejecutar software real limitando la autoridad de una carga adversaria. sotOs combina confinamiento por capacidades de seL4, un supervisor de ABI Linux en espacio de usuario, arenas de recursos por carga, políticas de engaño por niveles y observación para el operador. La evidencia del repositorio respalda interacción real por SSH/BusyBox, cargas seleccionadas de CPython y gráficas, e hitos de consola de Wine. Gates focales prueban contención y recuperación de recursos. Las comparaciones de red respaldan fingerprints TLS concretos y una clasificación TCP/IP de familia Linux; la última comparación retenida de 30 comandos conserva siete divergencias estructurales. La campaña histórica de una hora comprende 241 relanzamientos, no un invitado continuo durante 24 horas. Describimos la arquitectura distinguiendo mediciones directas, reportes de checkpoints y afirmaciones no verificadas. El sistema modifica caminos de entrada del kernel; los resultados de verificación de seL4 no se presentan como verificación formal de sotOs o sus servicios privilegiados. Compatibilidad, contención y fidelidad se informan al alcance de las cargas y sondas evaluadas.

**Palabras clave:** seL4, capacidades, Linux ABI, deception, honeypot, Wine, evidencia, aislamiento de recursos.

## 1. Problema y contribución

Un señuelo interactivo necesita respuestas coherentes, software útil para el adversario y una frontera de autoridad que impida que la interacción se convierta en acceso no previsto. sotOs explora construir esa fidelidad sobre tareas confinadas por capacidades, atendiendo la ABI Linux desde un supervisor propio en lugar de ejecutar un kernel Linux dentro del señuelo.

La contribución descrita aquí es un sistema operativo de investigación ejecutable con cuatro mecanismos integrados:

1. Una personalidad de ABI Linux que carga y ejecuta binarios sin modificar en tareas seL4.
2. Políticas de lectura, escritura y red que permiten ofrecer una vista señuelo y registrar la actividad.
3. Administración de recursos por arenas, con recuperación al terminar y reciclado en vida para determinadas asignaciones.
4. Una disciplina de gates y comparación diferencial que registra tanto resultados favorables como señales de detección restantes.

No se presenta la compatibilidad general con Linux o Windows como contribución alcanzada. Tampoco se declara novedad frente a todos los sistemas previos sin una revisión bibliográfica. Las aplicaciones y sondas que efectivamente ejercitan estos mecanismos están identificadas en la evaluación.

## 2. Método y modelo de amenaza

Este documento reconcilia fuentes del repositorio al 5 de septiembre de 2026. El árbol de mantenimiento parte de `3422f6fbdb15f15cb26f55f1c10e341eaee61a4f` en `security/entropy-and-key-lifecycle`, con cambios locales. Los resultados históricos conservan su commit y fecha propios; leerlos hoy no los convierte en ensayos de este árbol.

Usamos tres categorías: **resultado retenido** cuando existe una salida identificada de una prueba; **checkpoint documentado** cuando el proyecto registra un hito y sus gates sin un bundle crudo completo en esta revisión; y **diseño** cuando la afirmación proviene del código o su análisis. Un gate existente no equivale a una ejecución exitosa y el lint de un reporte no verifica un serial que no recibe.

El adversario relevante puede ejecutar código dentro de una sotBox, invocar la ABI expuesta, explorar la persona visible y abusar de recursos. Se busca limitar su autoridad directa y controlar los efectos mediados por servicios. Los servicios privilegiados, la política de delegación, el arranque, los drivers y el supervisor deben figurar en el argumento de confianza según la propiedad evaluada. Una explotación del supervisor no está descartada por demostrar que el invitado carece de capacidades de memoria ajena.

La resistencia a canales laterales, la seguridad ante cualquier vulnerabilidad del supervisor, la disponibilidad bajo carga adversaria ilimitada y la verificación formal de todo el sistema no están demostradas por los gates citados. El modelo transaccional específico de [architecture/01-threat-model.md](../../architecture/01-threat-model.md) no sustituye un modelo completo del host.

## 3. Arquitectura y capacidades

La root task configura servicios y delega capacidades. El orquestador `orch` carga procesos y administra memoria, ciclo de vida, IPC y políticas. LucAs, el supervisor de ABI, comparte su espacio de direcciones y atiende las operaciones de los invitados. Cada sotBox tiene su CSpace/VSpace y un endpoint de fallos identificado por badge. Servicios como sotfs, sotnet/net-synth, procd y el compositor consumen IPC o memoria compartida según las delegaciones del arranque.

Esta organización acota los objetos que el invitado puede nombrar directamente. La descripción de [Sistema I](../s1-arquitectura-confinamiento.tex) detalla un CSpace de 16 ranuras con un endpoint y el papel de las arenas. El inventario de [Verificación I](../p1-grafo-capabilities.tex) analiza las delegaciones. Son fuentes concretas para el argumento de autoridad; no certificaciones globales.

La entrada Linux requiere modificaciones al kernel: una marca por hilo conduce las syscalls al camino de fallo correspondiente y otra adaptación preserva el stack de usuario. [Sistema II](../s2-host-abi-linux.tex) las describe. Cualquier afirmación de heredar garantías formales exige fijar plataforma, configuración, versión y cobertura de estas modificaciones. No basta la frase «construido sobre seL4» para declarar verificada la configuración final.

Los recursos también tienen una frontera: pools de arenas, ranuras, descriptores y colas son finitos y compartidos. El confinamiento de autoridad no demuestra equidad o resistencia a toda forma de agotamiento. Las políticas del supervisor y sus cotas son parte del comportamiento operativo que debe medirse.

## 4. ABI Linux y compatibilidad

LucAs proporciona carga ELF estática y dinámica con musl/glibc, memoria virtual, archivos, procesos, señales, futex, IPC y sockets según la cobertura implementada. El README declara 205 casos de despacho y 195 handlers distintos. Esa cardinalidad es una descripción del árbol, no un porcentaje de conformidad Linux; un handler puede atender sólo parte de la semántica de su syscall.

La compatibilidad se evalúa mediante cargas. BusyBox por serial y SSH, un CPython real, GTK3/SDL2/Doom y los PEs de consola Wine ejercitan caminos distintos. Los gates y certificados están indexados en [evidence-map.md](../../evidence-map.md). No todos conservan el mismo nivel de logs crudos o actualidad.

La superficie visible también contiene fachadas deliberadas. Por ejemplo, el reporte T3 documenta una respuesta `ip` coherente con la persona para evitar que AF_NETLINK no implementado la delate. Una fachada puede mejorar la respuesta de las sondas conocidas sin implementar la interfaz completa. Por eso distinguimos semejanza de salida y equivalencia de comportamiento.

## 5. Políticas de engaño y observación

STAR selecciona políticas por nivel: Tier 0 atiende operaciones permitidas sobre la vista real, Tier 1 silencia determinados efectos de escritura y Tier 2 ofrece contenido canario o una vista separada de sesión. El comportamiento concreto depende del backend y del camino de operación; no se afirma que todo syscall tenga una implementación idéntica de los tres niveles.

La demostración SSH ilustra el contrato: el cliente obtiene una sesión real, puede leer el señuelo de `/etc/passwd` y escribir una intención de persistencia, mientras el operador registra credenciales, acceso canario y el destino de esa escritura. El artefacto [ssh-busybox.md](../../evidence/ssh-busybox.md) respalda ese escenario y [escape-deny.md](../../evidence/escape-deny.md) registra una batería focal de contención desde SSH.

sottrace y los logs del operador ofrecen observación fuera del espacio de direcciones del invitado. El certificado anti-ptrace documenta `ptrace_traceme=0` y `TracerPid: 0`. Este resultado se limita a esa superficie; no se denomina invisibilidad universal. La exportación verificable de telemetría y la disponibilidad de los bytes necesarios para comprobar una cadena de integridad requieren evaluación propia, como advierte [Sistema VI](../s6-registro-y-politica.tex).

## 6. Red y comparación diferencial

Los resultados TLS indexados en evidence-map comparan JA3S/JA4S para suites y referencias determinadas. La igualdad del fingerprint observado no demuestra todos los comportamientos TLS, la misma implementación o resistencia a toda sonda activa. Los pcaps generados sólo en `/tmp` necesitan retención o una cadena de hashes y parser para respaldar publicaciones reproducibles.

La comparación TCP conserva respuestas SYN-ACK contra Alpine y el arreglo de opciones y timestamps. El [veredicto nmap del 30 de junio](../../evidence/t2-nmap-os-verdict.md), sobre tap real, clasifica todas sus hipótesis como Linux, con 96% en la primera. La salida también dice que no hay coincidencia exacta y que las condiciones no son ideales. Ese resultado respalda la familia visible para ese escaneo, no una identidad universal de kernel.

La [batería T3 retenida](../../evidence/t3-shell-recon-divergence.md) contiene 30 comandos:

| Clasificación | Resultado retenido |
| --- | ---: |
| Coincidencia exacta | 7 |
| Variación benigna | 16 |
| Divergencia estructural | 7 |

El camino de correcciones pasó de 23 a 9 y luego a 7 divergencias al arreglar exit-status SSH e introducir la fachada `ip`. El reporte anota fixes posteriores de `ldd` y de contaminación de `/proc/cpuinfo`, aún no reflejados en sus CSV retenidos. Hace falta repetir la batería antes de publicar un número nuevo. Las afirmaciones de «cero divergencias» del borrador previo quedan retiradas.

## 7. Recursos, reclaim y duración

Las arenas agrupan objetos de cada carga y permiten recuperar sus recursos mediante revocación y limpieza complementaria. El costo total no es universalmente O(1): la ruta incluye barridos de ranuras y liberación de recursos externos a la arena. Se conserva la ventaja de administrar una unidad explícita de vida sin confundirla con complejidad temporal constante.

El [reporte focal de reclaim](../../evidence/reap-resource-single-operation.md), fechado el 5 de septiembre, registra 50 hijos, 50 ciclos destroy/revoke, 4 páginas copiadas por fork, ventana virtual estable en 32 páginas, 711 eventos munmap, `reused=13` máximo y `residual-critical=0`. Ese corte corresponde al árbol de mantenimiento y a la corrida identificada por su hash. La evidencia nueva de esta tanda se registra en ese reporte y en las secciones finales de [known-gaps.md](../../known-gaps.md); no se reemplazan retrospectivamente las cifras de un experimento por las de otro.

Una prueba independiente, el [bundle de una hora](../../evidence/v1.5-endurance-1h-862fb2af/REPORT.md) del 30 de junio (`862fb2af`), retiene 3.614 segundos de pared, 241 relanzamientos completados, 70.500 supervivientes acumulados, 3.131 muestras y delta de `root_pages` cero. El gate de pendiente pasa en 233 de 241 arranques; el escáner no encuentra faults anómalos según sus patrones. El mayor uptime individual es 143 segundos.

Por tanto, la campaña mide carga host sostenida con reinicios y estabilidad entre boots. No prueba una hora de uptime continuo, ni un día. El tag de 24 horas nombra un arnés y no transforma el proxy retenido en una ejecución de esa duración.

## 8. Wine: hitos de consola y frontera gráfica

El [checkpoint Wine](../../wine-spike.md) resuelve la contradicción entre los borradores:

- **M0:** reservas bajas `MAP_FIXED`, commit y loader/threading; gate aislado 9/9 documentado en vivo.
- **M1:** PE de consola con cadena preloader, loader musl, DLLs, IPC wineserver y `WriteFile`; impresión y salida documentadas por commit. Una repetición posterior del gate llegó a la cadena sin fault del host, pero su ventana de 70 segundos terminó antes de capturar la impresión.
- **M2:** PE con CRT real, `malloc`/`printf`/`free`; el checkpoint registra impresión en vivo, salida cero y 4/4 checks, sin faults del host.
- **GUI:** spike cuyo límite documentado es el presupuesto de memoria multiproceso; no hay resultado general de aplicaciones Win32 gráficas.

No se reejecutó toda la pila Wine como parte de esta reconciliación. Los hitos demuestran cargas concretas que endurecieron comportamientos reutilizables de memoria, loader e IPC. No sustentan «Wine completo» ni ejecución de cualquier malware Windows.

## 9. Rendimiento: caminos de reloj y costo de mediación

El borrador inglés conserva una tabla del banco del proyecto en Fedora físico con KVM y protocolo de aislamiento de CPU. Se mantiene como resultado histórico documentado, no como medición nueva del equipo del viaje:

| Camino | Ciclos mínimos reportados |
| --- | ---: |
| Host `getpid`, syscall directa | 662 |
| Host `clock_gettime`, syscall directa | 848 |
| Host `clock_gettime`, libc/vDSO | 126 |
| Invitado `getpid`, fallo a LucAs | 21.222 |
| Invitado `clock_gettime`, fallo a LucAs | 38.568 |
| Invitado `clock_gettime`, vDSO | 258 |

La vDSO publica un ELF y datos de reloj accesibles a la libc mediante `AT_SYSINFO_EHDR`; evita el viaje de fallo en las funciones que atiende. La relación entre 38.568 y 258 describe esos dos caminos de reloj, no una aceleración general del sistema. No se deben mezclar absolutos de ablaciones con distinta carga de host ni trasladar estos ciclos a WSL2. Antes de un envío académico hace falta vincular esta tabla con el bundle exacto de medición, condiciones y dispersión, o reducirla a antecedente de diseño.

## 10. Límites y siguiente evaluación

Los límites relevantes son observables y separables:

1. Repetir T3 sobre una persona explícita después de los fixes, reteniendo salidas y estados por comando.
2. Ejercitar contención y disponibilidad bajo cargas mixtas; no sólo entradas individuales o bucles que terminan.
3. Medir duración continua si se quiere afirmar uptime continuo, y declarar por separado los relanzamientos.
4. Reconfirmar GUI, Wine y cargas pesadas después de cambios de memoria y ciclo de vida.
5. Encuadrar registros serial en origen o rechazar empalmes ambiguos; la conservación de bytes no demuestra su atribución.
6. Revisar los servicios privilegiados y la cobertura formal de las modificaciones del kernel.
7. Congelar versión, imágenes, entorno y hashes de evidencia antes de publicar.

El usuario identificó la PC de esta sesión como equipo del viaje. El resultado y los límites del ensayo se registran en la [nota de mantenimiento](../../evidence/maintenance-closure-2026-09-05.md) y el reporte de estado; la identificación del equipo por sí sola no sustituye el ensayo.

Los papers de componentes contienen además análisis estáticos sobre persistencia, permisos de memoria y exportación de evidencia. Son preguntas de revisión que deben contrastarse con el código vigente y gates concretos, no fallos de producción observados por esta edición.

## 11. Discusión y trabajo relacionado pendiente

La tensión que organiza sotOs es mantener software real y una persona creíble mientras el supervisor media autoridad y efectos. La experiencia del proyecto muestra que ABI, errores, estado de proceso, salida SSH y herramientas de medición también son parte de la superficie de engaño. Las correcciones que vuelven fiel una carga pueden ayudar a cargas futuras, pero esa transferencia es una hipótesis de ingeniería hasta que se ensaya.

La comparación académica debe cubrir honeypots de distinta interacción, sandboxes que median syscalls, personalidades de ABI, sistemas sobre microkernels y Wine. Los originales contienen candidatos bibliográficos, pero no se importan afirmaciones categóricas como «los honeypots de baja interacción se detectan trivialmente» o «primer sistema» sin comprobación. Antes de enviar el paper se verificará cada referencia primaria y el alcance de las pruebas de seL4 para la configuración relevante.

## 12. Conclusión

sotOs ofrece un prototipo ejecutable de decepción sobre capacidades con ABI Linux, políticas de vista por sesión y observación para el operador. Los artefactos respaldan cargas y sondas específicas, incluidos SSH real, reclaim focal e hitos Wine de consola. Su estado se expresa mejor mediante esas evidencias que mediante promesas generales de invisibilidad, compatibilidad o seguridad formal. La siguiente evaluación debe cerrar la distancia entre los fixes del árbol y los bundles reproducibles que sostienen las afirmaciones del sistema.

## Registro mínimo de evidencia

| Afirmación | Fuente canónica de resultado | Alcance que se conserva |
| --- | --- | --- |
| SSH/BusyBox real | [ssh-busybox](../../evidence/ssh-busybox.md) | Escenario retenido |
| Escape-deny | [escape-deny](../../evidence/escape-deny.md) | Batería desde SSH |
| Reclaim focal | [reap-resource](../../evidence/reap-resource-single-operation.md) | Gate, entorno y hash específicos |
| Endurance | [REPORT](../../evidence/v1.5-endurance-1h-862fb2af/REPORT.md) | Relanzamientos durante una hora |
| TCP/IP | [concordancia](../../evidence/t2-tcp-fp-concordance.md), [nmap](../../evidence/t2-nmap-os-verdict.md) | Sondas y captura históricas |
| Recon shell | [T3](../../evidence/t3-shell-recon-divergence.md) | Última batería completa retenida |
| Wine | [checkpoint](../../wine-spike.md) | M0--M2, GUI pendiente |
| Mantenimiento actual | [nota de mantenimiento](../../evidence/maintenance-closure-2026-09-05.md), [known-gaps](../../known-gaps.md) | Cierres y límites por tanda |

La tabla no convierte un reporte en prueba de cualquier revisión futura. Si se modifica un camino, se actualiza su gate y artefacto antes de ampliar el claim.
