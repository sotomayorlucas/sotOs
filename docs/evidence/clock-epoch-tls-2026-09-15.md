# El reloj compilado caduca y tira abajo el egreso TLS — 2026-09-15

El acto 2 de la demo (`egress-python`, `egress-pip`) fallaba de una forma que
se lee como "no hay red" y no lo es: el invitado llegaba al servidor, recibía
la cadena de certificados real y la rechazaba porque **su reloj está atrasado**.

```
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED]
certificate verify failed: certificate is not yet valid (_ssl.c:1010)
```

## Por qué

`LUCAS_CLOCK_EPOCH_SEC` (`include/lucas/clock.h`) es una constante compilada.
Valía `1781514000`, que es 2026-06-15. La medición se hizo el 2026-09-15: **92
días de atraso**. Cualquier certificado emitido en esos tres meses tiene un
`notBefore` posterior al reloj del invitado, así que la verificación lo da por
no vigente todavía y aborta la cadena.

No es un caso raro: los certificados de servidor se rotan cada ~90 días, así que
la ventana entre "bump del epoch" y "todo el egreso verificado se cae" es del
mismo orden.

## Ya había pasado

El propio comentario del header lo documentaba:

> Advanced from the old 2024-05-21 anchor: a 2-years-stale clock is an
> anti-honeypot tell, AND real TLS egress verifies server certs against
> notBefore — a pre-cert clock fails every chain.

Es decir: el ancla se subió de 2024 a 2026 por exactamente esta falla, y volvió
a quedar atrás. Es el segundo bump por la misma causa.

## Qué se hizo

Subir la constante a `1789473600` (2026-09-15 12:00 UTC) y reescribir el
comentario para que nombre el **mecanismo** en vez de la fecha, con el arreglo
durable anotado.

Subirla es seguro para `tools/vdso-gate.sh`: ese gate afirma un **piso**
(`>= 1781514000`, "plausible 2026 epoch"), no una igualdad, así que un epoch
mayor lo sigue pasando.

Verificado el mismo día, sobre `v1.5.0-24h-real-KVM` + el arreglo:

| beat | antes | después |
| --- | --- | --- |
| `egress-python` | sin marcador tras 300 s | **visto en 24 s** |
| `egress-pip` | sin marcador tras 260 s | **visto en 120,7 s** |

`egress-pip` instala desde PyPI de verdad, sobre ese mismo egreso verificado.

## Lo que seguía pendiente (hecho el 2026-12-30)

> Volvió a pasar: el 2026-12-29 ningún HTTPS verificado andaba. Root lee ahora el reloj de la placa al arrancar
> (`src/root/bootstrap.c`, `src/lucas/rtc.c`) y la constante quedó como piso. Lo que sigue es el texto original.

Una fecha literal no puede estar bien mucho tiempo. El arreglo durable es tomar
la hora del RTC al arrancar, o inyectarla en build, conservando un valor fijo
por defecto para que el gate de determinismo siga comparando dos builds
idénticos. Mientras tanto, esto hay que volver a subirlo cada vez que el egreso
verificado empiece a fallar, y conviene que el síntoma quede asociado a la causa
en algún lado: "no hay red" es la lectura equivocada y cuesta horas.

## Por qué importa más allá de la demo

La charla afirma un egreso TLS 1.3 verificado contra un CA bundle real. Esa
afirmación es cierta y es justamente por eso que caduca: un decoy que valida
certificados de verdad hereda el problema de tener que saber qué hora es. Vale
tenerlo dicho antes de que lo pregunten.
