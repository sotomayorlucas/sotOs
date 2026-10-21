# sotOs · Architecture overview

## Layers

```
┌──────────────────────────────────────────────────────────┐
│  Test clients (sto_hello, sto_conflict, sto_attacker)    │
├──────────────────────────────────────────────────────────┤
│  STO server (own task)                                   │
├──────────────────────────────────────────────────────────┤
│  Root task (bootstrap + spawning)                        │
├──────────────────────────────────────────────────────────┤
│  Utility libs (libsel4utils, allocman, vka, simple)      │
├──────────────────────────────────────────────────────────┤
│  libsel4 (kernel syscall bindings)                       │
├──────────────────────────────────────────────────────────┤
│  seL4 microkernel (capability-based, + 6 sotOs patches)  │
└──────────────────────────────────────────────────────────┘
```

## Communication model

Cada sesión cliente-servidor es un seL4 endpoint capability con un badge único. El kernel garantiza:

- El badge no es forjable: solo el server (que mintió el cap original) o un cap derivado autorizado puede portar ese badge.
- La identidad del caller se manifiesta como `seL4_Recv(..., &badge)` en el server. El server NO necesita confiar en el cliente; el kernel adjunta el badge a la invocación.

Esto da por construcción la propiedad **OnlyOwnerMutates**: un cliente solo puede operar sobre transacciones que él creó vía su badge.

## Research contribution

1. **STO como abstracción:** transacciones con semántica capability-bound. Una transacción es un objeto cuyo lifetime se ata al cap del session.
2. **Capability extensions:** futuro. Composición STO + caps de seL4 con preservation invariantes formales.

## Out of scope intencional

- Drivers reales (usamos lo mínimo de seL4 platsupport).
- Filesystem (sotFS vive en su propio repo).
- VMM / deception (fase posterior).
- Networking.
- LKL / Linux ABI emulation.
