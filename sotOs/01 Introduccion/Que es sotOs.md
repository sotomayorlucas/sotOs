---
tipo: concepto
area: introduccion
tags: [concepto, introduccion]
estado: completo
---

# Qué es sotOs

**sotOs** (*State Of Truth OS*) es un **sistema operativo de engaño** construido sobre **sotKernel**, un kernel propio con verificación por módulo y por niveles. Ejecuta binarios **Linux sin modificar** dentro de sandboxes aisladas (**sotBox**), con la capacidad de **revertir silenciosamente todas las escrituras del atacante** o **fabricar todas sus lecturas**, de forma instantánea e invisible, y con una identidad de red TLS/SSH *byte-exacta* indistinguible del Linux de producción.

La frase que resume el proyecto:

> *"Te conectás por SSH, corrés `id`, `cat /etc/passwd`, descargás tus herramientas. Todo parece real. Mientras tanto el operador mira cada syscall, tu `/etc/passwd` es una planta fabricada, y tus escrituras se evaporaron en silencio. Nunca lo supiste."*

## La asimetría

El **operador** ve la **verdad** (todos los sotBox, sus tiers, su estado); el **intruso** ve un **laberinto**. Esa asimetría es el punto entero: la promoción de tier es un *swap de puntero* entre funtores categóricos, invisible para el proceso.

## Stack técnico

- **Kernel:** sotKernel (verificación por módulo, con nivel declarado)
- **Lenguaje:** C11 puro sobre libsot
- **Build:** `just` + CMake + Ninja (no cargo)
- **Plataforma:** x86_64

## Las tres piezas

| Pieza | Qué hace |
|---|---|
| **sotBox** | sandbox aislada que contiene un proceso invitado |
| **LucAs** | supervisor por sotBox que hace que el sistema parezca Linux al invitado |
| **STAR** | el motor que voltea un sotBox entre tiers, instantánea e invisiblemente |

Ver [[Arquitectura general]], [[Modelo de amenaza]], [[Tiers y STAR (funtores)]].
