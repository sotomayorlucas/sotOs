/* SPDX-License-Identifier: MIT
 * dave_api · la superficie de Windows que dAVE atiende, congelada.
 *
 * Son estas funciones y ninguna más. Las primeras 20 son las de v0.9, en su orden. v1.4 agregó
 * siete al final, para que un servicio pueda leer sus argumentos y su entorno y para las que un
 * programa de red llama de rutina: las últimas cinco de kernel32 y las dos de ws2_32. Varias son
 * "stubs": contestan algo fijo y razonable (dave.c dice qué, una por una). Ninguna agrega un
 * canal, una región ni un reloj. Un ejecutable que importe otra cosa no se
 * carga: el cargador lo rechaza y dice qué le faltó. Agregar una es una decisión
 * de alcance (docs/ROADMAP.md, principio 1), y tests/check_dave_imports.py lee
 * la tabla del binario y falla si cambia.
 *
 * El número de cada una es su lugar en la lista: es lo que pone en un registro
 * el trampolín al que el cargador apunta cada import (pe_image.h).
 */
#pragma once

#define DAVE_API_COUNT 27

/* X(biblioteca, función) */
#define DAVE_API_LIST(X)          \
    X(kernel32, ExitProcess)      \
    X(kernel32, GetStdHandle)     \
    X(kernel32, WriteFile)        \
    X(kernel32, GetLastError)     \
    X(kernel32, GetProcessHeap)   \
    X(kernel32, HeapAlloc)        \
    X(kernel32, HeapFree)         \
    X(kernel32, Sleep)            \
    X(kernel32, GetTickCount64)   \
    X(ws2_32, WSAStartup)         \
    X(ws2_32, WSACleanup)         \
    X(ws2_32, WSAGetLastError)    \
    X(ws2_32, socket)             \
    X(ws2_32, bind)               \
    X(ws2_32, listen)             \
    X(ws2_32, accept)             \
    X(ws2_32, recv)               \
    X(ws2_32, send)               \
    X(ws2_32, closesocket)        \
    X(ws2_32, setsockopt)         \
    X(kernel32, GetCommandLineA)          \
    X(kernel32, GetEnvironmentVariableA)  \
    X(kernel32, GetCurrentProcessId)      \
    X(kernel32, QueryPerformanceCounter)  \
    X(kernel32, SetConsoleCtrlHandler)    \
    X(ws2_32, shutdown)                   \
    X(ws2_32, getsockname)

enum {
#define X(lib, name) DAVE_##name,
    DAVE_API_LIST(X)
#undef X
    DAVE_API_END
};
_Static_assert(DAVE_API_END == DAVE_API_COUNT, "dAVE atiende exactamente 27 funciones: agregar una es una decision de alcance");
