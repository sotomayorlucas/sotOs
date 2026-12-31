/* SPDX-License-Identifier: MIT
 * Lo mínimo que un programa en C++ sin excepciones ni RTTI le pide a su
 * entorno, para enlazar opendnp3 sin libstdc++ ni libsupc++ (el slot no tiene
 * dónde correrlas: docs/ROADMAP.md, principio 1). Es el equivalente, para este
 * invitado, de embedded/atmelavr/adapter de opendnp3.
 *
 *  - `new` y `delete` sobre el asignador de la libc mínima (que no devuelve
 *    memoria: opendnp3 2.0 reserva al construirse).
 *  - Las guardas de inicialización de variables estáticas locales. Hay un solo
 *    hilo, así que alcanza con una marca.
 *  - Los constructores estáticos: el arranque de la libc mínima no los corre,
 *    así que `main` se envuelve acá (ver cxx_main abajo).
 */
#include <mlibc.h>
#include <new>

void* operator new(size_t size)
{
	void* block = malloc(size);
	if (!block)
	{
		abort();
	}
	return block;
}

void* operator new[](size_t size)
{
	return operator new(size);
}

void operator delete(void* block) noexcept
{
	free(block);
}

void operator delete[](void* block) noexcept
{
	free(block);
}

void operator delete(void* block, size_t) noexcept
{
	free(block);
}

void operator delete[](void* block, size_t) noexcept
{
	free(block);
}

extern "C" {

__extension__ typedef int __guard __attribute__((mode(__DI__)));

int __cxa_guard_acquire(__guard* guard)
{
	return !*(char*)guard;
}

void __cxa_guard_release(__guard* guard)
{
	*(char*)guard = 1;
}

void __cxa_guard_abort(__guard*)
{
}

void __cxa_pure_virtual(void)
{
	abort();
}

/* Los destructores estáticos no se registran: el proceso no termina. */
int __cxa_atexit(void (*)(void*), void*, void*)
{
	return 0;
}

void* __dso_handle;

/* La lista de constructores estáticos, entre dos símbolos que pone link_cxx.ld. */
typedef void (*static_constructor_t)(void);
extern static_constructor_t __init_array_start[], __init_array_end[];

void cxx_run_static_constructors(void)
{
	for (static_constructor_t* ctor = __init_array_start; ctor != __init_array_end; ctor++)
	{
		(*ctor)();
	}
}

}
