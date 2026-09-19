/*
 * daVE · shim para compilar los tests de conformidad de Wine con mingw-w64.
 *
 * QUE ES Y QUE NO ES
 *
 * Los tests de `wine/dlls/ntdll/tests` se compilan normalmente con `winegcc`
 * contra el arbol de Wine, que aporta `libwinecrt0.a` con unos pocos simbolos
 * de plomeria.  Compilandolos como PE con mingw esos simbolos faltan.  Esto
 * los aporta — y NADA MAS.
 *
 * No toca ni una sola asercion.  Es el mismo trato que `shim.cc` tiene con la
 * suite de gVisor: reemplaza los archivos de soporte que arrastrarian todo el
 * sistema de build del proyecto de origen, y deja el codigo que MIDE intacto.
 * En cuanto el shim empiece a decidir resultados deja de ser un shim y pasa a
 * ser parte del sistema bajo prueba, que es exactamente lo que invalida un
 * oraculo.
 *
 * `wine_dbgstr_*` devuelve cadenas que tienen que sobrevivir a la llamada (los
 * tests las pasan a `ok()` junto con otras).  Wine usa un anillo por hilo; aqui
 * alcanza con un anillo global, porque estos binarios corren de a un hilo en el
 * arnes y porque el unico efecto de equivocarse es un MENSAJE feo — nunca un
 * resultado distinto.  Si eso dejara de ser cierto, habria que decirlo.
 */
#include <windef.h>
#include <winbase.h>
#include <stdio.h>
#include <string.h>

#define RING_ENTRIES 32
#define RING_BYTES   512

static char  g_ring[RING_ENTRIES][RING_BYTES];
static unsigned g_pos;

const char * __cdecl __wine_dbg_strdup( const char *str )
{
    unsigned i = g_pos++ % RING_ENTRIES;
    size_t n = str ? strlen(str) : 0;
    if (n >= RING_BYTES) n = RING_BYTES - 1;
    if (str) memcpy(g_ring[i], str, n);
    g_ring[i][n] = 0;
    return g_ring[i];
}

int __cdecl __wine_dbg_output( const char *str )
{
    /* Al MISMO stdout que usan las aserciones · mandarlo a otro sitio (como
     * hace Wine con el canal de depuracion) partiria el log en dos y el arnes
     * leeria solo la mitad. */
    return str ? fputs(str, stdout) : 0;
}

int __cdecl __wine_dbg_header( int cls, void *channel, const char *function )
{
    (void)cls; (void)channel; (void)function;
    /* -1 significa «este canal esta apagado» · es lo que hace que los WARN y
     * FIXME de Wine no ensucien el log que despues hay que diffear. */
    return -1;
}

unsigned char __cdecl __wine_dbg_get_channel_flags( void *channel )
{ (void)channel; return 0; }

int WINAPI __wine_dbg_write( const char *str, unsigned int len )
{
    if (!str) return 0;
    fwrite(str, 1, len, stdout);
    return (int)len;
}
