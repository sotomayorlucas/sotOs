/*
 * sotOs · prueba de los invariantes de Persona.
 *
 * Cada invariante se prueba DOS veces: una persona coherente pasa, y una
 * persona rota por ESE invariante es rechazada CON ESE motivo.  Exigir el
 * motivo exacto importa: una validacion que rechaza todo por la primera regla
 * pasaria una prueba que solo mire «fue rechazado», y no estaria validando
 * nada.
 */
#include "../persona/persona.h"
#include <stdio.h>
#include <dirent.h>
#include <string.h>
#include <stdlib.h>

static int total = 0, passed = 0;

static void check(const char *nombre, PersonaVerdict got, PersonaVerdict want)
{
    ++total;
    int ok = (got == want);
    if (ok) ++passed;
    printf("  %-46s %-8s esperado=%-28s obtenido=%s\n",
           nombre, ok ? "ok" : "FALLA",
           persona_verdict_str(want), persona_verdict_str(got));
}

/* Una persona coherente, construida en codigo para que la prueba no dependa
 * de leer archivos: aqui se prueban las REGLAS, no el lector. */
static void base(Persona *p)
{
    memset(p, 0, sizeof *p);
    strcpy(p->name, "base");
    strcpy(p->hostname, "prod-db-01");
    strcpy(p->user, "deploy");
    strcpy(p->home, "/home/deploy");
    p->uid = 1000; p->gid = 1000;
    p->boot_time  = 1757894400;
    p->wall_clock = 1758067200;
    p->ncpu = 4; p->affinity_mask = 0xF;
    p->ram_bytes = 4160749568LL;

    p->n_iface = 1;
    strcpy(p->iface[0].name, "eth0");
    strcpy(p->iface[0].ip,   "10.0.2.15");
    strcpy(p->iface[0].gw,   "10.0.2.2");
    strcpy(p->iface[0].dns,  "10.0.2.3");
    strcpy(p->iface[0].netmask, "255.255.255.0");

    p->n_proc = 1;
    p->proc[0].pid = 1; p->proc[0].ppid = 0;
    p->proc[0].start_time = 1757894400;
    strcpy(p->proc[0].cmd, "/sbin/init");
    strcpy(p->proc[0].owner, "root");

    p->n_file = 1;
    strcpy(p->file[0].path,  "/home/deploy");
    strcpy(p->file[0].owner, "deploy");
    p->file[0].mtime = 1757980800;

    p->n_decoy = 1;
    strcpy(p->decoy[0].path,  "/home/deploy/Documents/credentials.txt");
    strcpy(p->decoy[0].owner, "deploy");
    p->decoy[0].mtime = 1757980800;
}

int main(void)
{
    Persona p;

    printf("invariantes de Persona · cada uno con su caso positivo y su negativo\n\n");

    base(&p);
    check("coherente (caso positivo)", persona_validate(&p), PERSONA_OK);

    base(&p); p.proc[0].start_time = p.boot_time - 1;
    check("programa arrancado antes que la maquina", persona_validate(&p), PERSONA_ERR_PROC_BEFORE_BOOT);

    base(&p); p.file[0].mtime = p.wall_clock + 1;
    check("archivo modificado en el futuro", persona_validate(&p), PERSONA_ERR_FILE_IN_FUTURE);

    base(&p); strcpy(p.file[0].owner, "root");
    check("hogar del usuario con otro dueño", persona_validate(&p), PERSONA_ERR_OWNER_MISMATCH);

    base(&p); strcpy(p.iface[0].gw, "10.0.99.1");
    check("salida fuera de la red de la interfaz", persona_validate(&p), PERSONA_ERR_NET_SPLIT);

    base(&p); strcpy(p.iface[0].dns, "8.8.8.8");
    check("resolutor fuera de la red de la interfaz", persona_validate(&p), PERSONA_ERR_NET_SPLIT);

    base(&p); p.affinity_mask = 0x7;           /* 3 bits para ncpu=4 */
    check("mascara con menos bits que procesadores", persona_validate(&p), PERSONA_ERR_CPU_MASK);

    base(&p); p.boot_time = p.wall_clock + 1;
    check("maquina arrancada despues de ahora", persona_validate(&p), PERSONA_ERR_CLOCK_ORDER);

    base(&p); p.hostname[0] = 0;
    check("sin nombre de maquina", persona_validate(&p), PERSONA_ERR_EMPTY);

    /* El nombre de maquina: 64 bytes es lo que cabe en `uname -n`.  Los dos lados de la raya, y el mas largo que el lector admite. */
    base(&p); memset(p.hostname, 'a', PERSONA_HOSTNAME_MAX); p.hostname[PERSONA_HOSTNAME_MAX] = 0;
    check("nombre de maquina de 64 bytes", persona_validate(&p), PERSONA_OK);
    base(&p); memset(p.hostname, 'a', PERSONA_HOSTNAME_MAX + 1); p.hostname[PERSONA_HOSTNAME_MAX + 1] = 0;
    check("nombre de maquina de 65 bytes", persona_validate(&p), PERSONA_ERR_HOSTNAME_LONG);
    base(&p); memset(p.hostname, 'a', PERSONA_STR_MAX - 1); p.hostname[PERSONA_STR_MAX - 1] = 0;
    check("nombre de maquina de 95 bytes", persona_validate(&p), PERSONA_ERR_HOSTNAME_LONG);
    {   /* y por el lector: un .toml con un nombre de 80 bytes se lee entero y se rechaza por ese motivo */
        char t[256]; Persona q; char largo[81];
        memset(largo, 'h', 80); largo[80] = 0;
        snprintf(t, sizeof t, "name = \"x\"\nhostname = \"%s\"\nuser = \"deploy\"\n", largo);
        int leida = persona_parse(t, (uint32_t)strlen(t), &q) == 0 && strlen(q.hostname) == 80;
        check("un .toml con nombre de 80 bytes: se lee entero", leida ? PERSONA_OK : PERSONA_ERR_EMPTY, PERSONA_OK);
        check("un .toml con nombre de 80 bytes: se rechaza", persona_validate(&q), PERSONA_ERR_HOSTNAME_LONG);
    }

    base(&p); p.decoy[0].mtime = p.wall_clock + 1;
    check("señuelo modificado en el futuro", persona_validate(&p), PERSONA_ERR_FILE_IN_FUTURE);

    /* Y LAS PERSONAS QUE EL ARBOL DE VERDAD EMBARCA.
     *
     * Las de arriba se construyen en codigo para probar las REGLAS.  Estas se
     * leen del disco para probar que lo que se embarca las cumple: una regla
     * que nadie aplica a los datos reales no protege nada. */
    /* Se RECORRE el directorio · no se enumeran a mano.
     *
     * Esto era un arreglo con las dos personas escritas una por una, y al
     * agregar la tercera el test siguio diciendo «12 de 12» sin haberla
     * mirado: una lista a mano no falla cuando le falta algo, simplemente
     * mide menos.  Es el mismo tropiezo que ya hubo con la lista de .toml de
     * CMake, que se arreglo con un glob.  Aqui se abre el directorio, y una
     * persona nueva queda validada por existir. */
    {
        DIR *d = opendir("persona");
        if (!d) { ++total; printf("  %-46s %-8s\n", "no se pudo abrir persona/", "FALLA"); }
        else {
            struct dirent *e; int vistas = 0;
            while ((e = readdir(d))) {
                size_t ln = strlen(e->d_name);
                if (ln < 6 || strcmp(e->d_name + ln - 5, ".toml") != 0) continue;
                char ruta[512];
                snprintf(ruta, sizeof ruta, "persona/%s", e->d_name);
                char buf[16384]; long n = 0;
                FILE *f = fopen(ruta, "rb");
                if (f) { n = (long)fread(buf, 1, sizeof buf - 1, f); fclose(f); }
                buf[n > 0 ? n : 0] = 0;
                Persona q;
                char nombre[640];
                snprintf(nombre, sizeof nombre, "persona embarcada: %s", ruta);
                ++vistas;
                if (n <= 0 || persona_parse(buf, (uint32_t)n, &q) != 0) {
                    ++total;
                    printf("  %-46s %-8s no se pudo leer\n", nombre, "FALLA");
                    continue;
                }
                check(nombre, persona_validate(&q), PERSONA_OK);
                for (int di = 0; di < q.n_decoy; ++di) {
                    char nd[800];
                    snprintf(nd, sizeof nd, "%s · el señuelo %s lo reconoce persona_is_decoy", ruta, q.decoy[di].path);
                    check(nd, persona_is_decoy(&q, q.decoy[di].path) ? PERSONA_OK : PERSONA_ERR_EMPTY, PERSONA_OK);
                }
            }
            closedir(d);
            /* Y que el recorrido haya encontrado algo: un glob vacio pasaria
             * silencioso, que es la misma falla con otra forma. */
            check("el directorio persona/ tiene personas",
                  vistas > 0 ? PERSONA_OK : PERSONA_ERR_EMPTY, PERSONA_OK);
        }
    }

    /* persona_is_decoy · la pregunta que hace el camino de lectura para decidir si tocar un archivo es un hallazgo */
    base(&p);
    check("persona_is_decoy: la ruta declarada es un señuelo", persona_is_decoy(&p, "/home/deploy/Documents/credentials.txt") ? PERSONA_OK : PERSONA_ERR_EMPTY, PERSONA_OK);
    check("persona_is_decoy: un prefijo de la ruta NO lo es", persona_is_decoy(&p, "/home/deploy/Documents") ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);
    check("persona_is_decoy: la ruta con algo de mas NO lo es", persona_is_decoy(&p, "/home/deploy/Documents/credentials.txt.bak") ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);
    check("persona_is_decoy: otro archivo NO lo es", persona_is_decoy(&p, "/etc/hostname") ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);
    check("persona_is_decoy: ruta vacia NO", persona_is_decoy(&p, "") ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);
    check("persona_is_decoy: sin ruta o sin persona NO", (persona_is_decoy(&p, NULL) || persona_is_decoy(NULL, "/x")) ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);
    p.n_decoy = 0;
    check("persona_is_decoy: una persona sin señuelos declarados no tiene ninguno", persona_is_decoy(&p, "/home/deploy/Documents/credentials.txt") ? PERSONA_ERR_EMPTY : PERSONA_OK, PERSONA_OK);

    printf("\n%d invariants, %d passed, %d failed\n", total, passed, total - passed);
    return (passed == total) ? 0 : 1;
}
