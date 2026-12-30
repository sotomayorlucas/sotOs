/*
 * sotOs · suite de host · el clasificador de paths sensibles.
 *
 * NO HABIA NINGUN TEST, y su propio header dice "Helpers exposed for testing".
 * Eso importa mas de lo habitual aca: este clasificador es lo que decide si
 * leer un archivo produce una senal, asi que un agujero en el no rompe nada
 * visible -- simplemente deja de haber evidencia, que es la peor forma de
 * fallar en un honeypot.
 *
 * Y habia un agujero. `sotos_path_is_cred_sensitive` traia un comentario que
 * afirmaba que la regla de prefijo /canary- "incluye /honey-aws-creds". No lo
 * incluye: /honey-aws-creds no empieza con /canary-. Medido sobre un arranque
 * completo: CERO eventos cred-access, incluido el paso del demo que hace
 * `grep aws_access /tmp/honey-aws-creds`. El archivo de credenciales trampa
 * --el que la decepcion instala con claves AKIA de aspecto real-- se podia leer
 * sin producir ninguna senal. La carnada puesta y el anzuelo sin atar.
 *
 * Este archivo es puro C sobre un modulo que solo incluye <string.h>, asi que
 * corre en host sin sotKernel y sin QEMU:
 *
 *   cc -std=c11 -Wall -Wextra -I include \
 *      src/lucas/path_matcher.c src/test/path_matcher_host/test_path_matcher.c \
 *      -o test_path_matcher
 */

#include <sotos/path_matcher.h>

#include <stdio.h>
#include <string.h>

static int g_pass, g_fail;

static void ok(const char *name, int cond)
{
    if (cond) { printf("  ok   · %s\n", name); g_pass++; }
    else      { printf("  FAIL · %s\n", name); g_fail++; }
}

/* Un caso por linea: path, veredicto esperado, y POR QUE. El porque no es
 * decoracion: la mitad de estas decisiones son deliberadas y contraintuitivas,
 * y sin el motivo escrito el proximo que las vea las "arregla". */
typedef struct { const char *path; int want; const char *why; } caso_t;

static void corre(const char *titulo, bool (*fn)(const char *),
                  const caso_t *casos, int n)
{
    printf("%s\n", titulo);
    for (int i = 0; i < n; ++i) {
        int got = fn(casos[i].path) ? 1 : 0;
        char label[256];
        snprintf(label, sizeof(label), "%-28s %s · %s",
                 casos[i].path ? casos[i].path : "(NULL)",
                 casos[i].want ? "SI" : "no", casos[i].why);
        ok(label, got == casos[i].want);
    }
}

int main(void)
{
    printf("clasificador de paths · credenciales y persistencia\n");
    printf("------------------------------------------------------------\n");

    static const caso_t cred[] = {
        /* LA CARNADA. Es el caso que este archivo existe para fijar. */
        { SOTOS_BAIT_AWS_CREDS,      1, "la credencial trampa de la decepcion" },
        { "/tmp" SOTOS_BAIT_AWS_CREDS, 1, "la misma, por la ruta que usa el demo" },

        /* Secretos reales. */
        { "/etc/shadow",             1, "hashes" },
        { "/etc/gshadow",            1, "hashes de grupo" },
        { "/etc/sudoers",            1, "escalacion" },
        { "/canary-tripwire",        1, "prefijo del alias del vfs" },
        { "/root/.ssh/id_rsa",       1, "material de clave SSH" },
        { "/home/lucas/credentials", 1, "credenciales de nube" },
        { "/srv/server.pem",         1, "sufijo .pem" },
        { "/srv/server.key",         1, "sufijo .key" },

        /* NO, y las tres razones son deliberadas. */
        { "/etc/passwd",             0, "EXCLUIDO a proposito: lo lee getpwuid, "
                                        "ls -l y todo login. Pesarlo promueve "
                                        "procesos benignos" },
        { "/honey-readme.txt",       0, "es carnada pero NO credenciales: leerlo "
                                        "es recon, y el peso 15 es de "
                                        "cred-access" },
        { "/etc/hosts",              0, "config comun" },
        { "/tmp/scratch",            0, "nada especial" },
        { "/keyboard",               0, "termina en 'd', no en '.key'" },
        { "/canary",                 0, "sin el guion no es el prefijo" },
        { NULL,                      0, "NULL no puede tirar abajo el matcher" },
        { "",                        0, "vacio tampoco" },
    };
    corre("\n[cred-sensitive]", sotos_path_is_cred_sensitive,
          cred, (int)(sizeof(cred) / sizeof(cred[0])));

    static const caso_t pers[] = {
        { "/etc/crontab",                       1, "cron clasico" },
        { "/etc/cron.d/backdoor",               1, "prefijo cron.d" },
        { "/etc/systemd/system/x.service",      1, "unidad systemd" },
        { "/root/.config/autostart/x.desktop",  1, "autostart" },
        { "/root/.bashrc",                      1, "rc de shell" },
        { "/root/.bash_profile",                1, "rc de login" },
        { "/tmp/evil.timer",                    1, "sufijo .timer en cualquier lado" },
        { "/etc/profile",                       1, "profile del sistema" },
        { "/home/lucas/.bashrc",                0, "solo /root/.bashrc esta en la "
                                                   "lista exacta" },
        { "/etc/hosts",                         0, "no es persistencia" },
        { NULL,                                 0, "NULL seguro" },
        { "",                                   0, "vacio seguro" },
    };
    corre("\n[persistence-sensitive]", sotos_path_is_persistence_sensitive,
          pers, (int)(sizeof(pers) / sizeof(pers[0])));

    static const caso_t foot[] = {
        { "/etc/crontab",                       1, "todo lo de arriba tambien" },
        { "/root/.ssh/authorized_keys",         1, "la clave propia: lo mas comun de todo" },
        { "/home/ana/.ssh/authorized_keys",     1, "y la de otra cuenta" },
        { "/etc/crontabs/root",                 1, "el cron de Alpine" },
        { "/var/spool/cron/crontabs/root",      1, "el de Debian" },
        { "/etc/init.d/sshd2",                  1, "arranque de OpenRC" },
        { "/etc/profile.d/x.sh",                1, "en cada login" },
        { "/etc/ld.so.preload",                 1, "en cada programa" },
        { "/home/ana/.bashrc",                  1, "el shell de otra cuenta" },
        { "/root/.ssh/id_rsa",                  0, "llevarse una clave no es dejar una" },
        { "/root/.ssh/known_hosts",             0, "lo escribe cualquier ssh" },
        { "/root/.ash_history",                 0, "lo escribe el shell en cada linea" },
        { "/home/ana/src/.bashrc",              0, "no es la de su casa" },
        { "/home/ana",                          0, "sin archivo" },
        { "/tmp/authorized_keys",               0, "ahi no la lee nadie" },
        { NULL,                                 0, "NULL seguro" },
    };
    corre("\n[foothold]", sotos_path_is_foothold, foot, (int)(sizeof(foot) / sizeof(foot[0])));

    /* Los helpers que el header expone "for testing" y que nadie testeaba. */
    printf("\n[helpers]\n");
    ok("has_suffix acierta", sotos_path_has_suffix("/a/b.service", ".service"));
    ok("has_suffix no se pasa de largo",
       !sotos_path_has_suffix(".service", "/a/b.service"));
    ok("has_suffix con NULL no explota",
       !sotos_path_has_suffix(NULL, ".x") && !sotos_path_has_suffix("/a", NULL));
    ok("starts_with acierta", sotos_path_starts_with("/etc/cron.d/x", "/etc/cron."));
    ok("starts_with con NULL no explota",
       !sotos_path_starts_with(NULL, "/x") && !sotos_path_starts_with("/x", NULL));

    printf("------------------------------------------------------------\n");
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (g_fail) { printf("PATH-MATCHER: FAIL\n"); return 1; }
    printf("PATH-MATCHER: PASS\n");
    return 0;
}
