/*
 * daVE · el almacen CON el arbol de Windows debajo · prueba unitaria (rutas completas, sombras, enumeracion mezclada).
 * Corre contra el fixture de dave_wintree_unit.
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "store.h"
#include "wintree.h"

static int fails, checks;
#define CHECK(c, ...) do { ++checks; if (!(c)) { ++fails; printf("FALLA %s:%d · ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static dave_fs_t FS;

static int never_busy(void *ctx, uint64_t id) { (void)ctx; (void)id; return 0; }
static int always_busy(void *ctx, uint64_t id) { (void)ctx; (void)id; return 1; }

static void canon_ok(const char *in, const char *want, int want_trail)
{
    char out[260]; int tr = -1;
    int r = dave_fs_canon(in, out, sizeof(out), &tr);
    CHECK(r == 0 && strcmp(out, want) == 0 && tr == want_trail, "canon(%s) = %s (r=%d, trail=%d), esperaba %s (trail=%d)", in, r ? "-" : out, r, tr, want, want_trail);
}
static void canon_err(const char *in, int want)
{
    char out[260];
    int r = dave_fs_canon(in, out, sizeof(out), NULL);
    CHECK(r == want, "canon(%s) devolvio %d, esperaba %d", in, r, want);
}

int main(void)
{
    dave_fs_init(&FS);
    dave_fs_set_clock(133000000000000000ull);

    /* ── canonizacion · la resolucion del Object Manager, medida contra Windows ── */
    canon_ok("\\??\\C:\\Windows\\System32", "C:\\Windows\\System32", 0);
    canon_ok("\\??\\c:\\Windows\\System32", "C:\\Windows\\System32", 0);
    canon_ok("\\DosDevices\\C:\\x", "C:\\x", 0);
    canon_ok("\\Device\\HarddiskVolume1\\Windows\\x.dll", "C:\\Windows\\x.dll", 0);
    canon_ok("\\??\\C:\\a\\b\\", "C:\\a\\b", 1);
    canon_ok("\\??\\C:\\", "C:\\", 1);
    canon_ok("\\??\\C:", "C:\\", 0);
    canon_ok("\\??\\C:\\\\windows\\x", "C:\\windows\\x", 0);        /* UNA barra de mas justo tras el volumen la concede Windows */
    canon_ok("\\??\\C:\\\\", "C:\\", 1);
    canon_ok("\\??\\C:\\caf\xc3\xa9.txt", "C:\\caf\xc3\xa9.txt", 0);       /* los bytes por encima de 0x7F no son «caracteres prohibidos» */
    /* sin la barra inicial no es un nombre de NT */
    canon_err("C:\\Windows", DAVE_FS_E_SYNTAX);
    canon_err("doc0.txt", DAVE_FS_E_SYNTAX);
    canon_err("/??\\C:\\x", DAVE_FS_E_SYNTAX);
    canon_err("", DAVE_FS_E_SYNTAX);
    /* componentes del dispositivo que no existen · ultimo = NAME_NOT_FOUND, con algo detras = PATH_NOT_FOUND */
    canon_err("\\??\\D:\\x", DAVE_FS_E_NOVOLUME);
    canon_err("\\??\\D:", DAVE_FS_E_NOVOLUME_LAST);
    canon_err("\\??\\C:/windows\\system32", DAVE_FS_E_NOVOLUME);
    canon_err("\\??\\C:/", DAVE_FS_E_NOVOLUME_LAST);
    canon_err("\\??/C:\\", DAVE_FS_E_NOVOLUME);
    canon_err("\\??/C:", DAVE_FS_E_NOVOLUME_LAST);
    canon_err("\\Windows\\System32", DAVE_FS_E_NOVOLUME);            /* `\Windows` es un directorio del Object Manager, no el de C: */
    canon_err("\\Device\\HarddiskVolume9\\x", DAVE_FS_E_NOVOLUME);
    /* NTFS · lo que un nombre de archivo no puede llevar */
    canon_err("\\\\server\\share", DAVE_FS_E_BADNAME);          /* el primer componente esta vacio: NAME_INVALID, como `\\?\` (file.c:300-305) */
    canon_err("\\??\\C:\\a\\\\b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\\\\\a", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a\\\\", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a\\.\\b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a\\..\\b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a*b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a:b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a?b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\a/b", DAVE_FS_E_BADNAME);
    canon_err("\\??\\C:\\sys\001", DAVE_FS_E_BADNAME);
    { char big[400]; strcpy(big, "\\??\\C:\\"); for (int i = 0; i < 300; ++i) strcat(big, "a"); char o[260];
      CHECK(dave_fs_canon(big, o, sizeof(o), NULL) == DAVE_FS_E_TOOLONG, "un nombre de 300 caracteres no cabe"); }

    /* ── stat: el arbol, el almacen, la lapida ─────────────────────────── */
    dave_fs_stat_t st;
    CHECK(dave_fs_stat(&FS, "C:\\Windows\\System32\\kernel32.dll", &st) && !st.is_dir && st.from_tree && st.size == 786432 && st.attrs == 0x20, "stat de kernel32 en el arbol");
    CHECK(st.wtime == (1700000000ull + 11644473600ull) * 10000000ull, "fecha de escritura del arbol");
    CHECK(dave_fs_stat(&FS, "c:\\WINDOWS", &st) && st.is_dir && st.attrs == 0x10, "un directorio del arbol");
    CHECK(!dave_fs_stat(&FS, "C:\\Windows\\nope.dll", &st) && !st.exists, "lo que no esta, no esta");
    CHECK(dave_fs_stat(&FS, "C:\\pagefile.sys", &st) && st.size == 6442450944ull && st.attrs == 0x6, "tamaño de 64 bits y oculto+sistema");

    /* ── crear en el almacen: una ruta completa ────────────────────────── */
    dave_fs_file_t *a = dave_fs_create(&FS, "C:\\Users\\user\\Documents\\nota.txt", NULL);
    CHECK(a && a->t_create == 133000000000000000ull && a->t_write == a->t_create, "un archivo nuevo nace con las cuatro fechas del reloj");
    dave_fs_set_clock(133000000100000000ull);
    CHECK(dave_fs_write(a, 0, "hola", 4) == 4 && a->t_write == 133000000100000000ull && a->t_create == 133000000000000000ull, "escribir actualiza la fecha de escritura y no la de creacion");
    CHECK(dave_fs_stat(&FS, "C:\\Users\\user\\Documents\\NOTA.TXT", &st) && st.size == 4 && !st.from_tree, "stat sin distinguir mayusculas, del almacen");
    CHECK(dave_fs_dirkind(&FS, "C:\\Users\\user\\Documents") == 1, "el padre existe (esta en el arbol)");
    CHECK(dave_fs_dirkind(&FS, "C:\\Users\\user\\Documents\\nota.txt") == -1, "un archivo no es un directorio");
    CHECK(dave_fs_dirkind(&FS, "C:\\Users\\nadie") == 0, "y uno que no esta, no esta");
    CHECK(dave_fs_dirkind(&FS, "C:\\") == 1, "la raiz existe");

    /* ── sombras ────────────────────────────────────────────────────────── */
    int err = 9;
    dave_fs_file_t *k = dave_fs_resolve(&FS, "c:\\windows\\system32\\KERNEL32.DLL", never_busy, NULL, &err);
    CHECK(k && err == 0 && k->tree > 0 && dave_fs_fsize(k) == 786432, "resolve abre una sombra del arbol");
    CHECK(strcmp(k->name, "C:\\Windows\\System32\\kernel32.dll") == 0, "con el nombre del arbol (el caso de la fuente): %s", k->name);
    dave_fs_file_t *k2 = dave_fs_resolve(&FS, "C:\\Windows\\System32\\kernel32.dll", never_busy, NULL, &err);
    CHECK(k2 == k, "abrirlo otra vez devuelve LA MISMA sombra");
    uint8_t b[16];
    CHECK(dave_fs_read(k, 0, b, 2) == 2 && b[0] == 'M' && b[1] == 'Z', "se lee el contenido generado");
    CHECK(dave_fs_write(k, 0, "xx", 2) == 0, "una sombra no se escribe");
    uint64_t kid = dave_fs_fileid(k);
    CHECK(kid != 0 && kid != k->obj_id, "el FileId de una sombra no es el de la ranura");
    dave_fs_delete(&FS, k);
    CHECK(!k->deleted, "una sombra no se borra");
    CHECK(dave_fs_resolve(&FS, "C:\\Windows\\nope", never_busy, NULL, &err) == NULL && err == 0, "lo que no existe: NULL y sin error");
    dave_fs_file_t *pf = dave_fs_resolve(&FS, "C:\\pagefile.sys", never_busy, NULL, &err);
    CHECK(pf && dave_fs_fsize(pf) == 6442450944ull, "un archivo de mas de 4 GiB: el tamaño de verdad");
    dave_fs_drop(&FS, pf);
    CHECK(dave_fs_resolve(&FS, "C:\\Users\\user\\Documents\\nota.txt", never_busy, NULL, &err) == a, "resolve de un archivo del almacen devuelve el del almacen");

    /* ── agotar las ranuras · se sueltan sombras que nadie tiene abiertas ── */
    {
        dave_fs_t T; dave_fs_init(&T);
        int made = 0;
        for (int i = 0; i < DAVE_FS_MAX_FILES; ++i) {
            char nm[64]; snprintf(nm, sizeof(nm), "C:\\keep%d.txt", i);
            if (dave_fs_create(&T, nm, NULL)) ++made;
        }
        CHECK(made == DAVE_FS_MAX_FILES, "el almacen se llena");
        CHECK(dave_fs_resolve(&T, "C:\\Windows\\win.ini", never_busy, NULL, &err) == NULL && err == 1, "lleno de archivos del usuario: no hay sombra posible (error 1)");
        dave_fs_init(&T);
        const char *const SYS[] = { "C:\\Windows\\System32\\kernel32.dll", "C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\notepad.exe", "C:\\Windows\\win.ini" };
        for (int round = 0; round < 40; ++round) {
            for (unsigned i = 0; i < 4; ++i) {
                dave_fs_file_t *f = dave_fs_resolve(&T, SYS[i], never_busy, NULL, &err);
                CHECK(f != NULL, "ronda %d: sombra de %s", round, SYS[i]);
            }
        }
        for (int i = 0; i < DAVE_FS_MAX_FILES - 4; ++i) { char nm[64]; snprintf(nm, sizeof(nm), "C:\\u%d.txt", i); dave_fs_create(&T, nm, NULL); }
        /* ahora esta lleno de 4 sombras + 60 archivos · una sombra NUEVA exige soltar otra */
        dave_fs_file_t *nw = dave_fs_resolve(&T, "C:\\Windows\\System32\\drivers\\disk.sys", never_busy, NULL, &err);
        CHECK(nw != NULL, "sin ranura libre se suelta una sombra ociosa");
        dave_fs_t U; dave_fs_init(&U);
        for (unsigned i = 0; i < 4; ++i) dave_fs_resolve(&U, SYS[i], always_busy, NULL, &err);
        for (int i = 0; i < DAVE_FS_MAX_FILES - 4; ++i) { char nm[64]; snprintf(nm, sizeof(nm), "C:\\u%d.txt", i); dave_fs_create(&U, nm, NULL); }
        CHECK(dave_fs_resolve(&U, "C:\\Windows\\System32\\drivers\\disk.sys", always_busy, NULL, &err) == NULL && err == 1, "con todas abiertas no se suelta ninguna");
    }

    /* ── la lapida TAPA al arbol ───────────────────────────────────────── */
    {
        dave_fs_file_t *d = dave_fs_create(&FS, "C:\\Windows\\System32\\a.dll", NULL);   /* en el fixture existe a.dll de 1002 bytes */
        (void)d;
        dave_fs_file_t *e = dave_fs_create(&FS, "C:\\temp\\x.tmp", NULL);
        dave_fs_delete(&FS, e);
        CHECK(!dave_fs_stat(&FS, "C:\\temp\\x.tmp", &st), "borrado: no existe");
        CHECK(dave_fs_resolve(&FS, "C:\\temp\\x.tmp", never_busy, NULL, &err) == NULL && err == 0, "borrado: no se resuelve");
    }

    /* ── hijos y directorios ───────────────────────────────────────────── */
    CHECK(dave_fs_has_children(&FS, "C:\\Windows"), "Windows tiene hijos (del arbol)");
    CHECK(!dave_fs_has_children(&FS, "C:\\Users\\user\\Desktop"), "Desktop esta vacio");
    CHECK(dave_fs_has_children(&FS, "C:\\Users\\user\\Documents"), "Documents tiene hijos del arbol y del almacen");

    /* ── enumeracion mezclada ──────────────────────────────────────────── */
    {
        dave_fs_t E; dave_fs_init(&E);
        dave_fs_file_t *n1 = dave_fs_create(&E, "C:\\Windows\\System32\\zeta.txt", NULL); (void)n1;
        dave_fs_file_t *n2 = dave_fs_create(&E, "C:\\Windows\\System32\\AA.dll", NULL); (void)n2;
        dave_fs_file_t *n3 = dave_fs_create(&E, "C:\\Windows\\System32\\b.dll", NULL); (void)n3;      /* B.DLL ya esta en el arbol: tapa */
        dave_fs_file_t *n4 = dave_fs_create(&E, "C:\\Windows\\win.ini", NULL); (void)n4;              /* no debe aparecer en System32 */
        dave_fs_dirent_t de;
        static const char *const WANT[] = { ".", "..", "a b.dll", "a-b.dll", "a.dll", "AA.dll", "ab.dll", "b.dll", "cmd.exe", "Config", "drivers", "kernel32.dll", "notepad.exe", "zeta.txt" };
        for (unsigned i = 0; i < sizeof(WANT) / sizeof(WANT[0]); ++i) {
            int r = dave_fs_dir_nth(&E, "C:\\Windows\\System32", NULL, (int)i, &de);
            CHECK(r == 0 && strcmp(de.name, WANT[i]) == 0, "entrada %u: %s esperaba %s", i, r ? "(fin)" : de.name, WANT[i]);
        }
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows\\System32", NULL, 14, &de) == 1, "y despues no hay mas");
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows\\System32", "*.DLL", 0, &de) == 0 && !strcmp(de.name, "a b.dll"), "el filtro: la primera que casa");
        int n = 0; while (dave_fs_dir_nth(&E, "C:\\Windows\\System32", "*.DLL", n, &de) == 0) ++n;
        CHECK(n == 7, "*.DLL casa siete: seis del fixture/almacen mas kernel32 (%d)", n);
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows\\System32", "KERNEL32.DLL", 0, &de) == 0 && de.size == 786432 && !de.is_dir, "un patron sin comodines casa una entrada");
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows\\System32", "NOPE*", 0, &de) == 1, "un patron que no casa nada");
        CHECK(dave_fs_dir_nth(&E, "C:\\", NULL, 0, &de) == 0 && strcmp(de.name, "pagefile.sys") == 0, "la raiz NO tiene `.` ni `..` (y ordena las entradas: pagefile.sys antes que las carpetas por el valor del caracter)");
        for (int i = 0; dave_fs_dir_nth(&E, "C:\\", NULL, i, &de) == 0; ++i)
            CHECK(strcmp(de.name, ".") && strcmp(de.name, ".."), "la raiz no enumera %s", de.name);
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows", NULL, 2, &de) == 0, "Windows empieza por . y ..");
        CHECK(dave_fs_dir_nth(&E, "C:\\Windows\\System32\\cmd.exe", NULL, 0, &de) == 1, "un archivo no se enumera");
        CHECK(dave_fs_dir_nth(&E, "C:\\nada", NULL, 0, &de) == 1, "ni lo que no existe");
        /* ida y vuelta · lo enumerado se resuelve */
        for (int i = 2; dave_fs_dir_nth(&E, "C:\\Windows\\System32", NULL, i, &de) == 0; ++i) {
            char p[300]; snprintf(p, sizeof(p), "C:\\Windows\\System32\\%s", de.name);
            dave_fs_stat_t s2;
            CHECK(dave_fs_stat(&E, p, &s2) && s2.size == de.size && s2.is_dir == de.is_dir, "lo enumerado existe y coincide: %s", p);
        }
    }

    /* ── renombrar un directorio del almacen con lo que tiene ──────────── */
    {
        dave_fs_t R; dave_fs_init(&R);
        dave_fs_file_t *d = dave_fs_create(&R, "C:\\work", NULL); d->is_dir = 1;
        dave_fs_file_t *f1 = dave_fs_create(&R, "C:\\work\\a.txt", NULL); (void)f1;
        dave_fs_file_t *sub = dave_fs_create(&R, "C:\\work\\sub", NULL); sub->is_dir = 1;
        dave_fs_file_t *f2 = dave_fs_create(&R, "C:\\work\\sub\\b.txt", NULL); (void)f2;
        dave_fs_file_t *other = dave_fs_create(&R, "C:\\workshop\\c.txt", NULL); (void)other;
        CHECK(dave_fs_rename(&R, d, "C:\\play"), "renombrar el directorio");
        dave_fs_stat_t s2;
        CHECK(dave_fs_stat(&R, "C:\\play\\a.txt", &s2) && dave_fs_stat(&R, "C:\\play\\sub\\b.txt", &s2), "los hijos se mudaron");
        CHECK(!dave_fs_stat(&R, "C:\\work\\a.txt", &s2), "y ya no estan en el nombre viejo");
        CHECK(dave_fs_stat(&R, "C:\\workshop\\c.txt", &s2), "pero uno que solo COMPARTE prefijo (`workshop`) no se mueve");
        CHECK(dave_fs_check(&R), "invariantes del almacen");
    }

    /* ── los directorios del arnes no salen en un listado, pero existen ─── */
    {
        dave_fs_t H; dave_fs_init(&H); dave_fs_seed_harness(&H);
        dave_fs_dirent_t de;
        int saw = 0;
        for (int i = 0; dave_fs_dir_nth(&H, "C:\\", NULL, i, &de) == 0; ++i)
            if (!strcmp(de.name, "sotOs") || !strcmp(de.name, "temp")) saw = 1;
        CHECK(!saw, "`C:\\sotOs` y `C:\\temp` NO aparecen al listar la raiz");
        dave_fs_stat_t st2;
        CHECK(dave_fs_stat(&H, "C:\\sotOs", &st2) && st2.is_dir && dave_fs_dirkind(&H, "C:\\temp") == 1, "pero se consultan y existen");
        dave_fs_file_t *in = dave_fs_create(&H, "C:\\sotOs\\a.txt", NULL); (void)in;
        CHECK(dave_fs_dir_nth(&H, "C:\\sotOs", NULL, 2, &de) == 0 && !strcmp(de.name, "a.txt"), "y lo que se crea adentro SI se lista");
    }

    CHECK(dave_fs_check(&FS), "invariantes del almacen principal");
    printf("dave_fstree_unit · %d comprobaciones · %d fallos\n", checks, fails);
    return fails ? 1 : 0;
}
