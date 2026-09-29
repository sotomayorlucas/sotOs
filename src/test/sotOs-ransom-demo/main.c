/*
 * sotOs · sotFS-θ · fixture de ransomware DESTRUCTIVO · vista en C.
 *
 * El que se compila y se embarca es ransom_demo.S (asm a mano, sin libc, ELF
 * estatico, binario commiteado). Este archivo existe para que el guion se
 * pueda leer, y sobre todo para que se pueda leer POR QUE es asi.
 *
 * QUE FIRMA HACE. Ransomware destructivo: un directorio de documentos que se
 * llena de gemelos cifrados y despues pierde los originales. En el grafo del
 * FS eso es un directorio cuyo grado sube y despues baja de a uno, y la cadena
 * de curvaturas que dejan las aristas que se van (k, k-1, k-2, ...) es
 * exactamente lo que reconoce sotfs_drain_observe() (ver graph_curvature.h).
 *
 * POR QUE NO ESCRIBE NI UN BYTE. Parece un fixture de ransomware raro, y es la
 * decision mas importante del guion. El motor de anomalia pesa un write() en 1
 * y no le pone tope; el detector de curvatura, en cambio, ve un write como
 * exactamente cero, porque escribir en un archivo que ya existe no mueve ni
 * una arista del grafo. O sea que cada write es score regalado a cambio de
 * nada. Y el score no es gratis: al llegar a T1=20 el guard TIER1-REVOKE-GATES
 * (handlers_fs.c) rechaza CUALQUIER open con O_CREAT, asi que un fixture que
 * escribiera sus 16 archivos se quedaria sin poder crear el resto y se moriria
 * a mitad del guion, con sus propios marcadores diciendo que llego al final.
 *
 * POR QUE TODA LA PUESTA EN ESCENA VA PRIMERO. Un open() no puntua (ni siquiera
 * se reenvia al motor), asi que crear los 16 archivos es gratis. El borrado es
 * lo unico que puntua: 2,4,6,8,10,12 por unlink consecutivo, T2=40. Arrancando
 * el drenaje con score 0 quedan seis borrados que llegan al grafo antes de que
 * el aislamiento de Tier 2 empiece a dropearlos, y al detector le alcanza con
 * tres (SOTFS_DRAIN_RUN_MIN).
 *
 * EL FINAL ES PARTE DE LA DEMOSTRACION. El fixture NO termina su trabajo, y
 * eso es lo que tiene que pasar: imprime cuantos borro y cuantos le
 * contuvieron. `ok=8 contained=0` significaria que la contencion no actuo.
 *
 * Vista en C de ransom_demo.S:
 *
 *   int main(void) {
 *       int fail = 0;
 *       write(1, "[ransom] alive\n", 15);
 *
 *       // fase 1 · el directorio de documentos
 *       if (mkdir("/tmp/docs", 0755) < 0 && errno != EEXIST) fail = 1;
 *
 *       // fase 2 · los originales · gratis (open no puntua)
 *       for (int i = 0; i < 8; i++) {
 *           char p[32]; sprintf(p, "/tmp/docs/doc_%d", i);
 *           int f = open(p, O_CREAT | O_WRONLY, 0644);
 *           if (f < 0) fail = 1; else close(f);
 *       }
 *
 *       // fase 3 · los gemelos cifrados · mismo directorio, tambien gratis
 *       for (int i = 0; i < 8; i++) {
 *           char p[32]; sprintf(p, "/tmp/docs/doc_%d.enc", i);
 *           int f = open(p, O_CREAT | O_WRONLY, 0644);
 *           if (f < 0) fail = 1; else close(f);
 *       }
 *       write(1, "[ransom] staged 8 documents + 8 encrypted twins"
 *                " in /tmp/docs\n", 60);
 *
 *       // fase 4 · el drenaje · lo unico que puntua
 *       int ok = 0;
 *       for (int i = 0; i < 8; i++) {
 *           char p[32]; sprintf(p, "/tmp/docs/doc_%d", i);
 *           if (unlink(p) == 0) ok++;      // rc<0 == contenido, no roto
 *       }
 *       printf("[ransom] originals deleted ok=%d contained=%d\n", ok, 8 - ok);
 *
 *       write(1, fail ? "[ransom] FAIL\n" : "[ransom] ALL PASS\n", ...);
 *       _exit(0);
 *   }
 *
 * Lo que se afirma desde afuera (scripts/smoke-l1-l8.sh, porque un sotbox no
 * puede leer su propio tier de forma confiable):
 *   sotFS-θ·fixture   [ransom] staged 8 documents ...
 *   sotFS-θ·trigger   [sotfs-θ] RANSOMWARE candidate ...
 *   sotFS-θ·contenido [ransom] originals deleted ok=N contained=M
 */
