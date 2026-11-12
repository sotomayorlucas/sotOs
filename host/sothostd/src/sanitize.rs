//! Filtro de la salida de la consola del invitado, antes de que llegue al navegador del operador.
//!
//! Es el control de la amenaza **T1** de `docs/management-plane.md`: la salida del guest es controlada por el atacante
//! (A2) y se renderiza en el navegador del operador (A1).  Dos clases de ataque, ninguna es teorica:
//!
//!   * **Efectos sobre el navegador**: OSC 52 escribe el portapapeles del operador, OSC 0/2 cambia el titulo, OSC 8
//!     arma hiperenlaces, DCS/APC/PM llevan cargas utiles que algunos emuladores interpretan.
//!   * **Inyeccion de respuestas** (la peor): cuando la consola acepta entrada, las consultas del terminal (`CSI c` DA,
//!     `CSI 5n`/`6n` DSR, `ESC Z` DECID, ENQ, XTVERSION) hacen que xterm.js ESCRIBA una respuesta en la consola del
//!     operador.  Un guest hostil teclea en la consola del operador sin que el operador toque nada.
//!
//! Por eso es una LISTA BLANCA y no una lista negra: se emite solo lo que se sabe que hace falta para dibujar la TUI
//! (SGR, movimiento del cursor, borrado, desplazamiento, unos pocos modos) y todo lo demas se descarta.  Se decide
//! secuencia por secuencia, con un automata que sobrevive a que una secuencia llegue partida en dos lecturas.

/// Tope de una cadena (OSC/DCS/...) sin terminador: pasado esto se abandona y el resto se muestra como texto.  Sin tope,
/// un `ESC ]` sin cerrar se traga la consola para siempre (una denegacion de servicio sobre la vista del operador).
const STRING_CAP: usize = 4096;
/// Tope de parametros de una secuencia CSI.
const CSI_CAP: usize = 64;
/// Ningun parametro numerico legitimo de una TUI pasa de 4 digitos; `CSI 999999999 L` es una orden de trabajo enorme.
const MAX_DIGITS: usize = 4;
/// Finales de CSI que la TUI necesita.  Sin `c n t q p x y z i b g`: son consultas, reportes o acciones sobre la ventana.
const CSI_FINALS: &[u8] = b"@ABCDEFGHIJKLMPSTXZ`adefhlmrsu";
/// Modos privados (`CSI ? Ps h/l`) permitidos: cursor, autowrap, visibilidad del cursor y pantalla alternativa.  Sin
/// los de raton (1000-1006) ni foco (1004): hacen que el navegador envie eventos como si fueran teclas.
const PRIVATE_MODES: &[u32] = &[1, 6, 7, 12, 25, 47, 1047, 1048, 1049];
/// Modos publicos permitidos: insercion y salto de linea.
const PUBLIC_MODES: &[u32] = &[4, 20];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    Ground,
    /// Dentro de una secuencia UTF-8 multibyte: se emite ENTERA y validada, o no se emite.  Decodificar de verdad (en
    /// vez de mirar solo el prefijo `C2`) es lo que impide que descartar bytes AGRUPE otros en algo peligroso: un
    /// `C2` legitimo, un `ESC` que se traga al `C2` siguiente y un `9B` suelto dejaban `C2 9B` (U+009B, un CSI de 8
    /// bits) en la salida.  Lo encontro el test de propiedad.
    U8,
    Esc,
    /// `ESC` + un intermedio (`( ) * +`): falta el final.
    EscInter,
    Csi,
    /// `ESC ]` `ESC P` `ESC X` `ESC ^` `ESC _`: se consume hasta BEL o ST.
    Str,
    /// Dentro de una cadena vimos `ESC`: si sigue `\` es ST.
    StrEsc,
}

#[derive(Debug)]
pub struct Sanitizer {
    st: St,
    seq: Vec<u8>,
    strlen: usize,
    u8buf: [u8; 4],
    u8len: usize,
    u8need: usize,
}

impl Default for Sanitizer {
    fn default() -> Self {
        Sanitizer { st: St::Ground, seq: Vec::with_capacity(32), strlen: 0, u8buf: [0; 4], u8len: 0, u8need: 0 }
    }
}

impl Sanitizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Filtra un trozo.  El estado pasa de un trozo al siguiente: una secuencia partida entre dos lecturas se decide con
    /// la misma regla que si hubiera llegado entera.
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            self.step(b, &mut out);
        }
        out
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        // Un byte puede tener que REPROCESARSE en otro estado (p. ej. el que cancela una secuencia).
        let mut again = Some(b);
        while let Some(b) = again.take() {
            match self.st {
                St::Ground => match b {
                    0x1B => {
                        self.seq.clear();
                        self.st = St::Esc;
                    }
                    // C0: solo los que dibujan (BEL BS HT LF VT FF CR).  Fuera ENQ (respuesta automatica), SO/SI
                    // (cambian el juego de caracteres), el resto, y DEL.
                    0x07..=0x0D => out.push(b),
                    0x00..=0x1F | 0x7F => {}
                    0x20..=0x7E => out.push(b),
                    0xC2..=0xDF => self.u8_start(b, 2),
                    0xE0..=0xEF => self.u8_start(b, 3),
                    0xF0..=0xF4 => self.u8_start(b, 4),
                    _ => {} // 0x80..=0xC1 y 0xF5..: no es UTF-8 valido; se descarta
                },
                St::U8 => {
                    if (0x80..=0xBF).contains(&b) {
                        self.u8buf[self.u8len] = b;
                        self.u8len += 1;
                        if self.u8len == self.u8need {
                            self.st = St::Ground;
                            // un control C1 (U+0080..U+009F: CSI, OSC, DCS en 8 bits) se descarta
                            if let Some(cp) = u8_decode(&self.u8buf[..self.u8len]) {
                                if !(0x80..=0x9F).contains(&cp) {
                                    out.extend_from_slice(&self.u8buf[..self.u8len]);
                                }
                            }
                        }
                    } else {
                        // la secuencia se corto: se tira lo acumulado y este byte se procesa como cualquier otro
                        self.st = St::Ground;
                        again = Some(b);
                    }
                }
                St::Esc => match b {
                    b'[' => {
                        self.seq.clear();
                        self.st = St::Csi;
                    }
                    b']' | b'P' | b'X' | b'^' | b'_' => {
                        self.strlen = 0;
                        self.st = St::Str;
                    }
                    0x20..=0x2F => {
                        self.seq.clear();
                        self.seq.push(b);
                        self.st = St::EscInter;
                    }
                    // guardar/restaurar cursor, teclado, indice, siguiente linea, tabulador, indice inverso, reset
                    b'7' | b'8' | b'=' | b'>' | b'D' | b'E' | b'H' | b'M' | b'c' => {
                        out.extend_from_slice(&[0x1B, b]);
                        self.st = St::Ground;
                    }
                    0x1B => {} // ESC ESC: la segunda empieza de nuevo
                    // ESC Z (DECID) responde con la identificacion del terminal; ESC N/O, ESC \ suelto, etc. no hacen falta
                    _ => self.st = St::Ground,
                },
                St::EscInter => match b {
                    0x20..=0x2F => {
                        if self.seq.len() < 4 {
                            self.seq.push(b);
                        } else {
                            self.st = St::Ground; // demasiados intermedios: rota
                        }
                    }
                    0x30..=0x7E => {
                        // Se consume la secuencia ENTERA (`ESC % G` no deja una `G` suelta en pantalla) y solo se emite
                        // el designador de juego de caracteres: `ESC ( B`, `ESC ) 0`...
                        self.st = St::Ground;
                        if self.seq.len() == 1 && b"()*+".contains(&self.seq[0]) && b.is_ascii_alphanumeric() {
                            out.extend_from_slice(&[0x1B, self.seq[0], b]);
                        }
                    }
                    _ => self.st = St::Ground, // un control o un byte alto: la secuencia estaba rota
                },
                St::Csi => match b {
                    0x30..=0x3F | 0x20..=0x2F => {
                        if self.seq.len() >= CSI_CAP {
                            self.st = St::Ground; // demasiado larga: se descarta y el resto sale como texto
                            self.seq.clear();
                        } else {
                            self.seq.push(b);
                        }
                    }
                    0x40..=0x7E => {
                        if csi_allowed(&self.seq, b) {
                            out.extend_from_slice(&[0x1B, b'[']);
                            out.extend_from_slice(&self.seq);
                            out.push(b);
                        }
                        self.seq.clear();
                        self.st = St::Ground;
                    }
                    0x1B => {
                        // una secuencia nueva cancela la que no terminaba
                        self.seq.clear();
                        self.st = St::Esc;
                    }
                    // cualquier otro control o byte alto: la secuencia estaba rota; se cancela
                    _ => {
                        self.seq.clear();
                        self.st = St::Ground;
                    }
                },
                St::Str => match b {
                    0x07 => self.st = St::Ground,       // BEL termina un OSC
                    0x18 | 0x1A => self.st = St::Ground, // CAN / SUB cancelan
                    0x1B => self.st = St::StrEsc,
                    _ => {
                        self.strlen += 1;
                        if self.strlen > STRING_CAP {
                            self.st = St::Ground; // sin terminador: se abandona, no se traga la consola
                        }
                    }
                },
                St::StrEsc => {
                    if b == b'\\' {
                        self.st = St::Ground; // ST
                    } else {
                        self.st = St::Esc; // era el comienzo de otra secuencia
                        again = Some(b);
                    }
                }
            }
        }
    }
}

impl Sanitizer {
    fn u8_start(&mut self, lead: u8, need: usize) {
        self.u8buf = [lead, 0, 0, 0];
        self.u8len = 1;
        self.u8need = need;
        self.st = St::U8;
    }
}

/// Decodifica UNA secuencia UTF-8 completa; `None` si no esta bien formada (largo no minimal, sustituto, > U+10FFFF).
fn u8_decode(b: &[u8]) -> Option<u32> {
    let cp = match *b {
        [a, b1] if (0xC2..=0xDF).contains(&a) => ((a as u32 & 0x1F) << 6) | (b1 as u32 & 0x3F),
        [a, b1, b2] if (0xE0..=0xEF).contains(&a) => {
            let cp = ((a as u32 & 0x0F) << 12) | ((b1 as u32 & 0x3F) << 6) | (b2 as u32 & 0x3F);
            if cp < 0x800 || (0xD800..=0xDFFF).contains(&cp) {
                return None;
            }
            cp
        }
        [a, b1, b2, b3] if (0xF0..=0xF4).contains(&a) => {
            let cp = ((a as u32 & 0x07) << 18) | ((b1 as u32 & 0x3F) << 12) | ((b2 as u32 & 0x3F) << 6) | (b3 as u32 & 0x3F);
            if !(0x10000..=0x10FFFF).contains(&cp) {
                return None;
            }
            cp
        }
        _ => return None,
    };
    Some(cp)
}

/// ¿Esta CSI (parametros+intermedios en `body`, mas el final) esta en la lista blanca?
fn csi_allowed(body: &[u8], fin: u8) -> bool {
    if !CSI_FINALS.contains(&fin) {
        return false;
    }
    if body.iter().any(|c| (0x20..=0x2F).contains(c)) {
        return false; // con intermedios son DECRQM (`$p`), DECSCUSR (` q`), etc.
    }
    let (private, params) = match body.first() {
        Some(b'?') => (true, &body[1..]),
        _ => (false, body),
    };
    if !params.iter().all(|c| c.is_ascii_digit() || *c == b';' || *c == b':') {
        return false; // `<`, `=`, `>` y un segundo `?` marcan secuencias privadas que no se necesitan
    }
    let mut nums: Vec<u32> = Vec::new();
    for run in params.split(|c| *c == b';' || *c == b':') {
        if run.len() > MAX_DIGITS {
            return false;
        }
        if !run.is_empty() {
            nums.push(std::str::from_utf8(run).ok().and_then(|s| s.parse().ok()).unwrap_or(u32::MAX));
        }
    }
    match fin {
        b'h' | b'l' => {
            let allowed = if private { PRIVATE_MODES } else { PUBLIC_MODES };
            !nums.is_empty() && nums.iter().all(|n| allowed.contains(n))
        }
        // `CSI ? ...` solo vale para los modos; con cualquier otro final es una secuencia privada
        _ => !private,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    fn run(input: &[u8]) -> Vec<u8> {
        Sanitizer::new().feed(input)
    }
    fn s(input: &[u8]) -> String {
        String::from_utf8_lossy(&run(input)).into_owned()
    }

    #[test]
    fn el_texto_y_la_tui_normal_pasan_intactos() {
        let tui = "\x1b[2J\x1b[H\x1b[1;32mIngreso del operador\x1b[0m\r\n  Contrasena: \x1b[?25l***\x1b[?25h\r\n\x1b[38;2;10;20;30mfoo\x1b[K\x1b[3A\x1b[5;10H";
        assert_eq!(s(tui.as_bytes()), tui);
    }

    #[test]
    fn utf8_valido_pasa_y_los_controles_c1_no() {
        assert_eq!(s("café ¡hola! “x” 日本".as_bytes()), "café ¡hola! “x” 日本");
        // U+009D (OSC en 8 bits) como UTF-8 = C2 9D: se descarta
        assert_eq!(run(&[b'a', 0xC2, 0x9D, b'b']), b"ab");
        // U+009B (CSI en 8 bits) = C2 9B; U+0090 (DCS) = C2 90
        assert_eq!(run(&[0xC2, 0x9B, b'6', b'n']), b"6n");
        // pero U+00A1 (¡) = C2 A1 sobrevive aunque empiece igual
        assert_eq!(run(&[0xC2, 0xA1]), vec![0xC2, 0xA1]);
    }

    #[test]
    fn osc_52_portapapeles_se_descarta_con_cualquier_terminador() {
        assert_eq!(s(b"a\x1b]52;c;SGVsbG8=\x07b"), "ab"); // BEL
        assert_eq!(s(b"a\x1b]52;c;SGVsbG8=\x1b\\b"), "ab"); // ST
        assert_eq!(s(b"a\x1b]0;titulo\x07b"), "ab");
        assert_eq!(s(b"a\x1b]8;;http://evil/\x07click\x1b]8;;\x07b"), "aclickb");
    }

    #[test]
    fn dcs_apc_pm_sos_se_descartan() {
        for intro in [b'P', b'X', b'^', b'_'] {
            let mut v = vec![b'a', 0x1B, intro];
            v.extend_from_slice(b"carga \x00util");
            v.extend_from_slice(b"\x1b\\b");
            assert_eq!(run(&v), b"ab", "ESC {} deberia descartarse", intro as char);
        }
    }

    #[test]
    fn las_consultas_que_provocan_una_respuesta_se_descartan() {
        // cada una de estas hace que un terminal real ESCRIBA algo en la consola
        for q in [
            "\x1b[c", "\x1b[0c", "\x1b[>c", "\x1b[>0q", "\x1b[5n", "\x1b[6n", "\x1b[?6n", "\x1b[18t", "\x1b[21t",
            "\x1b[?1;2c", "\x1b[=c", "\x1b[?2026$p", "\x1b[0 q", "\x1bZ", "\x05",
        ] {
            assert_eq!(s(format!("x{q}y").as_bytes()), "xy", "{q:?} provoca una respuesta del terminal: tiene que irse");
        }
    }

    #[test]
    fn los_modos_de_raton_y_foco_no_pasan() {
        for m in ["\x1b[?1000h", "\x1b[?1002h", "\x1b[?1006h", "\x1b[?1004h", "\x1b[?9h", "\x1b[?2004h"] {
            assert_eq!(s(m.as_bytes()), "", "{m:?}");
        }
        assert_eq!(s(b"\x1b[?1049h\x1b[?25l"), "\x1b[?1049h\x1b[?25l");
        assert_eq!(s(b"\x1b[?25;1000h"), "", "un solo modo malo descarta la secuencia entera");
    }

    #[test]
    fn parametros_enormes_se_descartan() {
        assert_eq!(s(b"\x1b[999999999L"), "");
        assert_eq!(s(b"\x1b[9999L"), "\x1b[9999L");
        assert_eq!(s(b"\x1b[2147483647@"), "");
    }

    #[test]
    fn solo_los_designadores_de_juego_de_caracteres() {
        assert_eq!(s(b"\x1b(B\x1b)0"), "\x1b(B\x1b)0");
        assert_eq!(s(b"\x1b(\x01"), "", "un designador con final no alfanumerico se descarta");
        assert_eq!(s(b"\x1b%G"), "", "se consume la secuencia ENTERA: no queda una `G` suelta");
        assert_eq!(s(b"\x1b%@x"), "x");
        assert_eq!(s(b"\x1b7\x1b8\x1bM\x1bc"), "\x1b7\x1b8\x1bM\x1bc");
    }

    #[test]
    fn controles_c0_fuera_de_los_que_dibujan() {
        assert_eq!(run(b"a\x00b\x01c\x05d\x0Ee\x0Ff\x7Fg"), b"abcdefg");
        assert_eq!(run(b"a\x07\x08\t\n\x0B\x0C\rb"), b"a\x07\x08\t\n\x0B\x0C\rb");
    }

    #[test]
    fn una_secuencia_partida_entre_dos_lecturas_se_decide_igual() {
        let mut f = Sanitizer::new();
        let mut out = f.feed(b"a\x1b]52;c;SGVs");
        out.extend(f.feed(b"bG8=\x07b\x1b["));
        out.extend(f.feed(b"6"));
        out.extend(f.feed(b"nc\x1b[3"));
        out.extend(f.feed(b"1mX"));
        assert_eq!(out, b"abc\x1b[31mX");
    }

    #[test]
    fn el_prefijo_c1_partido_entre_dos_lecturas() {
        let mut f = Sanitizer::new();
        let mut out = f.feed(&[b'a', 0xC2]);
        out.extend(f.feed(&[0x9D, b'b']));
        assert_eq!(out, b"ab");
        let mut f = Sanitizer::new();
        let mut out = f.feed(&[0xC2]);
        out.extend(f.feed(&[0xA1, b'!']));
        assert_eq!(out, vec![0xC2, 0xA1, b'!']);
    }

    #[test]
    fn una_cadena_sin_cerrar_no_se_traga_la_consola_para_siempre() {
        let mut v = b"\x1b]0;".to_vec();
        v.extend(std::iter::repeat(b'x').take(STRING_CAP + 10));
        v.extend_from_slice(b"VISIBLE");
        let out = run(&v);
        assert!(out.ends_with(b"VISIBLE") || String::from_utf8_lossy(&out).contains("VISIBLE"),
                "tras el tope la consola vuelve a mostrarse");
    }

    #[test]
    fn una_csi_sin_cerrar_tampoco() {
        let mut v = b"\x1b[".to_vec();
        v.extend(std::iter::repeat(b'1').take(500));
        v.extend_from_slice(b"m texto");
        let out = String::from_utf8_lossy(&run(&v)).into_owned();
        assert!(out.contains("texto"), "{out:?}");
    }

    #[test]
    fn una_secuencia_nueva_cancela_la_rota() {
        assert_eq!(s(b"\x1b[3\x1b[1mX"), "\x1b[1mX");
        assert_eq!(s(b"\x1b]0;t\x1b[1mX"), "\x1b[1mX", "ESC dentro de una cadena que no es ST arranca otra secuencia");
    }

    /// PROPIEDAD, con entrada aleatoria y SEMILLA FIJA (determinista): lo que sale nunca tiene una secuencia que no este
    /// en la lista blanca, y partir la entrada en trozos cualesquiera no cambia el resultado.
    #[test]
    fn propiedad_la_salida_solo_tiene_secuencias_de_la_lista_blanca() {
        // Por defecto corto y DETERMINISTA (semilla fija).  Para exprimirlo: SOTHOSTD_FUZZ_ITERS=500000 SOTHOSTD_FUZZ_SEED=7
        let seed = std::env::var("SOTHOSTD_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x50_74_0F_57u64);
        let iters = std::env::var("SOTHOSTD_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(4000usize);
        let mut rng = StdRng::seed_from_u64(seed);
        let atoms: &[&[u8]] = &[
            b"\x1b", b"\x1b[", b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b\\", b"\x07", b"\x05", b"\xC2", b"\x9D", b"\x9B",
            b"\xC3", b"\xE2\x80", b"\xF0\x9F", b"[", b"]", b"0", b"5", b"52", b";", b"?", b"c", b"n", b"t", b"m", b"h", b"l", b"A", b"x", b"\x00", b"\n",
            b"hola", b"\xC3\xA9", b" ", b"$", b"p", b"=", b">", b"1000", b"1049", b"25",
        ];
        for _ in 0..iters {
            let n = rng.gen_range(1..40);
            let mut input = Vec::new();
            for _ in 0..n {
                input.extend_from_slice(atoms[rng.gen_range(0..atoms.len())]);
            }
            let whole = run(&input);

            // 1. trozos cualesquiera dan lo mismo que la entrada entera
            let mut f = Sanitizer::new();
            let mut parts = Vec::new();
            let mut i = 0;
            while i < input.len() {
                let k = rng.gen_range(1..=7).min(input.len() - i);
                parts.extend(f.feed(&input[i..i + k]));
                i += k;
            }
            assert_eq!(parts, whole, "partir {input:?} cambio el resultado");

            // 2a. la salida es UTF-8 VALIDO y no tiene ningun control C1 (U+0080..U+009F), aunque la entrada lo
            //     intente armando bytes que solo SE JUNTAN al descartar otros
            let txt = std::str::from_utf8(&whole).unwrap_or_else(|e| panic!("salida no UTF-8 ({e}) para {input:?}: {whole:?}"));
            assert!(!txt.chars().any(|ch| ('\u{80}'..='\u{9f}').contains(&ch)), "C1 en la salida de {input:?}: {whole:?}");

            // 2b. nada peligroso en la salida: ningun OSC/DCS/APC/PM/SOS, ningun C1 en UTF-8, ningun control no
            //    permitido, y TODA CSI cumple la lista blanca
            let mut j = 0;
            while j < whole.len() {
                let c = whole[j];
                assert!(!(c < 0x20 && !(0x07..=0x0D).contains(&c) && c != 0x1B), "control prohibido {c:#x} en {whole:?}");
                assert_ne!(c, 0x7F);
                if c == 0x1B {
                    assert!(j + 1 < whole.len(), "ESC suelto al final de la salida: {whole:?}");
                    match whole[j + 1] {
                        b'[' => {
                            let mut k = j + 2;
                            while k < whole.len() && !(0x40..=0x7E).contains(&whole[k]) {
                                k += 1;
                            }
                            assert!(k < whole.len(), "CSI sin final: {whole:?}");
                            assert!(csi_allowed(&whole[j + 2..k], whole[k]), "CSI fuera de la lista blanca: {:?}", &whole[j..=k]);
                            j = k;
                        }
                        b'(' | b')' | b'*' | b'+' => j += 2,
                        b'7' | b'8' | b'=' | b'>' | b'D' | b'E' | b'H' | b'M' | b'c' => j += 1,
                        otro => panic!("ESC {otro:#x} no permitido en la salida: {whole:?}"),
                    }
                }
                j += 1;
            }
        }
    }
}
