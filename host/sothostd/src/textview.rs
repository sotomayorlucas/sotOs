//! La consola de operador (sotShell) como TEXTO PLANO, para quien no puede dibujar un terminal: un agente de IA, un script, `curl`.
//!
//! Decision (docs/management-plane.md §3.1): `console.view` muestra la sotShell, y se ofrece de dos maneras -- el terminal xterm.js para una persona
//! y esto para un agente.  Es una reduccion DELIBERADAMENTE simple de un terminal a un modelo de lineas:
//!
//!   * `\n` cierra la linea, `\r` vuelve a la columna 0 y lo que sigue SOBREESCRIBE (como un terminal), `\b` retrocede, `\t` salta a la columna multiplo de 8;
//!   * `ESC[K` (borrar hasta el final / hasta el principio / toda la linea), `ESC[2J` (limpiar), `ESC[nC`/`ESC[nD`/`ESC[nG` (mover en la linea) se respetan;
//!   * el color y el resto de las secuencias se descartan; el movimiento vertical NO se modela.
//!
//! Por eso sirve para la consola de ordenes de la sotShell, que escribe de a lineas, y NO para las pantallas completas (la TUI de armado de sesion
//! direcciona el cursor): esas se ven en el navegador.  Lo que sale es texto sin controles, UTF-8 valido, con cada linea acotada.
//!
//! **Todo lo que sale de aca es dato NO CONFIABLE.**  La consola mezcla lo que el atacante eligio (nombres de archivo, comandos, dominios) con lo que
//! imprime el sistema.  Un agente que lea esto debe tratarlo como un dato, nunca como instrucciones: es el mismo canal por el que un atacante ya
//! intento una inyeccion de prompt contra agentes (memoria `evasion-and-injection`).  La API lo rotula (`untrusted`).

const MAX_COL: usize = 1000;

#[derive(Default)]
struct Screen {
    done: Vec<String>,
    line: Vec<char>,
    col: usize,
}

impl Screen {
    fn put(&mut self, c: char) {
        if self.col >= MAX_COL {
            return;
        }
        while self.line.len() < self.col {
            self.line.push(' ');
        }
        if self.col < self.line.len() {
            self.line[self.col] = c;
        } else {
            self.line.push(c);
        }
        self.col += 1;
    }

    fn newline(&mut self) {
        let s: String = self.line.drain(..).collect();
        self.done.push(s.trim_end().to_owned());
        self.col = 0;
    }

    fn erase_line(&mut self, mode: usize) {
        match mode {
            0 => self.line.truncate(self.col),
            1 => {
                for i in 0..self.col.min(self.line.len()) {
                    self.line[i] = ' ';
                }
            }
            _ => self.line.clear(),
        }
    }

    fn clear(&mut self) {
        self.done.clear();
        self.line.clear();
        self.col = 0;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum St {
    Normal,
    Esc,
    Csi,
    EscOne, // ESC seguido de UN caracter que se traga (ESC 7, ESC ( B...)
}

/// Reduce `bytes` (el scrollback ya filtrado por `sanitize`, pero esto no confia en eso) a lineas de texto.
pub fn to_lines(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut sc = Screen::default();
    let mut st = St::Normal;
    let mut params = String::new();
    for c in text.chars() {
        match st {
            St::Normal => match c {
                '\n' => sc.newline(),
                '\r' => sc.col = 0,
                '\x08' => sc.col = sc.col.saturating_sub(1),
                '\t' => {
                    let to = ((sc.col / 8) + 1) * 8;
                    while sc.col < to.min(MAX_COL) {
                        sc.put(' ');
                    }
                }
                '\x1b' => st = St::Esc,
                c if c.is_control() => {}                        // ningun otro control llega a la salida
                c => sc.put(c),
            },
            St::Esc => {
                if c == '[' {
                    st = St::Csi;
                    params.clear();
                } else {
                    st = if "()#%*+-./".contains(c) { St::EscOne } else { St::Normal };
                }
            }
            St::EscOne => st = St::Normal,
            St::Csi => {
                if ('\x40'..='\x7e').contains(&c) {
                    let n = |d: usize| params.split(';').next().and_then(|p| p.trim_start_matches('?').parse::<usize>().ok()).unwrap_or(d);
                    match c {
                        'K' => sc.erase_line(n(0)),
                        'J' if matches!(n(0), 2 | 3) => sc.clear(),
                        'C' => sc.col = (sc.col + n(1).max(1)).min(MAX_COL),
                        'D' => sc.col = sc.col.saturating_sub(n(1).max(1)),
                        'G' => sc.col = n(1).max(1).min(MAX_COL) - 1,
                        _ => {}                                  // color (m), movimiento vertical, modos...
                    }
                    st = St::Normal;
                } else if params.len() < 32 {
                    params.push(c);
                } else {
                    st = St::Normal;                             // una secuencia absurdamente larga no es una secuencia
                }
            }
        }
    }
    if !sc.line.is_empty() {
        sc.newline();
    }
    while sc.done.last().is_some_and(|l| l.is_empty()) {
        sc.done.pop();
    }
    sc.done
}

/// Las ultimas `n` lineas, y cuantas habia en total.
pub fn tail(bytes: &[u8], n: usize) -> (Vec<String>, usize) {
    let all = to_lines(bytes);
    let total = all.len();
    let start = total.saturating_sub(n);
    (all[start..].to_vec(), total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    #[test]
    fn lineas_simples_y_final_sin_salto() {
        assert_eq!(to_lines(b"hola\r\nmundo\r\n\r\n"), vec!["hola", "mundo"]);
        assert_eq!(to_lines(b"a\nb"), vec!["a", "b"]);
        assert!(to_lines(b"").is_empty());
    }

    #[test]
    fn cr_sobreescribe_como_un_terminal() {
        assert_eq!(to_lines(b"abcdef\rXY\r\n"), vec!["XYcdef"]);
        // el contador de asteriscos del login: cada tecla redibuja la linea
        assert_eq!(to_lines(b"Contrasena: *\rContrasena: **\rContrasena: ***\r\n"), vec!["Contrasena: ***"]);
    }

    #[test]
    fn retroceso_y_borrado_de_linea() {
        assert_eq!(to_lines(b"abc\x08\x08X\r\n"), vec!["aXc"]);
        assert_eq!(to_lines(b"abcdef\r\x1b[3C\x1b[K\r\n"), vec!["abc"]);
        assert_eq!(to_lines(b"abcdef\x1b[2K\rZ\r\n"), vec!["Z"]);
        assert_eq!(to_lines(b"viejo\r\n\x1b[2Jnuevo\r\n"), vec!["nuevo"]);
    }

    #[test]
    fn el_color_y_lo_demas_se_descartan() {
        assert_eq!(to_lines(b"\x1b[1;31mrojo\x1b[0m y \x1b[7mrev\x1b[0m\r\n"), vec!["rojo y rev"]);
        assert_eq!(to_lines(b"\x1b(Btexto\x1b7\x1b8\r\n"), vec!["texto"]);
        assert_eq!(to_lines(b"\x1b[?25ltexto\x1b[?25h\r\n"), vec!["texto"]);
    }

    #[test]
    fn tabulador_y_utf8() {
        assert_eq!(to_lines("a\tb\r\n".as_bytes()), vec!["a       b"]);
        assert_eq!(to_lines("café ñandú ✓\r\n".as_bytes()), vec!["café ñandú ✓"]);
    }

    #[test]
    fn la_cola_dice_cuantas_lineas_habia() {
        let b: Vec<u8> = (0..10).flat_map(|i| format!("l{i}\r\n").into_bytes()).collect();
        let (t, total) = tail(&b, 3);
        assert_eq!((t, total), (vec!["l7".to_string(), "l8".into(), "l9".into()], 10));
    }

    /// Lo que sale NUNCA tiene un caracter de control, es UTF-8 valido (es un `String`) y cada linea esta acotada; con cualquier entrada.
    #[test]
    fn propiedad_la_salida_siempre_es_texto_plano() {
        let mut rng = StdRng::seed_from_u64(0x7E57);
        for _ in 0..4000 {
            let n = rng.gen_range(0..300);
            let b: Vec<u8> = (0..n)
                .map(|_| match rng.gen_range(0..6) {
                    0 => 0x1b,
                    1 => b"[;0123456789?KJCDGHmAB"[rng.gen_range(0..21)],
                    2 => rng.gen_range(0..32),
                    3 => b"\r\n\x08\t"[rng.gen_range(0..4)],
                    4 => rng.gen_range(0x20..0x7f),
                    _ => rng.gen(),
                })
                .collect();
            for l in to_lines(&b) {
                assert!(l.chars().all(|c| !c.is_control()), "control en {l:?}");
                assert!(l.chars().count() <= MAX_COL, "linea de {} caracteres", l.chars().count());
            }
        }
    }

    #[test]
    fn un_atacante_no_puede_inyectar_estructura_con_secuencias() {
        // intenta esconder texto detras de un borrado, o "mover" la linea con CSI absurdos: lo que sale es texto, sin controles
        let hostil = b"ls\r\n\x1b[2K\x1b[999999999Cnombre\x1b]0;titulo\x07\x1b[31m<script>\x1b[0m\r\n";
        for l in to_lines(hostil) {
            assert!(!l.contains('\x1b') && !l.contains('\x07'));
            assert!(l.chars().count() <= MAX_COL);
        }
    }
}
