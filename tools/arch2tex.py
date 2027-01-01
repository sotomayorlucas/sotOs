#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Genera docs/architecture/sotos-arquitectura.tex a partir de docs/ARCHITECTURE.md.

El texto de la arquitectura tiene una sola fuente, el Markdown. Esto lo pasa a LaTeX con el estilo
del documento de arquitectura del sotOs anterior (portada, índice, tablas largas, cajas de nota) y
le agrega tres diagramas que no están en el Markdown: el sistema entero, el camino de un mensaje y
Z Server. Los dos dibujos de texto del original quedan tal cual, a escala de la página.

Entiende el Markdown que usa ese archivo y nada más: títulos `##`, párrafos, listas con y sin
número (anidadas por sangría), tablas con barras, bloques de código, negrita, cursiva, código en
línea y enlaces. Si aparece algo que no entiende, falla en vez de adivinar.

uso: arch2tex.py            escribe el .tex
     arch2tex.py --check    falla si el .tex escrito no es el que saldría ahora
Para el PDF:  cd docs/architecture && latexmk -pdf sotos-arquitectura.tex   (o dos pasadas de pdflatex)
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, 'docs', 'ARCHITECTURE.md')
OUT = os.path.join(ROOT, 'docs', 'architecture', 'sotos-arquitectura.tex')

ESCAPES = {'\\': r'\textbackslash{}', '&': r'\&', '%': r'\%', '$': r'\$', '#': r'\#', '_': r'\_', '{': r'\{', '}': r'\}',
           '~': r'\textasciitilde{}', '^': r'\textasciicircum{}', '<': r'\textless{}', '>': r'\textgreater{}', '|': r'\textbar{}',
           '→': r'\ensuremath{\rightarrow}', '…': r'\ldots{}', '≤': r'\ensuremath{\le}', '≥': r'\ensuremath{\ge}'}
ASCII_ART = {'▼': 'v', '▲': '^', '►': '>', '◄': '<'}


def escape(text):
    return ''.join(ESCAPES.get(ch, ch) for ch in text)


def breaks(escaped):
    """Dónde se puede cortar un nombre al final de un renglón: después de una barra, y después de un guion
    bajo solo si quedan por lo menos seis letras de cada lado dentro de ese tramo. Un nombre corto no se
    corta nunca: `z_core` partido en `z_` y `core` no se lee."""
    def segment(part):
        pieces = part.split('\\_')
        total = sum(len(x) for x in pieces) + len(pieces) - 1
        out, before = pieces[0], len(pieces[0])
        for piece in pieces[1:]:
            before += 1
            out += '\\_' + ('\\allowbreak{}' if before >= 6 and total - before >= 6 else '') + piece
            before += len(piece)
        return out
    return '/\\allowbreak{}'.join(segment(part) for part in escaped.split('/'))


def code(text):
    """Código en línea: se puede cortar donde dice breaks()."""
    # Un nombre largo en CamelCase (GetEnvironmentVariableA) se puede cortar antes de una mayúscula:
    # si no, tres seguidos en un renglón se salen del margen.
    text = re.sub(r'[A-Za-z0-9]{16,}', lambda m: re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '\x00', m.group(0)), text)
    out = breaks(escape(text)).replace('\x00', r'\allowbreak{}')
    return r'\cod{' + out + '}'


class Inline:
    """Negrita, cursiva, código y enlaces dentro de un párrafo."""

    def __init__(self):
        self.kept = []

    def keep(self, tex):
        self.kept.append(tex)
        return '\x00%d\x00' % (len(self.kept) - 1)

    def link(self, m):
        label, target = m.group(1), m.group(2)
        if target.startswith(('http://', 'https://')):
            return self.keep(r'\href{' + target.replace('%', r'\%').replace('#', r'\#') + '}{' + self.render(label) + '}')
        plain = label.strip('`')
        if re.fullmatch(r'[\w./\-]+', plain) and ('/' in plain or '.' in plain):
            return self.keep(r'\ruta{' + breaks(escape(plain)) + '}')
        return self.keep(self.render(label))

    def render(self, text):
        text = re.sub(r'\[([^\]]+)\]\(([^)\s]+)\)', self.link, text)
        text = re.sub(r'`([^`]+)`', lambda m: self.keep(code(m.group(1))), text)
        text = escape(text)
        text = re.sub(r'\*\*(.+?)\*\*', r'\\textbf{\1}', text)
        text = re.sub(r'(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])', r'\\emph{\1}', text)
        if '*' in text:
            raise SystemExit('arch2tex: quedó un asterisco sin entender en: ' + text[:160])
        while True:
            done = re.sub('\x00(\\d+)\x00', lambda m: self.kept[int(m.group(1))], text)
            if done == text:
                return done
            text = done


def inline(text):
    return Inline().render(text)


# ------------------------------------------------------------------ bloques ----

def blocks(lines):
    """Parte el Markdown en bloques: ('h', título), ('p', texto), ('list', ítems), ('table', filas), ('code', líneas)."""
    i, out = 0, []
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith('# '):
            i += 1                                  # el título del documento va en la portada
        elif line.startswith('## '):
            out.append(('h', line[3:].strip()))
            i += 1
        elif line.startswith('#'):
            raise SystemExit('arch2tex: título de un nivel que no se esperaba: ' + line)
        elif line.startswith('```'):
            j = i + 1
            while not lines[j].startswith('```'):
                j += 1
            out.append(('code', lines[i + 1:j]))
            i = j + 1
        elif line.startswith('|'):
            j = i
            while j < len(lines) and lines[j].startswith('|'):
                j += 1
            out.append(('table', lines[i:j]))
            i = j
        elif re.match(r'\s*([-*]|\d+\.)\s+', line):
            j = i
            while j < len(lines) and (lines[j].strip() == '' and j + 1 < len(lines) and re.match(r'\s+\S|\s*([-*]|\d+\.)\s+', lines[j + 1])
                                      or re.match(r'\s*([-*]|\d+\.)\s+', lines[j]) or (lines[j].strip() and lines[j].startswith(' '))):
                j += 1
            out.append(('list', lines[i:j]))
            i = j
        else:
            j = i
            while j < len(lines) and lines[j].strip() and not lines[j].startswith(('#', '```', '|')) and not re.match(r'\s*([-*]|\d+\.)\s+', lines[j]):
                j += 1
            out.append(('p', ' '.join(l.strip() for l in lines[i:j])))
            i = j
    return out


def list_tex(lines):
    """Una lista, con sus sublistas: la sangría de la marca dice el nivel."""
    items, i = [], 0                                # (sangría, con número, [párrafos])
    while i < len(lines):
        m = re.match(r'(\s*)([-*]|\d+\.)\s+(.*)', lines[i])
        if m:
            items.append([len(m.group(1)), m.group(2)[0].isdigit(), [m.group(3).strip()]])
        elif not lines[i].strip():
            items[-1][2].append('')
        else:
            if items[-1][2][-1] == '':
                items[-1][2][-1] = lines[i].strip()
                items[-1][2].insert(-1, '\x01')         # párrafo nuevo dentro del ítem
            else:
                items[-1][2][-1] += ' ' + lines[i].strip()
        i += 1
    out, stack = [], []
    for indent, numbered, parts in items:
        while stack and stack[-1][0] > indent:
            out.append(r'\end{%s}' % stack.pop()[1])
        if not stack or stack[-1][0] < indent:
            env = 'enumerate' if numbered else 'itemize'
            stack.append((indent, env))
            out.append(r'\begin{%s}' % env)
        text = [p for p in parts if p not in ('',)]
        body = '\n\n'.join(inline(p) for p in ' '.join(text).split(' \x01 ')) if '\x01' in text else inline(' '.join(text))
        out.append(r'\item ' + body)
    while stack:
        out.append(r'\end{%s}' % stack.pop()[1])
    return '\n'.join(out)


def table_tex(lines):
    rows = [[c.strip() for c in re.split(r'(?<!\\)\|', l.strip().strip('|'))] for l in lines]
    head, body = rows[0], rows[2:]
    n = len(head)
    if any(len(r) != n for r in body):
        raise SystemExit('arch2tex: tabla con filas de distinto ancho: ' + lines[0][:80])
    plain = lambda cell: re.sub(r'[`*]|\]\([^)]*\)|\[', '', cell)
    weight = [max(6.0, min(60.0, sum(len(plain(r[c])) for r in rows[0:1] + body) / (len(body) + 1.0)) ** 0.75) for c in range(n)]
    widest_word = [max(len(w) for r in rows[0:1] + body for w in plain(r[c]).split() or ['']) for c in range(n)]
    weight = [max(w, min(ww, 22) * 0.80) for w, ww in zip(weight, widest_word)]
    total = sum(weight)
    cols = ''.join(r'>{\RaggedRight\arraybackslash}p{\dimexpr %.3f\linewidth-2\tabcolsep\relax}' % (w / total) for w in weight)
    out = [r'{\footnotesize\setlength{\tabcolsep}{4pt}\renewcommand{\arraystretch}{1.25}', r'\begin{longtable}{@{}' + cols + '@{}}', r'\toprule']
    out.append(' & '.join(r'\textbf{' + inline(c) + '}' for c in head) + r' \\ \midrule \endhead')
    for r in body:
        out.append(' & '.join(inline(c) for c in r) + r' \\')
    out += [r'\bottomrule', r'\end{longtable}}']
    return '\n'.join(out)


def code_tex(lines, name, caption):
    """Un dibujo de texto del original: tal cual, achicado hasta el ancho de la página."""
    body = '\n'.join(''.join(ASCII_ART.get(ch, ch) for ch in l.rstrip()) for l in lines)
    return '\n'.join([r'\begin{SaveVerbatim}{%s}' % name, body, r'\end{SaveVerbatim}', r'\begin{figure}[H]\centering',
                      r'\resizebox{\linewidth}{!}{\BUseVerbatim{%s}}' % name, r'\caption{%s}' % caption, r'\end{figure}'])


def listing_tex(lines):
    """Un bloque de código que no es un dibujo (una sesión de sotsh, un comando): tal cual, en letra chica."""
    body = '\n'.join(''.join(ASCII_ART.get(ch, ch) for ch in l.rstrip()) for l in lines)
    return '\n'.join([r'\begin{Verbatim}[fontsize=\footnotesize,frame=leftline,framesep=3mm,rulecolor=\color{gris}]', body, r'\end{Verbatim}'])


def is_drawing(lines):
    """Un dibujo de texto tiene líneas de caja o flechas; lo demás es un listado."""
    return any(ch in '─│┌┐└┘├┤┬┴┼►▼▲◄' for l in lines for ch in l)


# ------------------------------------------------------------------ lo que agrega el PDF ----

PREAMBLE = r'''% sotOs 1.5 "Clementina" · arquitectura del sistema, con diagramas.
% GENERADO por tools/arch2tex.py desde docs/ARCHITECTURE.md: no se edita a mano. Para cambiar el texto se
% cambia el Markdown y se vuelve a generar; los tres diagramas y la portada están en el generador.
% Compilar:  cd docs/architecture && latexmk -pdf sotos-arquitectura.tex   (o dos pasadas de pdflatex)
\documentclass[11pt,a4paper]{article}
\usepackage[T1]{fontenc}
% Para quien copia texto del PDF o lo pasa por un extractor: que cada glifo diga qué carácter es (el guion
% bajo de la letra de máquina, las comillas angulares), y no lo tenga que adivinar.
\input{glyphtounicode}\pdfgentounicode=1
\usepackage[utf8]{inputenc}
\usepackage[spanish,es-noquoting,es-tabla,es-noshorthands]{babel}
\usepackage{lmodern}
\usepackage{microtype}
\usepackage[a4paper,margin=2.3cm,headheight=14pt]{geometry}
\usepackage{xcolor}
\usepackage{graphicx}
\usepackage{booktabs,tabularx,array,longtable,ragged2e}
\usepackage{enumitem}
\usepackage{caption}
\usepackage{float}
\usepackage{fancyhdr}
\usepackage{titlesec}
\usepackage{fancyvrb}
\usepackage{pmboxdraw}
\usepackage{tikz}
\usetikzlibrary{arrows.meta,positioning,fit,calc,backgrounds,babel}
\usepackage[colorlinks=true,linkcolor=acento,urlcolor=acento,citecolor=acento]{hyperref}

% ---- paleta: un acento, grises, y dos colores con significado fijo en todo el documento
\definecolor{acento}{HTML}{1F4E79}      % estructura, la frontera
\definecolor{tinta}{HTML}{1B1F24}
\definecolor{gris}{HTML}{6B7280}
\definecolor{fondo}{HTML}{F3F5F8}
\definecolor{borde}{HTML}{9AA5B1}
\definecolor{verdad}{HTML}{1E6B4F}      % lo que es del operador
\definecolor{fverdad}{HTML}{E4F2EC}
\definecolor{engano}{HTML}{A34A1B}      % lo que no es de confianza: la red, un slot, un invitado
\definecolor{fengano}{HTML}{FAECE3}
\definecolor{fkernel}{HTML}{DCE7F3}
\definecolor{faviso}{HTML}{FFF6DB}

\color{tinta}
\setlength{\parskip}{0.45em}
\setlength{\parindent}{0pt}
\setlist{itemsep=0.15em,topsep=0.3em,leftmargin=1.4em}
\captionsetup{font=small,labelfont={bf,color=acento},skip=6pt}
\titleformat{\section}{\Large\bfseries\color{acento}}{\thesection}{0.7em}{}
\titleformat{\subsection}{\large\bfseries\color{tinta}}{\thesubsection}{0.6em}{}
\pagestyle{fancy}\fancyhf{}
\fancyhead[L]{\small\color{gris}sotOs 1.5 · arquitectura}
\fancyhead[R]{\small\color{gris}\nouppercase{\leftmark}}
\fancyfoot[C]{\small\color{gris}\thepage}
\renewcommand{\headrulewidth}{0.3pt}
\emergencystretch=2.5em

\newcommand{\cod}[1]{\texttt{\small #1}}
\newcommand{\ruta}[1]{\texttt{\small\color{acento}#1}}
\newcommand{\fuente}[1]{{\small\color{gris}#1}\par}

% ---- estilos de diagrama
\tikzset{
  >={Stealth[length=2.2mm]},
  caja/.style={draw=borde,fill=fondo,rounded corners=2pt,align=center,font=\small,inner sep=5pt,minimum height=8mm},
  kern/.style={caja,draw=acento,fill=fkernel},
  op/.style={caja,draw=verdad,fill=fverdad},
  inv/.style={caja,draw=engano,fill=fengano},
  rot/.style={font=\scriptsize\color{gris},align=center},
  et/.style={rot,fill=white,inner sep=1.5pt},
  fl/.style={->,draw=tinta,line width=0.5pt},
  fld/.style={->,draw=gris,dashed,line width=0.5pt},
  grupo/.style={draw=borde,dashed,rounded corners=3pt,inner sep=7pt},
}

\begin{document}
'''

TITLE = r'''\begin{titlepage}
\vspace*{3cm}
{\color{acento}\rule{\linewidth}{1.2pt}}\\[0.6cm]
{\Huge\bfseries sotOs 1.5 «Clementina»}\\[0.25cm]
{\LARGE Arquitectura del sistema}\\[0.5cm]
{\large\color{gris}seL4 sin modificar · Microkit · una frontera que entiende el protocolo de lo que confina}\\[0.6cm]
{\color{acento}\rule{\linewidth}{1.2pt}}

\vfill
\begin{tabular}{@{}lp{11.6cm}@{}}
\textbf{Corte del árbol} & @DATE@ · el sistema en el commit \cod{@COMMIT@} \\
\textbf{Plataforma} & QEMU \cod{virt}, en AArch64 y en RISC-V de 64 bits (\cod{rv64gc}) \\
\textbf{Lenguaje} & C11 sin biblioteca (los PDs), Rust \cod{no\_std} (sotDB), Python (pruebas y herramientas) \\
\textbf{Alcance} & lo que el código hace hoy; la sección 6 dice qué está verificado y qué no \\
\textbf{Fuente} & generado desde \ruta{docs/ARCHITECTURE.md}, que es donde se corrige \\
\end{tabular}

\vspace{1.2cm}
{\small\color{gris}Un comentario del sistema para leerlo con el código al lado: cada sección dice qué archivo abrir.
Donde el documento afirma que algo está verificado dice con qué herramienta y con qué cotas; donde no se probó, lo dice.
@FIGURES@}
\end{titlepage}

\tableofcontents
\newpage
'''

FIG_SYSTEM = r'''\begin{figure}[H]\centering
\resizebox{\ifdim\width>\linewidth\linewidth\else\width\fi}{!}{%
\begin{tikzpicture}[node distance=5mm and 7mm]
  % la red: no confiable
  \node[inv] (qnet) {QEMU\\virtio-net};
  \node[inv,right=of qnet] (pipe) {\cod{virtio\_net\_drv}\\\cod{net\_virt\_rx/tx}, \cod{net\_copy}};
  \node[inv,right=of pipe] (stack) {\cod{net\_stack}\\lwIP · reloj};
  \begin{scope}[on background layer]\node[grupo,draw=engano,fit=(qnet)(pipe)(stack),label={[rot,text=engano]above:no confiable}] (red) {};\end{scope}
  % la frontera
  \node[kern,below=16mm of stack,minimum width=44mm,minimum height=17mm] (gate) {\textbf{\cod{mercury\_gate}}\\delimita · contrato · atenúa\\una fila por slot};
  % los slots
  \node[caja,right=17mm of gate,yshift=27mm,minimum width=52mm] (s0) {slot 0 · \cod{lucas\_slot\_0} $\supset$ \cod{sotbox\_0}\\Modbus/TCP \cod{:502}};
  \node[caja,below=2mm of s0,minimum width=52mm] (s1) {slot 1 · \cod{sothyper\_vmm\_0} $\supset$ VM\\un Linux entero \cod{:5020}};
  \node[caja,below=2mm of s1,minimum width=52mm] (s2) {slot 2 · \cod{lucas\_slot\_2} $\supset$ \cod{sotbox\_2}\\DNP3 \cod{:20000}};
  \node[caja,below=2mm of s2,minimum width=52mm] (s3) {slot 3 · \cod{lucas\_slot\_3} $\supset$ \cod{sotbox\_3}\\RESP \cod{:6379}};
  \node[caja,below=2mm of s3,minimum width=52mm] (s4) {slot 4 · \cod{dave\_slot\_4} $\supset$ \cod{sotbox\_4}\\un \cod{.exe} de Windows \cod{:5030}};
  \node[caja,below=2mm of s4,minimum width=52mm] (s5) {slot 5 · \cod{lucas\_slot\_5} $\supset$ \cod{sotbox\_5}\\HTTP/1.1 \cod{:8080}};
  \node[caja,below=2mm of s5,minimum width=52mm] (s6) {slot 6 · \cod{dave\_slot\_6} $\supset$ \cod{sotbox\_6}\\\cod{httpd.exe}: HTTP/1.1 \cod{:8081}};
  \begin{scope}[on background layer]\node[grupo,fit=(s0)(s6),label={[rot]above:slots: ninguno ve a otro}] (slots) {};\end{scope}
  % auditoría y evidencia
  \node[caja,left=14mm of gate,yshift=6mm,minimum width=40mm] (shadow) {\cod{mercury\_shadow}\\gemelos de los slots 0, 2, 3 y 6};
  \node[caja,below=4mm of shadow,minimum width=40mm] (fs) {\cod{sotfs} · sotDB\\$\rightarrow$ \cod{virtio\_blk\_drv}};
  \node[caja,left=9mm of fs,minimum width=34mm] (trace) {\cod{sot\_trace}\\solo lee eventos};
  \node[op,left=9mm of shadow,minimum width=34mm] (web) {\cod{sot\_web} · panel web\\lee estado; pide, no hace};
  % el operador
  \node[op,below=16mm of gate,minimum width=30mm] (orch) {\cod{sotsh\_orch}\\consola de control};
  \node[op,left=of orch] (term) {\cod{sotos\_term}};
  \node[op,left=of term] (mui) {\cod{mercury\_ui}\\\cod{sot\_launcher}};
  \node[kern,below=9mm of term,minimum width=62mm] (zc) {\textbf{Z Server}: \cod{z\_core} $\supset$ \cod{z\_wm}, y \cod{z\_tick}\\compone, valida y entrega la entrada};
  \node[caja,below=6mm of zc] (hw) {\cod{virtio\_gpu\_drv} · \cod{virtio\_input\_drv}: pantalla, teclado y puntero};
  \begin{scope}[on background layer]\node[grupo,draw=verdad,fit=(mui)(term)(orch),label={[rot,text=verdad]above left:operador}] (oper) {};\end{scope}
  % flechas
  \draw[fl] (qnet) -- (pipe); \draw[fl] (pipe) -- (stack);
  \draw[fl,<->] (stack) -- node[et,right]{bytes TCP} (gate);
  \draw[fl,<->] (gate.east) -- node[et,above]{cápsulas} (slots.west);
  \draw[fl] (gate.west|-shadow) -- node[et,above]{tap} (shadow.east);
  \draw[fl] (gate.west|-fs) -- node[et,below]{evidencia} (fs.east);
  \draw[fl] (trace) -- node[et,below]{registros} (fs);
  \draw[fl] (orch) -- node[et,right]{control} (gate);
  \draw[fl,<->] (term) -- (orch);
  \draw[fl] (term) -- node[et,right]{ventanas} (zc);
  \draw[fl] (mui.south) |- ([yshift=2mm]zc.west);
  \draw[fl,<->] (zc) -- (hw);
  \draw[fl,<->] ([xshift=-9mm]stack.south) -- ++(0,-9mm) -| node[et,pos=0.25,below]{HTTP \cod{:9090}, cupo aparte} (web.north);
  \draw[fl] (web.west) -- ++(-5mm,0) |- node[et,pos=0.75,above]{1 de 5 acciones} (oper.west);
  \draw[fld] (slots.west|-zc.east) -- node[et,above]{ventanas de los slots 0, 1 y 2} (zc.east);
\end{tikzpicture}}
\caption{El sistema en v1.5 (AArch64). Cada caja es un \emph{protection domain} de Microkit, o un grupo de ellos; $\supset$ señala
a un hijo que solo conoce a su padre. Las flechas son canales y memoria compartida del plano del sistema: no hay otros caminos.
\cod{sot\_trace} lee, en solo lectura, las páginas de eventos de \cod{mercury\_gate}, \cod{mercury\_shadow}, \cod{z\_core} y
\cod{sotsh\_orch} (no se dibujan: no son canales), y no tiene canal hacia ninguno. Desde v1.5 la red llega también a \cod{sot\_web}, que no alcanza a ningún slot ni a la frontera: le pide a \cod{sotsh\_orch}. En RISC-V faltan los slots 1, 4 y 6.}
\end{figure}
'''

FIG_PATH = r'''\begin{figure}[H]\centering
\resizebox{\ifdim\width>\linewidth\linewidth\else\width\fi}{!}{%
\begin{tikzpicture}[node distance=4mm and 5mm]
  \node[inv] (net) {la red};
  \node[inv,right=of net] (stack) {\cod{net\_stack}\\TCP};
  \node[kern,right=of stack] (cut) {1 · delimita\\el mensaje};
  \node[kern,right=of cut] (con) {2 · contrato\\de entrada};
  \node[kern,right=of con] (att) {3 · atenuación\\del slot};
  \node[kern,right=of att] (seal) {4 · sella\\la cápsula};
  \node[caja,below=12mm of seal] (slot) {5 · el slot abre\\la cápsula};
  \node[caja,left=of slot] (prog) {6 · el programa\\de adentro};
  \node[kern,left=of prog] (out) {7 · contrato\\de salida};
  \node[inv,left=of out] (back) {vuelve\\a la red};
  \node[caja,above=9mm of con] (twin) {Shadow Twin: el mismo\\mensaje, a un gemelo};
  \node[caja,above=9mm of seal] (ev) {evidencia\\en \cod{sotfs}};
  \begin{scope}[on background layer]\node[grupo,draw=acento,fit=(cut)(con)(att)(seal),label={[rot,text=acento]below:\cod{mercury\_gate}}] {};\end{scope}
  \draw[fl] (net) -- (stack); \draw[fl] (stack) -- (cut); \draw[fl] (cut) -- (con); \draw[fl] (con) -- (att); \draw[fl] (att) -- (seal);
  \draw[fl] (seal) -- (slot); \draw[fl] (slot) -- (prog); \draw[fl] (prog) -- (out); \draw[fl] (out) -- (back);
  \draw[fld] (con) -- node[et,right]{tap} (twin);
  \draw[fld] (seal) -- (ev);
  \node[rot,below=2mm of out] {lo que no cumple no sale};
\end{tikzpicture}}
\caption{El camino de un mensaje, que es el que recorre esta sección. En los pasos 2 y 3 un mensaje puede quedar afuera:
en \emph{hardening} la conexión se corta (o se contesta que la función no está permitida); en \emph{deception} contesta el gate, con un señuelo.}
\end{figure}
'''

FIG_Z = r'''\begin{figure}[H]\centering
\resizebox{\ifdim\width>\linewidth\linewidth\else\width\fi}{!}{%
\begin{tikzpicture}[node distance=5mm and 9mm]
  \node[kern,minimum width=50mm,minimum height=20mm] (zc) {\textbf{\cod{z\_core}} · el mecanismo\\compone · valida cada superficie\\entrega teclado y puntero};
  \node[caja,right=22mm of zc,minimum width=38mm,minimum height=20mm] (wm) {\textbf{\cod{z\_wm}} · la política\\dónde va cada ventana\\no ve píxeles ni teclas};
  \node[caja,above=10mm of wm] (tick) {\cod{z\_tick}: el tic del watchdog};
  \node[op,left=34mm of zc,yshift=9mm] (opc) {clientes del operador\\\cod{sotos\_term}, \cod{mercury\_ui}, lanzador};
  \node[inv,left=34mm of zc,yshift=-9mm] (sbc) {clientes de un sotBox\\slots LucAs y el VMM del slot 1};
  \node[caja,below=11mm of zc] (drv) {\cod{virtio\_gpu\_drv} · \cod{virtio\_input\_drv}};
  \draw[fl] ([yshift=3mm]zc.east) -- node[et,above]{eventos (anillo)} ([yshift=3mm]wm.west);
  \draw[fl] ([yshift=-3mm]wm.west) -- node[et,below]{escena (página)} ([yshift=-3mm]zc.east);
  \draw[fld] (tick) -| node[et,pos=0.25,above]{cada 100 ms} (zc.north);
  \draw[fl] (opc.east) -- node[et,above,pos=0.55]{píxeles y descripción} ([yshift=5mm]zc.west);
  \draw[fl] (sbc.east) -- ([yshift=-5mm]zc.west);
  \draw[fl,<->] (zc) -- (drv);
  \node[rot,below=2mm of wm] {hijo de \cod{z\_core}: si falla o se cuelga,\\\cod{z\_core} lo reinicia y sigue componiendo};
\end{tikzpicture}}
\caption{Z Server. \cod{z\_core} y \cod{z\_wm} no se llaman nunca: se dejan mensajes en memoria compartida de un solo escritor.
El dominio de confianza de una ventana sale del canal por el que entró su cliente, no de lo que el cliente o \cod{z\_wm} digan.}
\end{figure}
'''

CAPTION_GRAPH = ('El dibujo de texto del original: el sistema como era en v0.4, que es el que comentan los párrafos que siguen. '
                 'La figura anterior muestra lo que se agregó después.')
CAPTION_DISK = 'Las dos zonas del disco, y quién escribe cada una.'
CAPTION_TRACE = 'sotTrace: cada fuente escribe su página; \\cod{sot\\_trace} las lee y arma un registro solo, que guarda \\cod{sotfs}.'
CAPTION_HTTP = 'Las dos etapas del veredicto de HTTP: la escrita a mano arma un registro, y el contrato generado decide sobre él.'
# Los dibujos de texto del Markdown, en el orden en que aparecen.
CAPTION_WEB = (r'sotWeb: el que lee la red no tiene autoridad, y el que tiene autoridad no lee la red. Entre \cod{sot\_web} y '
               r'\cod{sotsh\_orch} viajan doce bytes con un número de acción; la orden la arma la consola.')
DRAWINGS = (CAPTION_GRAPH, CAPTION_DISK, CAPTION_TRACE, CAPTION_HTTP, CAPTION_WEB)


def figures_note(tex):
    """La frase de la portada sobre las figuras, contada sobre el documento que salió: cuáles son diagramas
    hechos para el PDF y cuántas son los dibujos de texto del Markdown."""
    figures = re.findall(r'\\begin\{figure\}.*?\\end\{figure\}', tex, re.S)
    drawn = [str(n) for n, f in enumerate(figures, 1) if 'tikzpicture' in f]
    words = ('cero', 'una', 'dos', 'tres', 'cuatro', 'cinco', 'seis', 'siete', 'ocho', 'nueve')
    rest = len(figures) - len(drawn)
    return ('Las figuras %s y %s son diagramas hechos para esta versión en PDF; las otras %s son los dibujos de texto del original.'
            % (', '.join(drawn[:-1]), drawn[-1], words[rest] if rest < len(words) else rest))


def git(*args):
    return subprocess.run(['git', '-C', ROOT] + list(args), capture_output=True, text=True).stdout.strip()


def cut():
    """El commit y la fecha del Markdown del que sale el documento."""
    return git('log', '-1', '--format=%h', '--abbrev=8', '--', 'docs/ARCHITECTURE.md'), git('log', '-1', '--format=%ad', '--date=short', '--', 'docs/ARCHITECTURE.md')


def generate():
    with open(SOURCE, encoding='utf-8') as f:
        lines = f.read().split('\n')
    commit, date = cut()
    out = [PREAMBLE, TITLE.replace('@COMMIT@', commit).replace('@DATE@', date)]
    codes = 0
    section = ''
    first_in_section = False
    for kind, data in blocks(lines):
        if kind == 'h':
            section = re.sub(r'^\d+\.\s*', '', data)
            out.append('\n% ' + '=' * 90 + '\n\\section{%s}' % inline(section))
            first_in_section = True
        elif kind == 'p':
            numbered = re.match(r'\*\*(\d+\.\d+) (.+?)\*\*\s*(.*)', data)
            adds = re.match(r'\*\*(Lo que agrega v[\d.]+, y sus límites)\.\*\*\s*(.*)', data)
            if numbered:
                if numbered.group(1) == '3.1':
                    out.append(FIG_PATH)
                title, rest = numbered.group(2).rstrip('.'), numbered.group(3)
                out.append('\\subsection{%s}' % inline(title))
                source = re.match(r'\((.+?)\)\.\s*(.*)', rest)
                if source and len(source.group(1)) < 260:
                    out.append('\\fuente{%s}' % inline(source.group(1)))
                    rest = source.group(2)
                rest = rest.lstrip('. ')
                if rest:
                    out.append(inline(rest) + '\n')
                if numbered.group(1) == '3.15':
                    out.append(FIG_Z)
            elif adds:
                out.append('\\subsection{%s}' % inline(adds.group(1)))
                out.append(inline(adds.group(2)) + '\n')
            else:
                out.append(inline(data) + '\n')
                if first_in_section and section.startswith('El sistema como grafo'):
                    out.append(FIG_SYSTEM)
            first_in_section = False
        elif kind == 'list':
            out.append(list_tex(data) + '\n')
        elif kind == 'table':
            out.append(table_tex(data) + '\n')
        elif kind == 'code' and is_drawing(data):
            codes += 1
            if codes > len(DRAWINGS):
                raise SystemExit('arch2tex: hay un dibujo de texto nuevo en el Markdown y no tiene pie: agregarlo a DRAWINGS')
            out.append(code_tex(data, 'dibujo%s' % 'abcdefgh'[codes - 1], DRAWINGS[codes - 1]) + '\n')
        elif kind == 'code':
            out.append(listing_tex(data) + '\n')
    if codes != len(DRAWINGS):
        raise SystemExit('arch2tex: se esperaban %d dibujos de texto y hay %d' % (len(DRAWINGS), codes))
    out.append('\\end{document}\n')
    return '\n'.join(out).replace('@FIGURES@', figures_note('\n'.join(out)))


def main():
    tex = generate()
    if len(sys.argv) > 1 and sys.argv[1] == '--check':
        with open(OUT, encoding='utf-8') as f:
            if f.read() != tex:
                print('FALLA: docs/architecture/sotos-arquitectura.tex no es el que sale hoy de docs/ARCHITECTURE.md: correr tools/arch2tex.py')
                return 1
        print('arch2tex: el .tex esta al dia con docs/ARCHITECTURE.md')
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w', encoding='utf-8') as f:
        f.write(tex)
    print('arch2tex: %s (%d lineas)' % (os.path.relpath(OUT, ROOT), tex.count('\n')))
    return 0


if __name__ == '__main__':
    sys.exit(main())
