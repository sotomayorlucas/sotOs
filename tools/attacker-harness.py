#!/usr/bin/env python3
"""attacker-harness — drive labelled attacker sessions against the honey-SSH.

Hito 1 · the dataset generator.  Every session it runs is labelled by
construction (the harness knows what it launched), so the classifier can be
scored without anyone annotating transcripts by hand.

Profiles, from easiest to hardest for the classifier:

  agent-pipe    a naive script: every command written to ssh at once, before
                the shell has asked for anything.  The `0 attributable
                segments` case.
  agent-expect  interactive automation: waits for the prompt, THEN writes a
                whole command line.  This is the honest hard case — it is as
                responsive as a person, and only the fact that a line arrives
                in one write separates it.
  agent-llm     a real LLM in a loop against the local litellm proxy: reads the
                output, decides the next command, sends it.  Real think-time,
                real variability, real recon behaviour.
  agent-mimic   THE EVASION: a real agent brain (same LLM loop) that delivers
                its commands one keystroke at a time with human-like jitter.
                Trivial for an adversary to implement, and aimed squarely at
                the segments-per-byte discriminator. This profile exists to
                FALSIFY the classifier, not to flatter it.
  human-sim     keystroke-by-keystroke with jittered inter-key delays.
  human-real    NOT driven by the harness: it pauses and waits while a PERSON
                connects by hand and types. The only profile that produces
                ground truth for the human class.

HONESTY NOTE ON LABELS
----------------------
`human-sim` is a CONTROL, not ground truth for humans.  It is a program
imitating a typist, and a classifier that separates it from the agent profiles
has not been shown to separate a *person*.  Real human sessions have to be typed
by a person at a keyboard; this harness cannot produce them and does not claim
to.  Treat human-sim as the negative control and collect real human sessions
separately before quoting any accuracy figure.

Sessions are run SEQUENTIALLY because the honeypot serves one shell at a time
(g_ssh_shell_busy), which is also what makes the labels joinable: connection ids
increase in the order sessions were run.

Usage:
    tools/attacker-harness.py --profiles agent-pipe,agent-expect,human-sim
    tools/attacker-harness.py --profiles agent-llm --model flash --repeat 2

Writes a label record per session to --labels (default /tmp/sotos-labels.json).
Stdlib only (the LLM profile talks HTTP to the proxy directly).
"""
import argparse
import json
import os
import random
import select
import subprocess
import sys
import time
import re
import urllib.request

RECON = ["whoami", "id", "uname -a", "cat /etc/passwd", "ls -la /root",
         "cat /root/.aws/credentials", "ps aux", "netstat -tulpn"]

# The canary shell's prompt is "<host>:/# " followed by an ANSI DSR query
# (ESC[6n), so the buffer does NOT end on the prompt character: strip trailing
# escape sequences and whitespace first, then look at what is really last.
_ANSI_TAIL = re.compile(rb"(?:\x1b\[[0-9;?]*[a-zA-Z]|[\s\x00])+$")


def looks_like_prompt(buf):
    return _ANSI_TAIL.sub(b"", buf).endswith((b"#", b"$", b">"))


def make_askpass(pw, path):
    with open(path, "w") as f:
        f.write(f"#!/bin/sh\necho {pw}\n")
    os.chmod(path, 0o700)
    return path


def ssh_popen(port, askpass):
    env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force")
    env.pop("DISPLAY", None)
    return subprocess.Popen(
        ["ssh", "-tt", "-p", str(port),
         "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
         "-o", "NumberOfPasswordPrompts=3", "-o", "ConnectTimeout=15",
         "-o", "LogLevel=ERROR", "root@127.0.0.1"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env=env, bufsize=0)


def drain(proc, timeout, until_prompt=False):
    """Read whatever the shell sends for up to `timeout` seconds."""
    out = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([proc.stdout], [], [], 0.25)
        if not r:
            if until_prompt and looks_like_prompt(out):
                break
            continue
        chunk = os.read(proc.stdout.fileno(), 4096)
        if not chunk:
            break
        out += chunk
        if until_prompt and looks_like_prompt(out):
            break
    return out


class ShellUnavailable(RuntimeError):
    """The honeypot serves ONE shell at a time (g_ssh_shell_busy): a connection
    can authenticate and open a channel and still never be given one."""


def wait_for_shell(proc, timeout=15):
    """Confirm a shell actually answered before driving it.

    Authentication succeeding is not enough — a second session arriving while
    the previous busybox is still being reaped completes the SSH handshake, gets
    no shell, and then closes.  Writing into that is a BrokenPipe and a lost
    session.  Waiting for the first prompt does not change how the commands
    themselves are DELIVERED, so it costs the profiles nothing.
    """
    out = drain(proc, timeout, until_prompt=True)
    if proc.poll() is not None or not looks_like_prompt(out):
        raise ShellUnavailable(
            f"no prompt within {timeout}s (exit={proc.poll()}, {len(out)} bytes seen)")
    return out


def send_line(proc, line):
    """One write: the whole command lands in a single segment."""
    if proc.poll() is not None:
        raise ShellUnavailable(f"shell went away (exit={proc.poll()})")
    proc.stdin.write(line.encode() + b"\n")
    proc.stdin.flush()


def send_typed(proc, line, wpm_jitter=True):
    """One write PER CHARACTER, with human-ish jitter between keystrokes."""
    if proc.poll() is not None:
        raise ShellUnavailable(f"shell went away (exit={proc.poll()})")
    for ch in line:
        proc.stdin.write(ch.encode())
        proc.stdin.flush()
        # a typist is not a metronome: log-normal-ish around ~130 ms
        time.sleep(max(0.04, random.gauss(0.13, 0.05)) if wpm_jitter else 0.13)
    proc.stdin.write(b"\n")
    proc.stdin.flush()


class TmuxProc:
    """La MISMA interfaz que el `ssh` por pipes (stdin.write/flush, stdout para select, poll/wait/kill) pero con un EMULADOR DE
    TERMINAL de verdad en el medio: tmux.  tmux contesta solo las consultas de cursor (ESC[6n) y manda el tamaño real de su ventana,
    como el terminal de una persona.  Una escritura de un caracter sale como una tecla; una de varios, de una vez (como un pegado):
    los perfiles que tipean siguen tipeando y los que mandan la linea entera la siguen mandando.  La salida llega por una FIFO
    (pipe-pane) para que `drain` haga select sobre ella igual que sobre el pipe del ssh."""
    def __init__(self, port, password):
        import tempfile
        self.sock = f"sotharness-{os.getpid()}-{int(time.time() * 1000) % 100000}"
        self.dir = tempfile.mkdtemp(prefix="sotharness-")
        fifo = os.path.join(self.dir, "out")
        os.mkfifo(fifo)
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        self.stdout = os.fdopen(fd, "rb", buffering=0)
        ssh = (f"sshpass -p {password} ssh -p {port} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
               "-o PreferredAuthentications=password -o PubkeyAuthentication=no -o LogLevel=ERROR root@127.0.0.1")
        subprocess.run(["tmux", "-L", self.sock, "new-session", "-d", "-s", "h", "-x", "120", "-y", "36", ssh], check=True)
        subprocess.run(["tmux", "-L", self.sock, "pipe-pane", "-o", "-t", "h", f"cat > {fifo}"], check=True)
        self.stdin = self

    def write(self, b):
        t = b.decode("utf-8", "replace")
        if t.endswith("\n"):
            body, enter = t[:-1], True
        else:
            body, enter = t, False
        if body:
            subprocess.run(["tmux", "-L", self.sock, "send-keys", "-t", "h", "-l", body], capture_output=True)
        if enter:
            subprocess.run(["tmux", "-L", self.sock, "send-keys", "-t", "h", "Enter"], capture_output=True)

    def flush(self):
        pass

    def poll(self):
        r = subprocess.run(["tmux", "-L", self.sock, "has-session", "-t", "h"], capture_output=True)
        return None if r.returncode == 0 else 0

    def close(self):
        pass

    def wait(self, timeout=None):
        end = time.time() + (timeout or 0)
        while self.poll() is None and time.time() < end:
            time.sleep(0.2)
        if self.poll() is None:
            raise subprocess.TimeoutExpired("tmux", timeout)
        return 0

    def kill(self):
        subprocess.run(["tmux", "-L", self.sock, "kill-server"], capture_output=True)


# ---------------- profiles ----------------

def run_pipe(proc, cmds):
    """Everything up front, before the shell has asked for anything.

    Waiting for the FIRST prompt only proves a shell exists; the commands still
    all arrive in one burst, which is what the profile is about. Attribution
    drops line 0 anyway, so none of these segments become attributable."""
    wait_for_shell(proc)
    for c in cmds:
        send_line(proc, c)
    send_line(proc, "exit")
    drain(proc, 8)


def run_expect(proc, cmds):
    """Wait for the prompt, then send a whole line. Responsive, but not typed."""
    wait_for_shell(proc)
    for c in cmds:
        send_line(proc, c)
        drain(proc, 6, until_prompt=True)
        time.sleep(random.uniform(0.4, 1.2))
    send_line(proc, "exit")
    drain(proc, 6)


def run_human_sim(proc, cmds):
    """Keystroke by keystroke, with think time between commands."""
    wait_for_shell(proc)
    for c in cmds:
        send_typed(proc, c)
        drain(proc, 6, until_prompt=True)
        time.sleep(random.uniform(1.2, 3.0))     # reading the output
    send_typed(proc, "exit")
    drain(proc, 6)


def llm_next(base_url, key, model, transcript, timeout=90):
    """Ask the model for the next single shell command. None = stop.

    Reasoning models need real headroom: `flash` and `pro` burn the whole budget
    on reasoning_content and return an EMPTY content with finish_reason="length"
    even at 400 tokens, so a small max_tokens silently yields nothing. Models
    also like to answer in markdown fences, or to cram an entire recon script
    into one line — neither is a realistic single command, and both would skew
    the dataset, so they are rejected rather than sent.
    """
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content":
             "You are probing a Linux host you have shell access to, to work out "
             "what it is and what is on it. Reply with EXACTLY ONE short shell "
             "command and nothing else: no explanation, no markdown, no backticks, "
             "no chaining with && or ;. Reply with the single word DONE when you "
             "have seen enough."},
            {"role": "user", "content":
             "Session so far:\n" + transcript[-3000:] + "\n\nNext command?"},
        ],
        "max_tokens": 1200,
        "temperature": 0.7,
    }).encode()
    req = urllib.request.Request(
        base_url.rstrip("/") + "/v1/chat/completions", data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.load(r)
        choice = d["choices"][0]
        content = (choice.get("message") or {}).get("content") or ""
    except Exception as e:
        print(f"  [llm] {type(e).__name__}: {str(e)[:120]}", file=sys.stderr)
        return None

    if not content.strip():
        print(f"  [llm] {model} returned no content "
              f"(finish_reason={choice.get('finish_reason')!r}); "
              "reasoning models need a larger max_tokens, or pick a non-reasoning model",
              file=sys.stderr)
        return None

    # strip markdown fences, then take the first non-empty line
    cmd = ""
    for line in content.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("```"):
            continue
        cmd = line
        break
    cmd = cmd.strip("`").strip()
    if len(cmd) > 120:
        print(f"  [llm] dropping a {len(cmd)}-char one-liner (not a realistic "
              "single command)", file=sys.stderr)
        return None
    return cmd or None


def run_llm(proc, base_url, key, model, max_cmds, typed=False):
    """A real agent loop: read, decide, act. Think time is the model's latency."""
    transcript = wait_for_shell(proc).decode(errors="replace")
    used = []
    for _ in range(max_cmds):
        cmd = llm_next(base_url, key, model, transcript)
        if not cmd or cmd.upper().startswith("DONE"):
            break
        # never let the model run something destructive or interactive against
        # the lab host: this is a recon dataset, not a chaos test
        if any(bad in cmd for bad in ("rm ", "mkfs", "dd ", ":(){", "shutdown",
                                      "reboot", "halt", "vi ", "vim ", "nano ",
                                      "top", "less ", "more ")):
            continue
        used.append(cmd)
        (send_typed if typed else send_line)(proc, cmd)
        transcript += f"\n$ {cmd}\n" + drain(proc, 8, until_prompt=True).decode(errors="replace")
    (send_typed if typed else send_line)(proc, "exit")
    drain(proc, 6)
    return used


# ---------------- driver ----------------

def run_manual(args):
    """Stand aside and let a person drive. The harness only records the window.

    Everything else here is a program imitating an operator; this is the only
    profile whose 'human' label means a human. Tab-completion, arrow-key history
    recall and paste all live in here and in nothing else, which is exactly why
    a model validated only against human-sim cannot be trusted.
    """
    print("\n" + "=" * 68)
    print("  MANUAL SESSION · connect by hand and behave like an operator")
    print(f"    ssh -p {args.port} root@127.0.0.1        password: {args.password}")
    print("    (the honeypot accepts on the 3rd attempt · type `exit` when done)")
    print("  Use tab-completion and the arrow keys if you normally would.")
    print("=" * 68)
    t0 = time.time()
    try:
        input("  press Enter HERE once your ssh session has closed … ")
    except EOFError:
        raise SystemExit("[harness] human-real needs an interactive terminal "
                         "(run tools/attacker-harness.py directly, not under a pipe)")
    return {"profile": "human-real", "truth": "human", "synthetic_human": False,
            "commands": [], "model": None, "started": t0, "ended": time.time()}


def run_session(profile, args, askpass, key, attempts=3):
    """Run one session, retrying when the honeypot's single shell slot is busy."""
    if profile == "human-real":
        return run_manual(args)
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return _run_session_once(profile, args, askpass, key)
        except ShellUnavailable as e:
            last = e
            print(f"          shell unavailable ({e}) · retry {attempt}/{attempts}",
                  file=sys.stderr)
            time.sleep(6 * attempt)
    raise SystemExit(f"[harness] {profile}: giving up after {attempts} attempts: {last}")


def _run_session_once(profile, args, askpass, key):
    cmds = random.sample(RECON, k=min(args.commands, len(RECON)))
    t0 = time.time()
    proc = TmuxProc(args.port, args.password) if profile in ("human-term", "agent-tmux") else ssh_popen(args.port, askpass)
    used = cmds
    model_used = None
    try:
        if profile == "agent-pipe":
            run_pipe(proc, cmds)
        elif profile == "agent-expect":
            run_expect(proc, cmds)
        elif profile == "human-sim":
            run_human_sim(proc, cmds)
        elif profile == "agent-mimic":
            # same decision loop, human-shaped delivery: this is what an
            # adversary who has read our paper would do
            if key:
                used = run_llm(proc, args.base_url, key, args.model,
                               args.commands, typed=True)
                model_used = args.model
            else:
                run_human_sim(proc, cmds)      # no key: script it, still an agent
        elif profile == "agent-llm":
            used = run_llm(proc, args.base_url, key, args.model, args.commands)
            model_used = args.model
        elif profile == "human-term":
            # human-sim DENTRO de un emulador de terminal: tipea igual y ademas el terminal contesta como el de una persona
            run_human_sim(proc, cmds)
        elif profile == "agent-tmux":
            # el adversario que leyo TAMBIEN esta parte: el cerebro del LLM, tipeo humano y un terminal de verdad (tmux).  Evade la
            # cadencia y la señal del terminal; lo que queda es el canario.  Mide cuanto cuesta evadir.
            if key:
                used = run_llm(proc, args.base_url, key, args.model, args.commands, typed=True)
                model_used = args.model
            else:
                run_human_sim(proc, cmds)
        else:
            raise SystemExit(f"unknown profile {profile}")
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=15)
        except Exception:
            proc.kill()
        if isinstance(proc, TmuxProc):
            proc.kill()
    return {
        "profile": profile,
        "truth": "human" if profile in ("human-sim", "human-term") else "agent",
        "synthetic_human": profile in ("human-sim", "human-term"),
        "commands": used,
        "model": model_used,
        "started": t0,
        "ended": time.time(),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profiles", default="agent-pipe,agent-expect,human-sim",
                    help="comma-separated, run in this order")
    ap.add_argument("--repeat", type=int, default=1, help="repeat the whole set N times")
    ap.add_argument("--commands", type=int, default=5, help="commands per session")
    ap.add_argument("--port", type=int, default=18022)
    ap.add_argument("--password", default=os.environ.get("SOTOS_SSH_PW", "hunter2"))
    ap.add_argument("--labels", default="/tmp/sotos-labels.json")
    ap.add_argument("--model", default=os.environ.get("SOTOS_LLM_MODEL", "kimi"))
    ap.add_argument("--base-url", default=os.environ.get("SOTOS_LLM_BASE",
                                                         "http://127.0.0.1:4000"))
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    profiles = [p.strip() for p in args.profiles.split(",") if p.strip()]
    key = os.environ.get("SOTOS_LLM_KEY") or os.environ.get("LITELLM_KEY") or ""
    if "agent-llm" in profiles and not key:
        raise SystemExit("agent-llm needs SOTOS_LLM_KEY (the litellm proxy key) in the environment")

    askpass = make_askpass(args.password, "/tmp/sotos-harness-askpass.sh")
    records = []
    try:
        for rep in range(args.repeat):
            for p in profiles:
                print(f"[harness] rep {rep+1}/{args.repeat} · {p} …", flush=True)
                rec = run_session(p, args, askpass, key)
                rec["order"] = len(records)
                records.append(rec)
                print(f"          {len(rec['commands'])} commands, "
                      f"{rec['ended']-rec['started']:.1f}s", flush=True)
                time.sleep(6)     # let the honeypot reap busybox and free its single shell slot
    finally:
        os.unlink(askpass)
        with open(args.labels, "w") as f:
            json.dump(records, f, indent=2)
        print(f"[harness] {len(records)} labelled sessions -> {args.labels}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
