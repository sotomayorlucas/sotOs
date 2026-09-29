#!/usr/bin/env bash
# Test the vfork gate's probe, not the product.
#
# The gate ships its Python to the guest as `python3 -c "<one line>"`, built by
# folding the probe with `tr '\n' ';'`. That fold is only valid for SIMPLE
# statements: joining a compound statement with semicolons is a syntax error,
# and joining a one-line `for x: stmt` silently swallows everything after it
# INTO the loop body, which is worse -- it runs, and runs the wrong thing.
#
# The futex gate got away with the same fold because its probe had no blocks.
# This probe needs a loop and a try/except, so it keeps them inside an
# exec(chr(10).join([...])) -- chr(10) rather than a backslash escape, because
# backslashes do not survive the trip through the layers reliably.
#
# This test extracts the gate's own PY block, applies the gate's own fold, and
# compiles the result. It would have caught the first version, which was a
# syntax error that no amount of booting would have diagnosed clearly.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
G=tools/vfork-uaf-gate.sh

SPAWNS=8 MIB=48
BLOCK=$(sed -n '/^PY="/,/^print(.VFORKUAF stage=done/p' "$G")
if [ -z "$BLOCK" ]; then
  echo "FAIL · could not extract the PY block from $G · the test stopped matching the gate"
  exit 1
fi
eval "$BLOCK"

FOLDED=$(printf '%s' "$PY" | tr '\n' ';')
echo "folded probe (${#FOLDED} chars):"
echo "  ${FOLDED:0:150}..."
echo

python3 - "$FOLDED" <<'PY'
import sys
src = sys.argv[1]
try:
    compile(src, '<probe>', 'exec')
except SyntaxError as e:
    print('FAIL · the folded probe is not valid Python: %s (offset %s)' % (e.msg, e.offset))
    print('       near: %r' % (src[max(0, (e.offset or 1) - 40):(e.offset or 1) + 40],))
    sys.exit(1)
# Compiling is necessary but not sufficient. A one-line `for x: stmt` folded
# with ';' compiles fine and silently swallows every following statement INTO
# the loop body -- it runs, and runs the wrong thing. So assert structurally
# that every top-level statement is simple.
#
# Parse it rather than grep it: a regex cannot tell a `for` that executes from
# a `for` inside the quoted exec() payload, and the first version of this test
# failed on exactly that confusion.
import ast
COMPOUND = (ast.For, ast.AsyncFor, ast.While, ast.If, ast.Try,
            ast.With, ast.AsyncWith, ast.FunctionDef, ast.AsyncFunctionDef,
            ast.ClassDef, ast.Match) if hasattr(ast, 'Match') else (
           ast.For, ast.AsyncFor, ast.While, ast.If, ast.Try,
            ast.With, ast.AsyncWith, ast.FunctionDef, ast.AsyncFunctionDef,
            ast.ClassDef)
bad = [type(n).__name__ for n in ast.parse(src).body if isinstance(n, COMPOUND)]
if bad:
    print('FAIL · top-level compound statement(s) on the folded line: %s' % ', '.join(bad))
    print('       semicolon-folding changes what these mean · keep them in the exec()')
    sys.exit(1)
print('PASS · the folded probe compiles and every top-level statement is simple')
PY
rc=$?
[ $rc -eq 0 ] || exit 1

# The markers the gate greps for must actually be printed by the probe, or the
# gate reads a log that can never contain them.
fail=0
for m in 'stage=start' 'stage=pre' 'stage=spawned' 'stage=retouch' 'stage=alloc' 'stage=done'; do
  printf '%s' "$PY" | grep -q "$m" || { echo "FAIL · probe never prints $m"; fail=1; }
  grep -q "$m" "$G" || { echo "FAIL · gate never greps $m"; fail=1; }
done
[ $fail -eq 0 ] && echo "PASS · every stage marker the gate asserts is one the probe prints"
exit $fail
