#!/usr/bin/env python3
"""M2 codemod: legacy message registers (sot_SetMR/sot_GetMR + sot_MessageInfo_new + sot_Call/Reply/Send/NBSend/Recv/NBRecv) -> explicit
sot_msg_t values (sotkernel/include/sot/ipc.h).  Conservative, FUNCTION by FUNCTION: a function is rewritten only if every IPC construct in it
is understood and every sot_GetMR has a message in scope (a Recv/Call earlier in the same function).  Anything else is left untouched and
reported, to be migrated by hand (typically: handlers that read the message registers their caller received, or capability transfer).
usage: migrate_ipc.py [--write] files...
"""
import re, sys

def mask(src):
    out = list(src); i = 0; n = len(src)
    while i < n:
        c = src[i]
        if src.startswith('/*', i):
            j = src.find('*/', i + 2); j = n if j < 0 else j + 2
            for k in range(i, j): out[k] = ' ' if src[k] != '\n' else '\n'
            i = j
        elif src.startswith('//', i):
            j = src.find('\n', i); j = n if j < 0 else j
            for k in range(i, j): out[k] = ' '
            i = j
        elif c in '"\'':
            j = i + 1
            while j < n and src[j] != c: j += 2 if src[j] == '\\' else 1
            for k in range(i + 1, min(j, n)): out[k] = ' ' if src[k] != '\n' else '\n'
            i = j + 1
        else: i += 1
    return ''.join(out)

def functions(m):
    res = []; depth = 0; start = None
    for i, c in enumerate(m):
        if c == '{':
            if depth == 0:
                k = i - 1
                while k >= 0 and m[k] in ' \t\r\n': k -= 1
                start = i if (k >= 0 and m[k] == ')') else None
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0 and start is not None: res.append((start, i + 1)); start = None
    return res

def split_args(mt, a, b):
    """args of the call whose '(' is at mt[a] .. matching ')' at b-1, split at top-level commas (offsets)."""
    args = []; depth = 0; s = a + 1
    for k in range(a, b):
        c = mt[k]
        if c == '(': depth += 1
        elif c == ')':
            depth -= 1
            if depth == 0: args.append((s, k)); break
        elif c == ',' and depth == 1: args.append((s, k)); s = k + 1
    return args

def find_calls(mt, name):
    """[(start_of_name, open_paren, close_paren_end)] for every call to `name` in masked text."""
    res = []
    for mm in re.finditer(r'\b' + name + r'\s*\(', mt):
        a = mm.end() - 1; depth = 0; k = a
        while k < len(mt):
            if mt[k] == '(': depth += 1
            elif mt[k] == ')':
                depth -= 1
                if depth == 0: break
            k += 1
        res.append((mm.start(), a, k + 1))
    return res

class Skip(Exception): pass

def split_statements(mt):
    stmts = []; s = 0; paren = 0
    for k, c in enumerate(mt):
        if c == '(': paren += 1
        elif c == ')': paren = max(0, paren - 1)
        elif c in ';{}' and paren == 0:
            stmts.append((s, k + 1)); s = k + 1
    stmts.append((s, len(mt)))
    return stmts

def convert(body, counter):
    t = body; mt = mask(t)
    if not re.search(r'\bsot_(SetMR|GetMR|MessageInfo_new|Call|Reply|Send|NBSend|Recv|NBRecv|ReplyRecv|SetCap|GetCap|Poll)\b', mt):
        raise Skip('none')
    if re.search(r'\bsot_(ReplyRecv|SetCap|GetCap)\b', mt): raise Skip('caps/replyrecv')
    # shared info variables: assigned by more than one Recv statement -> one message var declared at the top
    recv_assigned = re.findall(r'(\w+)\s*=\s*sot_(?:Recv|NBRecv)\s*\(', mt)
    top_decls = ['sot_msg_t _m = {0};']      # ONE message per function, like the one message-register buffer it replaces
    info_vars = {}      # name of a sot_MessageInfo_t variable -> (label holder, length holder)
    all_info = set(re.findall(r'(\w+)\s*=\s*sot_(?:Recv|NBRecv|Call)\s*\(', mt)) | set(re.findall(r'sot_MessageInfo_t\s+(\w+)\s*[;=]', mt))
    for v in sorted(all_info):
        info_vars[v] = ('_lbl_' + v, '_len_' + v); top_decls.append('uint64_t _lbl_%s = 0, _len_%s = 0;' % (v, v))
    used_info = set()
    info_new = {}       # name -> (label, len) for "sot_MessageInfo_t X = sot_MessageInfo_new(...)" not yet used
    cur = None          # message var whose words a sot_GetMR reads
    build = None        # message var under construction by SetMR
    res = []
    for (a, b) in split_statements(mt):
        st = t[a:b]; ms = mt[a:b]
        indent = re.match(r'\s*', st).group(0)
        lead_ws = indent.lstrip('\n')
        def emit(lines, lead=''):
            nl = indent[:len(indent) - len(lead_ws)]          # the line break(s) that preceded the statement
            if lead.strip(): res.append(lead.rstrip(' \t') + ('' if lead.rstrip(' \t').endswith('\n') else '\n') + lead_ws + ('\n' + lead_ws).join(lines))
            else: res.append(nl + lead_ws + ('\n' + lead_ws).join(lines))
        mvoid = re.fullmatch(r'\s*\(void\)\s*(\w+)\s*;', ms)
        if mvoid and mvoid.group(1) in info_vars: continue
        # declaration `sot_MessageInfo_t X;` : dropped
        mm = re.fullmatch(r'\s*sot_MessageInfo_t\s+(\w+)\s*;', ms)
        if mm: continue
        # `sot_MessageInfo_t X = sot_MessageInfo_new(L, 0, 0, N);`
        mm = re.fullmatch(r'\s*(?:sot_MessageInfo_t\s+)?(\w+)\s*=\s*sot_MessageInfo_new\s*(\(.*\))\s*;', ms, re.S)
        if mm:
            ap = a + mm.start(2); args = split_args(mt, ap, a + mm.end(2))
            if len(args) != 4: raise Skip('MessageInfo_new arity')
            label, ex, caps, n = [t[x:y].strip() for x, y in args]
            if ex != '0' or caps != '0': raise Skip('extra caps')
            info_new[mm.group(1)] = (label, n); continue
        # SetMR anywhere in the chunk
        if 'sot_SetMR' in ms:
            if build is None:
                build = '_m'
                emit(['sot_msg_init(&_m, 0);'])
            new = st
            for (cs, op, ce) in reversed(find_calls(ms, 'sot_SetMR')):
                args = split_args(mt, a + op, a + ce)
                if len(args) != 2: raise Skip('SetMR arity')
                i0, v0 = [t[x:y].strip() for x, y in args]
                new = new[:cs] + 'sot_msg_set(&%s, %s, (uint64_t)(%s))' % (build, i0, v0) + new[ce:]
            res.append(new); continue
        # Call / Reply / Send / NBSend
        sm = None
        for opn in ('Call', 'Reply', 'Send', 'NBSend'):
            cl = find_calls(ms, 'sot_' + opn)
            if cl: sm = (opn, cl[0]); break
        if sm:
            opn, (cs, op, ce) = sm
            args = split_args(mt, a + op, a + ce)
            head = ms[:cs]
            hm = re.fullmatch(r'\s*(?:sot_MessageInfo_t\s+)?(?:(\w+)\s*=\s*)?(?:\(void\)\s*)?', head)
            if not hm: raise Skip('call in expression')
            assign = hm.group(1)
            if ms[ce:].strip() != ';': raise Skip('call in expression')
            if opn in ('Call', 'Send', 'NBSend'):
                if len(args) != 2: raise Skip('arity')
                ep = t[args[0][0]:args[0][1]].strip(); info = t[args[1][0]:args[1][1]].strip()
            else:
                if len(args) != 1: raise Skip('arity')
                ep = None; info = t[args[0][0]:args[0][1]].strip()
            mi = re.fullmatch(r'sot_MessageInfo_new\s*(\(.*\))', info, re.S)
            if mi:
                ia = args[-1][0] + (len(t[args[-1][0]:args[-1][1]]) - len(t[args[-1][0]:args[-1][1]].lstrip())) + info.index('(')
                iargs = split_args(mt, ia, ia + len(mi.group(1)))
                if len(iargs) != 4: raise Skip('MessageInfo_new arity')
                label, ex, caps, n = [t[x:y].strip() for x, y in iargs]
                if ex != '0' or caps != '0': raise Skip('extra caps')
            elif info in info_new:
                label, n = info_new[info]
            else:
                raise Skip('info %s unknown' % info)
            var = '_m'
            pre = [] if build is not None else ['sot_msg_init(&_m, 0);']
            build = None
            lines = pre + ['%s.label = %s;' % (var, label), '%s.len = %s;' % (var, n)]
            lines.append({'Call': 'sot_msg_call(%s, &%s);' % (ep, var), 'Send': 'sot_msg_send(%s, &%s);' % (ep, var),
                          'NBSend': 'sot_msg_nbsend(%s, &%s);' % (ep, var), 'Reply': 'sot_msg_reply(&%s);' % var}[opn])
            lead = re.sub(r'(?:sot_MessageInfo_t\s+)?(?:\b\w+\s*=\s*)?(?:\(void\)\s*)?$', '', t[a:a + cs])   # keep comments before the statement
            lead = lead.rstrip(' \t')
            emit(lines, lead if lead.strip() else '')
            if opn == 'Call':
                cur = var
                if assign:
                    lb, ln = info_vars[assign]; used_info.add(assign)
                    res.append('\n' + lead_ws + '%s = _m.label; %s = _m.len;' % (lb, ln))
            continue
        # Recv / NBRecv
        rv = None
        for opn in ('Recv', 'NBRecv', 'Poll'):
            cl = find_calls(ms, 'sot_' + opn)
            if cl: rv = (opn, cl[0]); break
        if rv:
            opn, (cs, op, ce) = rv
            args = split_args(mt, a + op, a + ce)
            if len(args) != 2: raise Skip('arity')
            ep = t[args[0][0]:args[0][1]].strip(); bp = t[args[1][0]:args[1][1]].strip()
            head = ms[:cs]
            mh = re.fullmatch(r'\s*(?:sot_MessageInfo_t\s+)?(?:(\w+)\s*=\s*)?', head)
            if not mh or ms[ce:].strip() != ';': raise Skip('recv in expression')
            name = mh.group(1)
            var = '_m'
            lines = []
            lines.append({'Recv': 'sot_msg_recv(%s, &%s);', 'NBRecv': 'sot_msg_nbrecv(%s, &%s);', 'Poll': 'sot_msg_poll(%s, &%s);'}[opn] % (ep, var))
            if bp != 'NULL': lines.append('%s = (sot_word_t)%s.badge;' % (bp.lstrip('&').strip(), var))
            lead = re.sub(r'(?:sot_MessageInfo_t\s+)?(?:\w+\s*=\s*)?$', '', t[a:a + cs]).rstrip(' \t')
            emit(lines, lead if lead.strip() else '')
            if name:
                lb, ln = info_vars[name]; used_info.add(name); lines_after = '%s = _m.label; %s = _m.len;' % (lb, ln)
                res.append('\n' + lead_ws + lines_after)
            cur = var
            continue
        if 'sot_GetMR' in ms:
            if cur is None: raise Skip('GetMR without a message in scope')
            new = st
            for (cs, op, ce) in reversed(find_calls(ms, 'sot_GetMR')):
                args = split_args(mt, a + op, a + ce)
                new = new[:cs] + 'sot_msg_get(&%s, %s)' % (cur, t[args[0][0]:args[0][1]].strip()) + new[ce:]
            if 'sot_MessageInfo_get_' in new:
                new = re.sub(r'sot_MessageInfo_get_(label|length)\(\s*(\w+)\s*\)', lambda q: (info_vars[q.group(2)][0 if q.group(1) == 'label' else 1] if q.group(2) in info_vars and q.group(2) in used_info else (_ for _ in ()).throw(Skip('info var %s' % q.group(2)))), new)
            res.append(new); continue
        if 'sot_MessageInfo_get_extraCaps' in ms:
            res.append(re.sub(r'sot_MessageInfo_get_extraCaps\(\s*\w+\s*\)', '_m.ncaps', st)); continue
        if 'sot_MessageInfo_get_' in ms:
            def rep(q):
                v = q.group(2)
                if v not in info_vars or v not in used_info: raise Skip('info var %s' % v)
                return info_vars[v][0 if q.group(1) == 'label' else 1]
            res.append(re.sub(r'sot_MessageInfo_get_(label|length)\(\s*(\w+)\s*\)', rep, st)); continue
        if re.search(r'\bsot_(MessageInfo_new|MessageInfo_t)\b', ms): raise Skip('unhandled: ' + ms.strip()[:60].replace('\n', ' '))
        res.append(st)
    out = ''.join(res)
    if build is not None: raise Skip('dangling SetMR')
    mo = mask(out)
    for v in info_vars:
        if re.search(r'\b' + v + r'\b', mo): raise Skip('info var %s still used' % v)
    decls = [d for d in top_decls if d == top_decls[0] or any(re.search(r'\b_(?:lbl|len)_%s\b' % v, out) for v in info_vars if d.startswith('uint64_t _lbl_%s ' % v))]
    return '{' + '\n    ' + '\n    '.join(decls) + out[1:]

def main():
    write = '--write' in sys.argv
    files = [a for a in sys.argv[1:] if not a.startswith('--')]
    tot_ok = tot_skip = 0
    for f in files:
        src = open(f, encoding='utf-8').read()
        fns = functions(mask(src))
        counter = [0]; out = []; last = 0; nrew = 0; skipped = []
        for (a, b) in fns:
            try: new = convert(src[a:b], counter)
            except Skip as e:
                if str(e) != 'none': skipped.append(str(e)); tot_skip += 1
                continue
            except Exception as e:
                skipped.append('ERR %r' % e); tot_skip += 1; continue
            out.append(src[last:a]); out.append(new); last = b; nrew += 1; tot_ok += 1
        out.append(src[last:]); res = ''.join(out)
        if nrew and '#include <sot/ipc.h>' not in res:
            r2 = re.sub(r'(#include <sotapi/sotapi\.h>\n)', r'\1#include <sot/ipc.h>\n', res, count=1)
            res = r2 if '#include <sot/ipc.h>' in r2 else '#include <sot/ipc.h>\n' + res
        print('%-44s rewritten=%d skipped=%d %s' % (f, nrew, len(skipped), '; '.join(sorted(set(skipped)))[:100]))
        if write and nrew: open(f, 'w', encoding='utf-8').write(res)
    print('functions rewritten:', tot_ok, ' skipped:', tot_skip)
main()
