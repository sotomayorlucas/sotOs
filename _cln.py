import io
p = "src/orch/main.c"
s = io.open(p, encoding="utf-8", newline="").read()
old = '''        /* \u00a75e \u00b7 "op == 0 means the NBRecv found nothing" is an ASSUMPTION, and
         * sotinit/sotcron send their audit events with label 0 and the op in
         * MR0. If that reaches here, a real message is being eaten as idle and
         * its sender is left in seL4_Call. An empty NBRecv has length 0 and
         * badge 0; a real one does not. Announced once per (badge, len). */
'''
assert s.count(old) == 1
s = s.replace(old, "")
# the NBRecv line lost its neighbour · make sure it is still there
assert s.count("seL4_MessageInfo_t info = seL4_NBRecv(listen_ep, &badge);") == 1
io.open(p, "w", encoding="utf-8", newline="").write(s)
print("ok")
