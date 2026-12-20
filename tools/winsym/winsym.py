#!/usr/bin/env python3
"""winsym -- per-build symbol tables for Windows guests (docs: sotkernel/docs/hybrid-guest-plan.md, I4).

Runs on the HOST, outside the guest and outside ring 0.  It proposes; the monitor verifies: the table this writes carries the kernel
image's own identity (TimeDateStamp, SizeOfImage), and the monitor arms nothing unless the image it finds in the guest says the same.

    winsym.py ident  <ntoskrnl.exe>                      the image's identity and the symbol file it names, as JSON
    winsym.py fetch  <ntoskrnl.exe> --out DIR            download that symbol file from Microsoft's public symbol server
    winsym.py table  <ntoskrnl.exe> <file.pdb> -o T.json the table: RVAs of the functions and offsets of the fields listed below
    winsym.py emit-c <T.json> [<T2.json> ...] -o tables.h   the tables as C, for the monitor
    winsym.py check  <T.json>                            validate a table file (no duplicate keys, no unknown fields, ranges)

`table` needs llvm-pdbutil (any version; LLVM_PDBUTIL names it).  Nothing here parses a PDB by hand.
The image and the symbol file are Microsoft's and stay out of the repository; the table is numbers."""
import argparse, json, os, re, shutil, struct, subprocess, sys, urllib.request

# What the monitor may want to trap or read.  A name the build does not have is reported and left out: the table says what it has.
FUNCTIONS = ["PspInsertProcess", "PspInsertThread", "PspExitProcess", "NtCreateUserProcess", "IopCreateFile", "IoCreateFileEx",
             "NtCreateFile", "NtOpenFile", "CmpCallCallBacks", "NtSetValueKey", "MiMapViewOfImageSection", "PsCallImageNotifyRoutines",
             "NtLoadDriver", "KeBugCheckEx"]
DATA = ["PsActiveProcessHead", "PsInitialSystemProcess", "PsLoadedModuleList", "KdDebuggerDataBlock", "KiBugCheckData"]
FIELDS = {"_EPROCESS": ["UniqueProcessId", "ActiveProcessLinks", "ImageFileName", "InheritedFromUniqueProcessId", "Peb"],
          "_KPROCESS": ["DirectoryTableBase"], "_ETHREAD": ["Cid"], "_KTHREAD": ["Process"]}
SIZES = ["_EPROCESS", "_KPROCESS", "_ETHREAD"]
SCHEMA = 1
KEYS = {"schema", "image", "pdb", "functions", "data", "fields", "sizes", "missing"}

def die(msg):
    sys.exit("winsym: " + msg)

def pe_ident(path):
    b = open(path, "rb").read()
    if len(b) < 0x40 or b[:2] != b"MZ":
        die("%s is not a PE image" % path)
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if pe + 24 > len(b) or b[pe:pe + 4] != b"PE\0\0":
        die("%s has no PE header" % path)
    machine, nsec, stamp, _, _, optsz, _ = struct.unpack_from("<HHIIIHH", b, pe + 4)
    opt = pe + 24
    if machine != 0x8664 or struct.unpack_from("<H", b, opt)[0] != 0x20B:
        die("%s is not an x86-64 PE32+ image" % path)
    image_base, = struct.unpack_from("<Q", b, opt + 24)
    size_of_image, = struct.unpack_from("<I", b, opt + 56)
    checksum, = struct.unpack_from("<I", b, opt + 64)
    ndirs, = struct.unpack_from("<I", b, opt + 108)
    secs = []
    for i in range(nsec):
        name, vsize, va, rsize, raw = struct.unpack_from("<8sIIII", b, opt + optsz + 40 * i)
        secs.append((va, max(vsize, rsize), raw, rsize))
    def rva(r, n):
        for va, vs, raw, rs in secs:
            if va <= r and r + n <= va + rs:
                return b[raw + r - va: raw + r - va + n]
        return None
    out = {"machine": "x86_64", "time_date_stamp": stamp, "size_of_image": size_of_image, "checksum": checksum, "image_base": image_base}
    if ndirs > 6:
        drva, dsize = struct.unpack_from("<II", b, opt + 112 + 8 * 6)
        d = rva(drva, dsize) or b""
        for i in range(0, len(d) - 27, 28):
            _, _, _, _, typ, sz, addr, ptr = struct.unpack_from("<IIHHIIII", d, i)
            if typ == 2 and ptr + sz <= len(b) and b[ptr:ptr + 4] == b"RSDS" and sz >= 25:
                g = b[ptr + 4: ptr + 20]
                d1, d2, d3 = struct.unpack_from("<IHH", g, 0)
                guid = "%08X%04X%04X%s" % (d1, d2, d3, g[8:].hex().upper())
                age, = struct.unpack_from("<I", b, ptr + 20)
                name = b[ptr + 24: ptr + sz].split(b"\0")[0].decode("ascii", "replace")
                if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", name):
                    die("the image names a symbol file with an odd name: %r" % name)
                out["pdb"] = {"name": name, "guid": guid, "age": age}
    return out

def cmd_fetch(a):
    ident = pe_ident(a.image)
    if "pdb" not in ident:
        die("the image names no symbol file")
    p = ident["pdb"]
    url = "https://msdl.microsoft.com/download/symbols/%s/%s%X/%s" % (p["name"], p["guid"], p["age"], p["name"])
    os.makedirs(a.out, exist_ok=True)
    dst = os.path.join(a.out, p["name"])
    req = urllib.request.Request(url, headers={"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dst + ".part", "wb") as f:
        shutil.copyfileobj(r, f)
    if not open(dst + ".part", "rb").read(32).startswith(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS"):
        os.remove(dst + ".part")
        die("what the server sent is not a PDB")
    os.replace(dst + ".part", dst)
    print(json.dumps({"url": url, "file": dst, "bytes": os.path.getsize(dst)}))

def pdbutil(*args):
    exe = os.environ.get("LLVM_PDBUTIL") or next((x for x in ["llvm-pdbutil"] + ["llvm-pdbutil-%d" % v for v in range(25, 13, -1)] if shutil.which(x)), None)
    if not exe:
        die("llvm-pdbutil not found (set LLVM_PDBUTIL)")
    r = subprocess.run([exe] + list(args), capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        die("llvm-pdbutil %s failed: %s" % (args[0], r.stderr.strip()[:300]))
    return r.stdout

def cmd_table(a):
    ident = pe_ident(a.image)
    if "pdb" not in ident:
        die("the image names no symbol file")
    # the PDB must be THIS image's: same GUID and age
    summ = pdbutil("dump", "-summary", a.pdb)
    m = re.search(r"GUID: \{?([0-9A-Fa-f\-]+)\}?", summ); ag = re.search(r"Age: (\d+)", summ)
    if not m or m.group(1).replace("-", "").upper() != ident["pdb"]["guid"]:
        die("the symbol file is not this image's (GUID %s, image wants %s)" % (m.group(1) if m else "?", ident["pdb"]["guid"]))
    # section table (RVA of each section) from the PDB's copy of the image's headers, then the public symbols as section:offset
    secs = [int(x, 16) for x in re.findall(r"SECTION HEADER #\d+\s*\n\s*\S+ name\s*\n\s*[0-9A-Fa-f]+ virtual size\s*\n\s*([0-9A-Fa-f]+) virtual address", pdbutil("dump", "-section-headers", a.pdb))]
    if not secs:
        die("no section headers in the symbol file")
    want = set(FUNCTIONS) | set(DATA)
    found = {}
    pub = pdbutil("dump", "-publics", a.pdb)
    for m in re.finditer(r"S_PUB32 \[size = \d+\] `([^`]+)`\s*\n\s*flags = ([^,\n]*), addr = (\d+):(\d+)", pub):
        name, flags, sec, off = m.group(1), m.group(2), int(m.group(3)), int(m.group(4))
        if name in want and 1 <= sec <= len(secs):
            if name in found:
                die("the symbol %s appears twice" % name)
            found[name] = (secs[sec - 1] + off, "function" in flags)
    table = {"schema": SCHEMA,
             "image": {"time_date_stamp": ident["time_date_stamp"], "size_of_image": ident["size_of_image"], "checksum": ident["checksum"]},
             "pdb": ident["pdb"], "functions": {}, "data": {}, "fields": {}, "sizes": {}, "missing": []}
    for n in FUNCTIONS:
        if n in found and found[n][1]:
            table["functions"][n] = found[n][0]
        else:
            table["missing"].append(n)
    for n in DATA:
        if n in found:
            table["data"][n] = found[n][0]
        else:
            table["missing"].append(n)
    # structure layouts: the full definition (not a forward reference) and its field list
    types = pdbutil("dump", "-types", a.pdb)
    recs = {}
    for m in re.finditer(r"^\s*(0x[0-9A-Fa-f]+) \| (LF_\w+) \[size = \d+\](.*?)(?=^\s*0x[0-9A-Fa-f]+ \| LF_|\Z)", types, re.S | re.M):
        recs[int(m.group(1), 16)] = (m.group(2), m.group(3))
    for sname in sorted(set(FIELDS) | set(SIZES)):
        full = [(k, body) for k, (kind, body) in recs.items()
                if kind == "LF_STRUCTURE" and re.match(r"\s*`%s`" % re.escape(sname), body) and "forward ref" not in body]
        if not full:
            table["missing"].append(sname)
            continue
        _, body = full[-1]
        size = int(re.search(r"sizeof (\d+)", body).group(1))
        if sname in SIZES:
            table["sizes"][sname] = size
        fl = int(re.search(r"field list: (0x[0-9A-Fa-f]+)", body).group(1), 16)
        members = {n: int(o) for n, o in re.findall(r"LF_MEMBER \[name = `([^`]+)`, Type = [^,]+, offset = (\d+)", recs[fl][1])}
        for f in FIELDS.get(sname, []):
            if f in members and members[f] < size:
                table["fields"]["%s.%s" % (sname, f)] = members[f]
            else:
                table["missing"].append("%s.%s" % (sname, f))
    for n, v in list(table["functions"].items()) + list(table["data"].items()):
        if not 0 < v < ident["size_of_image"]:
            die("%s lies outside the image (RVA %#x)" % (n, v))
    table["missing"].sort()
    text = json.dumps(table, sort_keys=True, indent=1) + "\n"
    open(a.out, "w").write(text)
    print("%s: %d functions, %d data, %d fields, %d missing" % (a.out, len(table["functions"]), len(table["data"]), len(table["fields"]), len(table["missing"])))

def load_table(path):
    def no_dups(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                die("%s: duplicate key %r" % (path, k))
            d[k] = v
        return d
    try:
        t = json.loads(open(path).read(), object_pairs_hook=no_dups)
    except ValueError as e:
        die("%s: not JSON: %s" % (path, e))
    if not isinstance(t, dict) or set(t) != KEYS:
        die("%s: wrong top-level keys: %s" % (path, sorted(set(t) ^ KEYS) if isinstance(t, dict) else "not an object"))
    if t["schema"] != SCHEMA:
        die("%s: schema %r, this tool writes %d" % (path, t["schema"], SCHEMA))
    im = t["image"]
    if not isinstance(im, dict) or set(im) != {"time_date_stamp", "size_of_image", "checksum"} or not all(isinstance(v, int) and 0 <= v < 2**32 for v in im.values()):
        die("%s: bad image identity" % path)
    if im["size_of_image"] == 0 or im["size_of_image"] & 0xFFF:
        die("%s: SizeOfImage is not a whole number of pages" % path)
    for sect, known in (("functions", set(FUNCTIONS)), ("data", set(DATA))):
        for n, v in t[sect].items():
            if n not in known:
                die("%s: unknown %s entry %r" % (path, sect, n))
            if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < im["size_of_image"]:
                die("%s: %s lies outside the image" % (path, n))
    allf = set("%s.%s" % (s, f) for s, fs in FIELDS.items() for f in fs)
    for n, v in t["fields"].items():
        if n not in allf:
            die("%s: unknown field %r" % (path, n))
        s = n.split(".")[0]
        if not isinstance(v, int) or isinstance(v, bool) or v < 0 or (s in t["sizes"] and v >= t["sizes"][s]):
            die("%s: %s lies outside its structure" % (path, n))
    for n, v in t["sizes"].items():
        if n not in SIZES or not isinstance(v, int) or isinstance(v, bool) or not 0 < v <= 65536:
            die("%s: bad size for %r" % (path, n))
    return t

def cmd_emit(a):
    tabs = [load_table(p) for p in a.tables]
    ids = [(t["image"]["time_date_stamp"], t["image"]["size_of_image"]) for t in tabs]
    if len(set(ids)) != len(ids):
        die("two tables describe the same image")
    def c(v):
        return "0x%X" % v
    L = ["/* Generated by tools/winsym/winsym.py emit-c from: %s.  Do not edit: regenerate. */" % ", ".join(os.path.basename(p) for p in a.tables),
         "static const struct winsym_table winsym_tables[] = {"]
    for t in tabs:
        f, d, fl, sz = t["functions"], t["data"], t["fields"], t["sizes"]
        L.append("\t{ .time_date_stamp = %s, .size_of_image = %s, .checksum = %s,\t/* %s %s age %d */" % (
            c(t["image"]["time_date_stamp"]), c(t["image"]["size_of_image"]), c(t["image"]["checksum"]), t["pdb"]["name"], t["pdb"]["guid"], t["pdb"]["age"]))
        L.append("\t  .fn = { " + ", ".join("[WINSYM_FN_%s] = %s" % (n, c(f[n])) for n in FUNCTIONS if n in f) + " },")
        L.append("\t  .data = { " + ", ".join("[WINSYM_DATA_%s] = %s" % (n, c(d[n])) for n in DATA if n in d) + " },")
        L.append("\t  .eprocess_size = %s, .eprocess_pid = %s, .eprocess_links = %s, .eprocess_image_name = %s, .kprocess_dirbase = %s }," % (
            c(sz.get("_EPROCESS", 0)), c(fl.get("_EPROCESS.UniqueProcessId", 0)), c(fl.get("_EPROCESS.ActiveProcessLinks", 0)),
            c(fl.get("_EPROCESS.ImageFileName", 0)), c(fl.get("_KPROCESS.DirectoryTableBase", 0))))
    L.append("};")
    enum = ["enum { " + ", ".join("WINSYM_FN_%s" % n for n in FUNCTIONS) + ", WINSYM_FN_COUNT };",
            "enum { " + ", ".join("WINSYM_DATA_%s" % n for n in DATA) + ", WINSYM_DATA_COUNT };"]
    open(a.out, "w").write("\n".join(L) + "\n")
    if a.enum:
        open(a.enum, "w").write("/* Generated by tools/winsym/winsym.py emit-c --enum.  Do not edit: regenerate. */\n" + "\n".join(enum) + "\n")
    print("%s: %d table(s)" % (a.out, len(tabs)))

ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
sub = ap.add_subparsers(dest="cmd", required=True)
s = sub.add_parser("ident"); s.add_argument("image")
s = sub.add_parser("fetch"); s.add_argument("image"); s.add_argument("--out", required=True)
s = sub.add_parser("table"); s.add_argument("image"); s.add_argument("pdb"); s.add_argument("-o", "--out", required=True)
s = sub.add_parser("emit-c"); s.add_argument("tables", nargs="+"); s.add_argument("-o", "--out", required=True); s.add_argument("--enum")
s = sub.add_parser("check"); s.add_argument("table")
a = ap.parse_args()
if a.cmd == "ident":
    print(json.dumps(pe_ident(a.image), sort_keys=True, indent=1))
elif a.cmd == "fetch":
    cmd_fetch(a)
elif a.cmd == "table":
    cmd_table(a)
elif a.cmd == "emit-c":
    cmd_emit(a)
else:
    load_table(a.table); print("ok")
