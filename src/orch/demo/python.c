#include <sot/ipc.h>
/* Python HTTPS and package scenarios. Scripts run in one interpreter to
 * avoid subprocess relay limits; their argv and environment are part of the gates. */
#include <stdio.h>
#include <lucas/vfs.h>
#include <lucas/functor.h>
#include "internal.h"
#include "../program_image.h"
#include "../launch_pool.h"
#include "../launch_env.h"

void
orch_handle_egress_install(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-install] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf(
		    "[egress-install] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-install] pool slot 0 busy · ABORT\n");
		return;
	}

	/* Download and extraction stay in one Python process. This avoids
	 * socketpair relay truncation and the decompressor subprocess pipe. The
	 * HTTPS connection verifies the server certificate against the CA bundle. */
	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import socket,ssl,io,tarfile,os\n"
	    "h='files.pythonhosted.org'\n"
	    "p='/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz'\n"
	    "c=ssl.create_default_context()\n"
	    "s=c.wrap_socket(socket.create_connection((h,443),timeout=60),server_hostname=h)\n"
	    "s.sendall(('GET %s HTTP/1.0\\r\\nHost: %s\\r\\nUser-Agent: sotos\\r\\n\\r\\n'%(p,h)).encode())\n"
	    "buf=b''\n"
	    "while b'\\r\\n\\r\\n' not in buf:\n"
	    " buf+=s.recv(4096)\n"
	    "head,body=buf.split(b'\\r\\n\\r\\n',1)\n"
	    "clen=0\n"
	    "for L in head.split(b'\\r\\n'):\n"
	    " if L.lower().startswith(b'content-length:'): clen=int(L.split(b':',1)[1])\n"
	    "while len(body)<clen:\n"
	    " d=s.recv(65536)\n"
	    " if not d: break\n"
	    " body+=d\n"
	    "print('PYINSTALL download',len(body),'of',clen,'bytes verified TLS')\n"
	    "tarfile.open(fileobj=io.BytesIO(body)).extractall('/tmp')\n"
	    "print('PYINSTALL_OK',sorted(os.listdir('/tmp/six-1.16.0'))[:5])\n",
	    NULL};
	printf(
	    "[egress-install] === Tier-0e python in-process: download+extract six-1.16.0.tar.gz ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_dl");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-install] python spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(
	    orch_get_fault_ep()); /* run download+extract to completion */
	demo->used[0] = false;

	g_egress_trusted_active = 0;
	printf(
	    "[egress-install] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_egress_python(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-python] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf("[egress-python] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-python] pool slot 0 busy · ABORT\n");
		return;
	}

	/* Use socket+ssl directly: urllib imports a larger module tree that
	 * can exhaust the heavy arena. The default SSL context verifies the peer. */
	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import socket,ssl;"
	    "c=ssl.create_default_context();"
	    "s=c.wrap_socket(socket.create_connection(('example.com',443),timeout=30),"
	    "server_hostname='example.com');"
	    "s.sendall(b'GET / HTTP/1.0\\r\\nHost: example.com\\r\\n\\r\\n');"
	    "d=b''\n"
	    "while True:\n"
	    " b=s.recv(4096)\n"
	    " if not b: break\n"
	    " d+=b\n"
	    "print('PYHTTPS_OK',len(d),b'Example Domain' in d,d[:15])",
	    NULL};
	printf(
	    "[egress-python] === Tier-0e python3 HTTPS GET https://example.com (in-process _ssl) ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_py");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-python] spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	g_egress_trusted_active = 0;
	printf("[egress-python] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_egress_pip(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-pip] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf("[egress-pip] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-pip] pool slot 0 busy · ABORT\n");
		return;
	}

	/* pip's library entry returns an int for `install` but RAISES SystemExit for
	 * `--version` (argparse) — wrap both in run() (SystemExit code None == 0). */
	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import sys\n"
	    "from pip._internal.cli.main import main as pip\n"
	    "def run(a):\n"
	    " try: return pip(a)\n"
	    " except SystemExit as e: return 0 if e.code is None else e.code\n"
	    "print('PIP_VERSION_RC', run(['--version']))\n"
	    "rc=run(['install','--no-cache-dir','--disable-pip-version-check',"
	    "'--no-input','--target','/tmp/sp','six'])\n"
	    "print('PIP_INSTALL_RC', rc)\n"
	    "sys.path.insert(0,'/tmp/sp')\n"
	    "import six\n"
	    "print('PIP_FULL_OK six', six.__version__, six.__file__)\n",
	    NULL};
	printf(
	    "[egress-pip] === Tier-0e python -m pip: --version + install six from PyPI ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_pip");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-pip] python spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep()); /* run pip to completion */
	demo->used[0] = false;
	g_egress_trusted_active = 0;
	printf("[egress-pip] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_py_e2e(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[py-e2e] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf("[py-e2e] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[py-e2e] pool slot 0 busy · ABORT\n");
		return;
	}

	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import socket,ssl,json,hashlib,os\n"
	    "h='example.com'\n"
	    "c=ssl.create_default_context()\n"
	    "s=c.wrap_socket(socket.create_connection((h,443),timeout=30),server_hostname=h)\n"
	    "s.sendall(b'GET / HTTP/1.0\\r\\nHost: example.com\\r\\n\\r\\n')\n"
	    "d=b''\n"
	    "while True:\n"
	    " b=s.recv(4096)\n"
	    " if not b: break\n"
	    " d+=b\n"
	    "body=d.split(b'\\r\\n\\r\\n',1)[1]\n"
	    "title=body.split(b'<title>')[1].split(b'</title>')[0].decode().strip()\n"
	    "os.makedirs('/tmp/e2e',exist_ok=True)\n"
	    "open('/tmp/e2e/page.html','wb').write(body)\n"
	    "meta={'title':title,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}\n"
	    "open('/tmp/e2e/meta.json','w').write(json.dumps(meta))\n"
	    "m2=json.load(open('/tmp/e2e/meta.json'))\n"
	    "back=open('/tmp/e2e/page.html','rb').read()\n"
	    "ok=hashlib.sha256(back).hexdigest()==m2['sha256']\n"
	    "print('PY_E2E_OK title=%r bytes=%d sha=%s roundtrip=%s'%(m2['title'],m2['bytes'],m2['sha256'][:12],ok))\n",
	    NULL};
	printf(
	    "[py-e2e] === Tier-0e python: HTTPS GET → parse → write fs → read back → verify sha256 ===\n");
	lucas_state_t *bx = orch_demo_acquire("py_e2e");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[py-e2e] python spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(orch_get_fault_ep());
	demo->used[0] = false;
	g_egress_trusted_active = 0;
	printf("[py-e2e] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_egress_pipdeps(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-pipdeps] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf(
		    "[egress-pipdeps] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-pipdeps] pool slot 0 busy · ABORT\n");
		return;
	}

	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import sys\n"
	    "from pip._internal.cli.main import main as pip\n"
	    "def run(a):\n"
	    " try: return pip(a)\n"
	    " except SystemExit as e: return 0 if e.code is None else e.code\n"
	    "rc=run(['install','--no-cache-dir','--disable-pip-version-check',"
	    "'--no-input','--target','/tmp/sp','requests'])\n"
	    "print('PIPDEPS_INSTALL_RC', rc)\n"
	    "sys.path.insert(0,'/tmp/sp')\n"
	    "import requests, urllib3, certifi, idna, charset_normalizer\n"
	    "print('PIPDEPS_OK requests', requests.__version__, 'urllib3', urllib3.__version__,"
	    "'idna', idna.__version__, 'cn', charset_normalizer.__version__)\n",
	    NULL};
	printf(
	    "[egress-pipdeps] === Tier-0e python -m pip install requests (5-package dep tree) ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_pipdeps");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-pipdeps] python spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(
	    orch_get_fault_ep()); /* run resolve+download+install to completion */
	demo->used[0] = false;
	g_egress_trusted_active = 0;
	printf(
	    "[egress-pipdeps] handler DONE alive=%d\n", sotbox_alive_count());
}

void
orch_handle_egress_pip_build(orch_demo_context_t *demo)
{
    sot_msg_t _m = {0};
	printf("[egress-pipbuild] handler START\n");
	g_egress_trusted_active =
	    1; /* trusted egress · suppress anomaly EP (anti-deadlock) */
	const void *elf = NULL;
	unsigned long sz = 0;
	const char *src = "?";
	if (orch_program_load("python3.12-static", &elf, &sz, &src) != 0) {
		printf(
		    "[egress-pipbuild] python3.12-static not found · ABORT\n");
		sot_msg_init(&_m, 0);
		_m.label = 1;
		_m.len = 0;
		sot_msg_reply(&_m);
		return;
	}
	sot_msg_init(&_m, 0);
	_m.label = 0;
	_m.len = 0;
	sot_msg_reply(&_m); /* unblock sotShell · run below */
	if (demo->used[0]) {
		printf("[egress-pipbuild] pool slot 0 busy · ABORT\n");
		return;
	}

	static const char *const PYARGV[] = {"python3",
	    "-c",
	    "import socket,ssl,io,tarfile,os,sys,zipfile\n"
	    "h='files.pythonhosted.org'\n"
	    "p='/packages/71/39/171f1c67cd00715f190ba0b100d606d440a28c93c7714febeca8b79af85e/six-1.16.0.tar.gz'\n"
	    "c=ssl.create_default_context()\n"
	    "s=c.wrap_socket(socket.create_connection((h,443),timeout=60),server_hostname=h)\n"
	    "s.sendall(('GET %s HTTP/1.0\\r\\nHost: %s\\r\\nUser-Agent: sotos\\r\\n\\r\\n'%(p,h)).encode())\n"
	    "buf=b''\n"
	    "while b'\\r\\n\\r\\n' not in buf:\n"
	    " buf+=s.recv(4096)\n"
	    "head,body=buf.split(b'\\r\\n\\r\\n',1)\n"
	    "clen=0\n"
	    "for L in head.split(b'\\r\\n'):\n"
	    " if L.lower().startswith(b'content-length:'): clen=int(L.split(b':',1)[1])\n"
	    "while len(body)<clen:\n"
	    " d=s.recv(65536)\n"
	    " if not d: break\n"
	    " body+=d\n"
	    "print('PIPBUILD download',len(body),'of',clen,'bytes verified TLS')\n"
	    "import importlib\n"
	    "tarfile.open(fileobj=io.BytesIO(body)).extractall('/tmp')\n"
	    "os.makedirs('/tmp/wheels',exist_ok=True)\n"
	    /* The VFS-mounted zip cannot enumerate setuptools entry points.
	     * Keep the command fallback and directory-style egg-info copy below. */
	    /* Fallback imports setuptools commands absent from distutils. Its
	     * install_egg_info override copies a directory, which bdist_wheel requires. */
	    "import setuptools.dist as sd, glob\n"
	    "_o=sd.Distribution.get_command_class\n"
	    "def _fb(self,c):\n"
	    " try: return _o(self,c)\n"
	    " except Exception:\n"
	    "  m=importlib.import_module('setuptools.command.'+c); k=getattr(m,c)\n"
	    "  self.cmdclass[c]=k; return k\n"
	    "sd.Distribution.get_command_class=_fb\n"
	    "def _cptree(s,d):\n"
	    " os.makedirs(d,exist_ok=True)\n"
	    " for n in os.listdir(s):\n"
	    "  sp=os.path.join(s,n); dp=os.path.join(d,n)\n"
	    "  if os.path.isdir(sp): _cptree(sp,dp)\n"
	    "  else:\n"
	    "   f=open(sp,'rb'); b=f.read(); f.close()\n"
	    "   g=open(dp,'wb'); g.write(b); g.close()\n"
	    "import distutils.command.install_egg_info as diei\n"
	    "def _ieirun(self):\n"
	    " self.run_command('egg_info')\n"
	    " src=None\n"
	    " for d in glob.glob(os.path.join(os.getcwd(),'*.egg-info')):\n"
	    "  if os.path.isdir(d): src=d; break\n"
	    " if not src: return\n"
	    " tgt=getattr(self,'target',None) or os.path.join(self.install_dir,os.path.basename(src))\n"
	    " _cptree(src,tgt); self.outputs=[tgt]\n"
	    "diei.install_egg_info.run=_ieirun\n"
	    "os.chdir('/tmp/six-1.16.0')\n"
	    "sys.path.insert(0,os.getcwd())\n"
	    "import setuptools.build_meta as bm\n"
	    "name=bm.build_wheel('/tmp/wheels')\n"
	    "print('PIPBUILD built wheel',name)\n"
	    "zipfile.ZipFile('/tmp/wheels/'+name).extractall('/tmp/sp')\n"
	    "sys.path=[x for x in sys.path if x!='/tmp/six-1.16.0']\n"
	    "sys.path.insert(0,'/tmp/sp')\n"
	    "import six\n"
	    "print('PIPBUILD_OK',six.__version__,six.__file__)\n",
	    NULL};
	printf(
	    "[egress-pipbuild] === Tier-0e python: download sdist + setuptools build_wheel IN-PROCESS ===\n");
	lucas_state_t *bx = orch_demo_acquire("egress_pipbuild");
	if (!bx)
		return;
	sotbox_spawn_set_envp_next(EGRESS_PY_ENVP);
	int rc = sotbox_spawn_into(bx,
	    elf,
	    sz,
	    PYARGV,
	    /*tier=*/FUNCTOR_TIER_EGRESS,
	    /*pledge=*/0,
	    /*trusted=*/true);
	if (rc != 0) {
		printf("[egress-pipbuild] python spawn rc=%d · ABORT\n", rc);
		return;
	}
	demo->used[0] = true;
	orch_fault_loop(
	    orch_get_fault_ep()); /* run download+build+install to completion */
	demo->used[0] = false;
	g_egress_trusted_active = 0;
	printf(
	    "[egress-pipbuild] handler DONE alive=%d\n", sotbox_alive_count());
}
