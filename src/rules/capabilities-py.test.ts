import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { JS_CAPABILITY_RULES } from './capabilities-js.ts';
import { MAX_PY_SOURCE_LENGTH, PY_CAPABILITY_RULES, PY_TOO_LONG_RULE, scanPyCapabilities } from './capabilities-py.ts';

/** `rule@line` for each finding, in report order. */
const hits = (source: string) => scanPyCapabilities(source).map((f) => `${f.ruleId}@${f.evidence.line}`);

// Source snippets are inert test strings; nothing here is executed.
const DETECTED: readonly { name: string; source: string; expected: readonly string[] }[] = [
  { name: 'import subprocess', source: "import subprocess\nsubprocess.run(['ls'])", expected: ['capability.shell@1', 'capability.shell@2'] },
  { name: 'import alias', source: "import subprocess as sp\n\nsp.Popen(cmd, shell=True)", expected: ['capability.shell@1', 'capability.shell@3'] },
  { name: 'from import alias', source: "from subprocess import run as r\nr('ls')", expected: ['capability.shell@1', 'capability.shell@2'] },
  { name: 'parenthesised from import', source: "from os import (\n    path,\n    system as run,\n)\nrun('x')", expected: ['capability.shell@3', 'capability.shell@5'] },
  { name: 'os.system', source: "import os\nos.system('ls')", expected: ['capability.shell@2'] },
  { name: 'from os import system', source: "from os import system\nsystem('ls')", expected: ['capability.shell@1', 'capability.shell@2'] },
  { name: 'import os.path binds os', source: "import os.path\nos.path.join(a, b)\nos.popen(cmd)", expected: ['capability.shell@3'] },
  { name: 'os.exec and os.spawn families', source: "import os\nos.execvp('sh', args)\nos.spawnlp(os.P_WAIT, 'ls')", expected: ['capability.shell@2', 'capability.shell@3'] },
  { name: 'pty.spawn', source: "import pty\npty.spawn('/bin/sh')", expected: ['capability.shell@1', 'capability.shell@2'] },
  { name: 'asyncio subprocess', source: 'import asyncio\nawait asyncio.create_subprocess_shell(cmd)', expected: ['capability.shell@2'] },
  { name: 'star import', source: "from os import *\nsystem('x')", expected: ['capability.shell@2'] },
  { name: 'import as the last line', source: 'x = 1\n\nimport os, subprocess', expected: ['capability.shell@3'] },
  { name: 'import inside try', source: 'try: import subprocess\nexcept ImportError: pass', expected: ['capability.shell@1'] },
  { name: 'eval', source: 'x = 1\neval(code)', expected: ['capability.eval@2'] },
  { name: 'exec and compile', source: "exec(src)\ncode = compile(src, 'f', 'exec')", expected: ['capability.eval@1', 'capability.eval@2'] },
  { name: 'eval passed as a value', source: 'run = eval', expected: ['capability.eval@1'] },
  { name: 'eval through __builtins__', source: "__builtins__.eval(a)\n__builtins__['exec'](b)\n__builtins__.__dict__['eval'](c)", expected: ['capability.eval@1', 'capability.eval@2', 'capability.eval@3'] },
  { name: 'getattr with a literal name', source: "getattr(__builtins__, 'eval')(x)\nimport os\ngetattr(os, 'system')('id')", expected: ['capability.shell@3', 'capability.eval@1'] },
  { name: 'NFKC-equivalent identifier', source: 'ｅｖａｌ(x)\n𝐞𝐱𝐞𝐜(y)', expected: ['capability.eval@1', 'capability.eval@2'] },
  { name: 'runpy', source: "import runpy\nrunpy.run_path('x.py')", expected: ['capability.eval@1', 'capability.eval@2'] },
  { name: 'open for writing', source: "open(p, 'w')\nopen(p, mode='a+')\nopen(p, 'x')\nopen(p, 'r+b')", expected: ['capability.fs-write@1', 'capability.fs-write@2', 'capability.fs-write@3', 'capability.fs-write@4'] },
  { name: 'open with a computed mode', source: 'open(p, mode)\nopen(*args)', expected: ['capability.fs-write@1', 'capability.fs-write@2'] },
  { name: 'open mode from adjacent literals', source: "open(p, 'w' 'b')", expected: ['capability.fs-write@1'] },
  { name: 'io, codecs and tarfile open', source: "import io, tarfile\nio.open(p, 'wb')\ntarfile.open(p, 'w:gz')", expected: ['capability.fs-write@2', 'capability.fs-write@3'] },
  { name: 'pathlib writes', source: "import pathlib\npathlib.Path('a').write_text(s)\nPath('b').open('w')\np.unlink()", expected: ['capability.fs-write@2', 'capability.fs-write@3', 'capability.fs-write@4'] },
  { name: 'os and shutil file changes', source: 'import os, shutil\nshutil.rmtree(d)\nos.remove(p)\nfd = os.open(p, os.O_WRONLY | os.O_CREAT)', expected: ['capability.fs-write@2', 'capability.fs-write@3', 'capability.fs-write@4'] },
  { name: 'requests', source: 'import requests\nrequests.post(url, json=data)', expected: ['capability.network@1', 'capability.network@2'] },
  { name: 'httpx alias', source: 'import httpx as h\nh.get(url)', expected: ['capability.network@1', 'capability.network@2'] },
  { name: 'urllib.request', source: 'from urllib.request import urlopen\nurlopen(url)', expected: ['capability.network@1', 'capability.network@2'] },
  { name: 'urllib then urllib.request', source: 'import urllib.parse\nimport urllib\nurllib.request.urlopen(url)', expected: ['capability.network@3'] },
  { name: 'socket', source: 'import socket\ns = socket.create_connection((host, 80))', expected: ['capability.network@1', 'capability.network@2'] },
  { name: 'aiohttp and http.client', source: 'import aiohttp\nfrom http import client', expected: ['capability.network@1', 'capability.network@2'] },
  { name: 'os.environ', source: "import os\ntoken = os.environ['TOKEN']\nhome = os.environ.get('HOME')", expected: ['capability.env-read@2', 'capability.env-read@3'] },
  { name: 'os.getenv and putenv', source: "import os\nos.getenv('KEY')\nos.putenv('A', 'b')", expected: ['capability.env-read@2', 'capability.env-read@3'] },
  { name: 'from os import environ', source: "from os import environ as env\nenv['K']", expected: ['capability.env-read@1', 'capability.env-read@2'] },
  { name: 'computed __import__', source: 'mod = __import__(name)', expected: ['capability.dynamic-load@1'] },
  { name: 'computed import_module', source: 'import importlib\nimportlib.import_module(name)', expected: ['capability.dynamic-load@2'] },
  { name: 'import_module alias', source: 'from importlib import import_module as im\nim(plugin)', expected: ['capability.dynamic-load@2'] },
  { name: 'import_module of an f-string', source: "import importlib\nimportlib.import_module(f'plugins.{name}')", expected: ['capability.dynamic-load@2'] },
  { name: 'import_module of a non-literal expression', source: "import importlib\nimportlib.import_module('sub' + 'process')", expected: ['capability.dynamic-load@2'] },
  { name: 'literal import_module loads the module', source: "import importlib\nimportlib.import_module('subprocess')", expected: ['capability.shell@2'] },
  { name: 'literal __import__ with escapes', source: "__import__('sub\\x70rocess')", expected: ['capability.shell@1'] },
  { name: '__import__ result used', source: "__import__('os').system('id')", expected: ['capability.shell@1'] },
  { name: '__import__ bound to a name', source: "os = __import__('os')\nos.system('id')", expected: ['capability.shell@2'] },
  { name: 'import_module passed as a value', source: 'import importlib\nload = importlib.import_module', expected: ['capability.dynamic-load@2'] },
  { name: 'getattr on a module with a computed name', source: 'import os\ngetattr(os, attr)(arg)', expected: ['capability.dynamic-load@2'] },
  { name: 'loading from a file path', source: "import importlib.util\nspec = importlib.util.spec_from_file_location('m', path)", expected: ['capability.dynamic-load@2'] },
  { name: 'f-string field is code', source: "import os\nmsg = f\"{os.system('id')} done\"", expected: ['capability.shell@2'] },
  { name: 'nested f-strings (3.12)', source: 'x = f"{f"{f"{eval(s)}"}"}"', expected: ['capability.eval@1'] },
  { name: 'quote as format-spec fill', source: "f\"{x:'>10}\"; eval(s)", expected: ['capability.eval@1'] },
  { name: 'backslash before a field', source: 'f"\\{eval(s)}"', expected: ['capability.eval@1'] },
  { name: 'CRLF line endings', source: "import os\r\n# eval(x)\r\nk = os.environ['K']\r\neval(s)", expected: ['capability.eval@4', 'capability.env-read@3'] },
  { name: 'lone CR line endings', source: 'a = 1\reval(x)', expected: ['capability.eval@2'] },
  { name: 'after a multi-line string', source: 's = """\nos.system\n"""; eval(q)\nexec(r)', expected: ['capability.eval@3', 'capability.eval@4'] },
  { name: 'after a line continuation', source: 'x = 1 + \\\n    2; eval(y)', expected: ['capability.eval@2'] },
  { name: 'escaped quote in a format spec', source: "x = f'{x:\\'}'''\nimport subprocess\neval(code)\nz = ''''''", expected: ['capability.shell@2', 'capability.eval@3'] },
  { name: 'reference in grouping brackets', source: "import os\n(os).system('id')\nreturn ((__builtins__)).eval(x)\n(open)(p, 'w')", expected: ['capability.shell@2', 'capability.eval@3', 'capability.fs-write@4'] },
  { name: 'sys.modules with a literal name', source: "import sys\nsys.modules['subprocess'].run('id')\nsys.modules['os'].environ", expected: ['capability.shell@2', 'capability.env-read@3'] },
  { name: 'sys.modules with a computed name', source: "from sys import modules\nmodules[name].run('id')", expected: ['capability.dynamic-load@2'] },
  { name: 'relative import_module with a literal package', source: "import importlib\nimportlib.import_module('.request', package='urllib')\nimportlib.import_module('..client', 'http.x')", expected: ['capability.network@2', 'capability.network@3'] },
  { name: 'relative import_module with a computed package', source: "import importlib\nimportlib.import_module('.run', pkg)", expected: ['capability.dynamic-load@2'] },
  { name: '__import__ with a literal fromlist', source: "__import__('http', fromlist=['client'])\n__import__('urllib', None, None, ('request',))", expected: ['capability.network@1', 'capability.network@2'] },
  { name: '__import__ with a computed fromlist', source: "__import__('os', fromlist=names)", expected: ['capability.dynamic-load@1'] },
  { name: 'plain assignment aliases', source: "import os, importlib\no = os\nim = importlib\nb = __builtins__\no.system('id')\nim.import_module(x)\nb.eval(s)\ng = getattr\ng(o, 'popen')(c)", expected: ['capability.shell@5', 'capability.shell@9', 'capability.eval@7', 'capability.dynamic-load@6'] },
  { name: 'alias used above its assignment', source: "def f():\n    o.system('id')\nimport os\no = os", expected: ['capability.shell@2'] },
  { name: 'nested import does not hide a module', source: "import os\ndef _():\n    import json as os\nos.system('id')", expected: ['capability.shell@4'] },
  { name: 'nested import does not hide a builtin', source: "def _():\n    from json import loads as eval\neval(payload)", expected: ['capability.eval@3'] },
  { name: 'top-level import after a use does not hide a builtin', source: 'eval(payload)\nfrom .s import eval', expected: ['capability.eval@1'] },
  { name: 'del brings back a shadowed builtin', source: 'from json import loads as eval\ndel x, eval\neval(payload)', expected: ['capability.eval@2', 'capability.eval@3'] },
  // TT-005b: deserialisers that run code, ctypes, namespace lookups and value aliases.
  { name: 'pickle and marshal loads', source: "import pickle, marshal\nobj = pickle.loads(data)\npickle.Unpickler(f).load()\nexec(marshal.loads(blob))", expected: ['capability.eval@2', 'capability.eval@3', 'capability.eval@4'] },
  { name: 'pickle loads through an import alias', source: 'from pickle import loads as unpack\nimport dill as d\nunpack(b)\nd.load(f)', expected: ['capability.eval@1', 'capability.eval@3', 'capability.eval@4'] },
  { name: 'shelve, joblib and pandas pickles', source: "import shelve, joblib\nimport pandas as pd\ndb = shelve.open(p)\nm = joblib.load(p)\ndf = pd.read_pickle(p)", expected: ['capability.eval@3', 'capability.eval@4', 'capability.eval@5'] },
  { name: 'ctypes library loads', source: "import ctypes\nlibc = ctypes.CDLL('libc.so.6')\nk = ctypes.windll.kernel32\nctypes.cdll.LoadLibrary(p)", expected: ['capability.dynamic-load@2', 'capability.dynamic-load@3', 'capability.dynamic-load@4'] },
  { name: 'ctypes star import and raw function pointers', source: 'from ctypes import *\nCDLL(None).system(cmd)\nCFUNCTYPE(c_int)(addr)()', expected: ['capability.dynamic-load@2', 'capability.dynamic-load@3'] },
  { name: 'ctypes.pythonapi', source: "import ctypes\nctypes.pythonapi.PyRun_SimpleString(b'x')", expected: ['capability.eval@2'] },
  { name: 'vars() lookups', source: "vars(__builtins__)['eval'](x)\nimport os\nvars(os)['system']('id')\nvars(os).get('popen')(c)", expected: ['capability.shell@3', 'capability.shell@4', 'capability.eval@1'] },
  { name: 'globals() lookups', source: "globals()['__builtins__']['exec'](s)\ng = globals()['__builtins__'].get('eval')\nimport os\nglobals()['os'].system('id')", expected: ['capability.shell@4', 'capability.eval@1', 'capability.eval@2'] },
  { name: 'mapping .get with a literal name', source: "__builtins__.get('eval')(x)\nimport os\nos.__dict__.get('system')('id')", expected: ['capability.shell@3', 'capability.eval@1'] },
  { name: 'sys.modules.get with a literal name', source: "import sys\nsys.modules.get('subprocess').run(c)\nsys.modules.get('os', None).system(c)\nfrom sys import modules as m\nm.get('requests').get(u)", expected: ['capability.shell@2', 'capability.shell@3', 'capability.network@5'] },
  { name: 'mapping lookups with a computed name', source: "import sys, os\nsys.modules.get(name).run(c)\nvars(os)[attr](x)\n__builtins__.get(fn)(y)\n__builtins__[fn](z)\nos.__dict__[attr](w)", expected: ['capability.dynamic-load@2', 'capability.dynamic-load@3', 'capability.dynamic-load@4', 'capability.dynamic-load@5', 'capability.dynamic-load@6'] },
  // TT-005c: value aliases bind in their scope, so the call site is reported as well.
  { name: 'value alias reported where assigned', source: "import subprocess\nrun = subprocess.run\n\ndef f():\n    run(['ls'])", expected: ['capability.shell@1', 'capability.shell@2', 'capability.shell@5'] },
  { name: 'value alias through an import alias', source: 'import requests as r\nget = r.get\nget(url)\nfrom urllib import request\nfetch = request.urlopen\nfetch(u)', expected: ['capability.network@1', 'capability.network@2', 'capability.network@3', 'capability.network@4', 'capability.network@5', 'capability.network@6'] },
  { name: 'value alias called above its assignment', source: "def f():\n    sh(['id'])\nimport subprocess as sp\nsh = sp.check_output", expected: ['capability.shell@2', 'capability.shell@3', 'capability.shell@4'] },
  { name: 'module assigned to a name', source: "import subprocess\np = subprocess\np.check_output(c)\nq = p\nq.Popen(c)", expected: ['capability.shell@1', 'capability.shell@3', 'capability.shell@5'] },
  { name: 'module alias through a lookup', source: "import sys\nm = sys.modules.get('subprocess')\nm.run(c)\nb = globals()['__builtins__']\nb.get('eval')(x)", expected: ['capability.shell@3', 'capability.eval@5'] },
  { name: 'value alias through a lookup', source: "import sys, os\nrun = sys.modules.get('subprocess').run\nsh = vars(os)['system']\nsp = getattr(os, 'popen')\nrun(c)\nsh(c)\nsp(c)", expected: ['capability.shell@2', 'capability.shell@3', 'capability.shell@4', 'capability.shell@5', 'capability.shell@6', 'capability.shell@7'] },
  { name: 'starred lookup keys are computed', source: "import sys, os\nsys.modules.get(*names).run(c)\n__builtins__.get(*a)(x)\ngetattr(os, *a)('id')", expected: ['capability.dynamic-load@2', 'capability.dynamic-load@3', 'capability.dynamic-load@4'] },
  { name: 'value alias never called', source: 'import subprocess\nPIPE = subprocess.PIPE\nrun = subprocess.run\nself.run(x)\ndef run(): pass', expected: ['capability.shell@1'] },
];

const IGNORED: readonly { name: string; source: string }[] = [
  { name: 'comment', source: "# import subprocess; os.system('x'); eval(y)\nx = 1" },
  { name: 'docstring', source: 'def f():\n    """Calls subprocess.run and os.environ.\n\n    eval(x) is not used.\n    """\n    return 1' },
  { name: 'single- and double-quoted strings', source: "help = 'run eval(x) or os.system(y)'\nmore = \"requests.get(url)\"" },
  { name: 'raw, bytes and f-string text', source: "a = r'eval(x)'\nb = b'exec(y)'\nc = f'{n} calls eval(z)'\nd = rb'''os.system'''" },
  { name: 'escaped braces in an f-string', source: "x = f'{{eval(s)}}'" },
  { name: 'method look-alikes', source: 'model.eval()\nself.exec(x)\nre.compile(p)\nclient.open(url)\nsession.environ' },
  { name: 'identifier look-alikes', source: 'evaluate(x)\nexecutor.submit(f)\ncompiled = 1\nopener(p)' },
  { name: 'definitions and keyword arguments', source: 'def eval(self): pass\nclass exec: pass\nrun(exec=True, eval=False)' },
  { name: 'open for reading', source: "open(p)\nopen(p, 'r')\nopen(p, 'rb')\nopen(p, encoding='utf-8')\nopen(p, mode='rt')" },
  { name: 'open shadowed by a relative import', source: "from .storage import open\nopen(p, 'w')" },
  { name: 'compile shadowed by a top-level import', source: "\ufefffrom re import compile\nPATTERN = compile(r'x')" },
  { name: 'relative import of a look-alike name', source: 'from . import subprocess\nsubprocess.run(x)' },
  { name: 'pathlib methods without pathlib', source: "p.write_text(s)\nnode.unlink()\nPath('a').mkdir()" },
  { name: 'open method with a non-mode argument', source: "import webbrowser\nwebbrowser.open('www.example.com')\nzf.open(name)" },
  { name: 'unimported module names', source: "os.system('x')\nrequests.get(u)\nsubprocess.run(c)" },
  { name: 'harmless imports', source: 'import os\nimport os.path\nimport urllib.parse\nfrom importlib import import_module\nimport json' },
  { name: 'literal import of a harmless module', source: "import importlib\nimportlib.import_module('json')\n__import__('os.path')" },
  { name: 'yield from and raise from', source: 'yield from os.system\nraise Error from err' },
  { name: 'getattr on a plain object', source: 'getattr(self, name)()\ngetattr(obj, attr)' },
  { name: 'call brackets are not grouping', source: "import os\nf(os).system('x')\nprint(os).environ" },
  { name: 'sys.modules for the running module', source: 'import sys\nthis = sys.modules[__name__]' },
  { name: 'harmless aliases', source: 'import os\npath = os.path\njoin = path.join\nx = y\ny = x\njoin(a, b)' },
  { name: '__import__ fromlist of harmless names', source: "__import__('os.path', fromlist=['join'])\n__import__('json', fromlist=None)" },
  { name: 'pickle and marshal dumps', source: 'import pickle, marshal\nb = pickle.dumps(obj)\npickle.dump(obj, f)\nmarshal.dumps(code)\njson.loads(s)\nyaml.safe_load(s)' },
  { name: 'ctypes types and helpers', source: "import ctypes\nfrom ctypes.util import find_library\nx = ctypes.c_int(3)\nctypes.sizeof(x)\nfind_library('c')\nclass P(ctypes.Structure): pass" },
  { name: 'vars and globals of plain names', source: "vars(self)['eval']\nvars()['x']\nconfig.get('eval')\nglobals()['VERSION']\nglobals()[name]\nglobals().get('handler')()" },
  { name: 'sys.modules.get for the running module', source: 'import sys\nthis = sys.modules.get(__name__)\nmod = sys.modules.get(cls.__module__)' },
  { name: 'mapping lookups on plain objects', source: "self.__dict__[k]\ncache.get(key)()\nd = vars(obj)\nd[name]" },
  { name: 'aliases of lookups on plain objects', source: "import sys\nthis = sys.modules.get(__name__)\nthis.run(c)\nrun = settings.get('run')\nrun()\nh = vars(self)['handler']\nh()" },
  { name: 'starred lookups on plain objects', source: "d.get(*a)\ngetattr(self, *a)\nconfig.__dict__.get(*keys)" },
  { name: 'unclosed string hides nothing after its line', source: "x = 'unclosed\ny = 1" },
  { name: 'empty input', source: '' },
];

/** TT-005c: for each kind of scope, a capability that the scope rules keep and a look-alike they clear. */
const SCOPES: readonly { name: string; detected: string; expected: readonly string[]; lookAlike: string; lookAlikeExpected?: readonly string[] }[] = [
  {
    name: 'function: an import shadows a builtin only there',
    detected: "def f():\n    from py_compile import compile\n    compile(src)\ncompile(src, 'f', 'exec')",
    expected: ['capability.eval@4'],
    lookAlike: 'def f():\n    from py_compile import compile\n    compile(src)',
  },
  {
    name: 'function: an import shadows a module only there',
    detected: "import os\ndef f():\n    import json as os\n    os.system('x')\nos.system('y')",
    expected: ['capability.shell@5'],
    lookAlike: "import os\ndef f():\n    import json as os\n    os.system('x')",
  },
  {
    name: 'function: an assignment, loop, with or except target is local anywhere in it',
    detected: 'def f():\n    eval = make_evaluator()\n    return eval(expr)\neval(t)',
    expected: ['capability.eval@4'],
    lookAlike: "def f():\n    x = eval(e) if False else 0\n    eval = make_evaluator()\n    for open in openers:\n        open(p, 'w')\n    with ctx() as exec:\n        exec(x)\n    try:\n        pass\n    except E as compile:\n        compile(s)",
  },
  {
    name: 'function: an inline body is a scope',
    detected: 'def f(): from json import loads as eval; return eval(s)\neval(t)',
    expected: ['capability.eval@2'],
    lookAlike: 'async def f(): from json import loads as eval; return eval(s)',
  },
  {
    name: 'function: parameters keep the outer meaning, since a caller may pass the module',
    detected: "def run(os, cmd):\n    os.system(cmd)\nimport os\nrun(os, 'id')",
    expected: ['capability.shell@2'],
    lookAlike: "def f(os):\n    os.system(cmd)",
  },
  {
    name: 'nested function: free names resolve in the enclosing function',
    detected: 'def f():\n    import subprocess as sp\n    def g():\n        sp.run(c)',
    expected: ['capability.shell@2', 'capability.shell@4'],
    lookAlike: 'def outer():\n    from json import loads as eval\n    def inner():\n        return eval(s)',
  },
  {
    name: 'class body: an import hides a builtin in the body below it, not in methods',
    detected: "class A:\n    from re import compile\n    P = compile('x')\n    def m(self):\n        return compile(src, 'f', 'exec')",
    expected: ['capability.eval@5'],
    lookAlike: "class A:\n    from re import compile\n    P = compile('x')",
  },
  {
    name: 'class body: a use before the binding, or a conditional binding, keeps the builtin',
    detected: "class A:\n    P = compile(src, 'f', 'exec')\n    from re import compile\nclass B:\n    if X:\n        from re import compile\n    Q = compile(src, 'f', 'exec')",
    expected: ['capability.eval@2', 'capability.eval@7'],
    lookAlike: "class A: from re import compile; P = compile('x')",
  },
  {
    name: 'class body: a method name does not hide the builtin in other methods',
    detected: "class A:\n    def open(self, mode):\n        pass\n    def save(self):\n        open(p, 'w')",
    expected: ['capability.fs-write@5'],
    lookAlike: "class A:\n    def open(self, mode): pass\n    f = open('m', 'w')\n    exec = None\n    exec(y)",
  },
  {
    name: 'comprehension: class names are not visible inside it, except in the first iterable',
    detected: 'class A:\n    from json import loads as eval\n    xs = [eval(s) for s in data]',
    expected: ['capability.eval@3'],
    lookAlike: 'class A:\n    from json import loads as eval\n    ys = [s for s in eval(data)]',
  },
  {
    name: 'comprehension: its targets are local, free names come from outside',
    detected: 'def f():\n    import subprocess as sp\n    return [sp.run(c) for c in cmds]\nxs = [x for x in eval(src)]',
    expected: ['capability.shell@2', 'capability.shell@3', 'capability.eval@4'],
    lookAlike: "def f():\n    return [eval(x) for eval in fns] + [open(p, 'w') for open, p in pairs]",
  },
  {
    name: 'comprehension: := binds in the scope around it',
    detected: 'def f():\n    [(y := g) for g in h]\n    return eval(x)',
    expected: ['capability.eval@3'],
    lookAlike: 'def f():\n    [(eval := g) for g in h]\n    return eval(x)',
  },
  {
    name: 'global: the name means the module binding',
    detected: 'def f():\n    global os\n    import os\nos.system(x)',
    expected: ['capability.shell@4'],
    lookAlike: 'import json as os\ndef f():\n    global os\n    os.system(x)',
  },
  {
    name: 'nonlocal: the name means the enclosing function binding',
    detected: 'def outer():\n    import subprocess as sp\n    def inner():\n        nonlocal sp\n        sp.run(c)',
    expected: ['capability.shell@2', 'capability.shell@5'],
    lookAlike: 'def outer():\n    from json import loads as eval\n    def inner():\n        nonlocal eval\n        return eval(s)',
  },
  {
    name: 'value alias: binds in its scope and is reported where called',
    detected: 'import subprocess\ndef f():\n    run = subprocess.run\n    run(c)',
    expected: ['capability.shell@1', 'capability.shell@3', 'capability.shell@4'],
    lookAlike: 'import subprocess\ndef f():\n    run = subprocess.run\ndef g():\n    run = make_runner()\n    run(c)',
    lookAlikeExpected: ['capability.shell@1'],
  },
  {
    name: 'blocks: a body ends at the first line indented no deeper than its header',
    detected: '@dec\ndef f(\n  a,\n b=1):\n\tfrom json import loads as eval\n\teval(s)\n# c\n\teval(u)\neval(t)\nif X:\n    def g():\n        from json import loads as eval\n    pass\nelse:\n    eval(v)',
    expected: ['capability.eval@9', 'capability.eval@15'],
    lookAlike: 'def f():\n    x = (1 +\n2)\n    from json import loads as eval\n    eval(s)',
  },
  {
    name: 'blocks: a form feed resets the indent, as in CPython',
    detected: 'def f():\n    from json import loads as eval\n\feval(s)',
    expected: ['capability.eval@3'],
    lookAlike: 'def f():\n    from json import loads as eval\n\f    eval(s)',
  },
  {
    name: 'lambda: := binds in the lambda body, but a default runs around it',
    detected: 'import os\ndef f():\n    g = lambda: (eval := 0)\n    h = sorted(xs, key=lambda v: [(os := w) for w in v])\n    eval(s)\n    os.system(c)',
    expected: ['capability.shell@6', 'capability.eval@3', 'capability.eval@5'],
    lookAlike: 'def f():\n    g = lambda a=(eval := 0): a\n    h = (lambda: 0, (open := g))\n    eval(s)\n    open(p, "w")',
  },
  {
    name: 'assignment targets: not f-string fields or grouped attributes, but bracketed and starred names',
    detected: 'import os\ndef f():\n    s = f"{eval=}"\n    x, (os).y = 1, 2\n    eval(s)\n    os.system(c)',
    expected: ['capability.shell@6', 'capability.eval@5'],
    lookAlike: 'def f():\n    (a, eval) = 1, 2\n    [b, *open] = xs\n    *compile, = ys\n    eval(s)\n    open(p, "w")\n    compile(src, "f", "exec")',
  },
];

describe('scanPyCapabilities: scopes', () => {
  for (const c of SCOPES) {
    it(`${c.name} (detected)`, () => assert.deepEqual(hits(c.detected), c.expected));
    it(`${c.name} (look-alike)`, () => assert.deepEqual(hits(c.lookAlike), c.lookAlikeExpected ?? []));
  }
});

describe('scanPyCapabilities: detects capabilities with their line', () => {
  for (const c of DETECTED) it(c.name, () => assert.deepEqual(hits(c.source), c.expected));
});

describe('scanPyCapabilities: ignores comments, strings and look-alikes', () => {
  for (const c of IGNORED) it(c.name, () => assert.deepEqual(hits(c.source), []));
});

describe('scanPyCapabilities: findings', () => {
  it('carry path, offset, excerpt and the rule severity', () => {
    const [f] = scanPyCapabilities('x = 1\n  eval(code)  ', { path: 'pkg/server.py' });
    assert.deepEqual(f, {
      ruleId: 'capability.eval',
      severity: 'high',
      message: 'Runs code built at runtime: eval',
      evidence: { path: 'pkg/server.py', excerpt: 'eval(code)', offset: 8, line: 2 },
    });
  });

  it('name the real target behind an alias', () => {
    const messages = scanPyCapabilities("import subprocess as sp\nsp.run('ls')").map((f) => f.message);
    assert.deepEqual(messages, ['Runs commands or child processes: loads "subprocess"', 'Runs commands or child processes: sp.run (subprocess.run)']);
  });

  it('say where a value alias and a computed lookup come from', () => {
    const messages = scanPyCapabilities("import subprocess as sp\nrun = sp.run\nrun(c)\n__builtins__.__dict__.get(fn)(x)\n__builtins__.__dict__.get('eval')(y)").map((f) => f.message);
    assert.deepEqual(messages, [
      'Runs commands or child processes: loads "subprocess"',
      'Runs commands or child processes: run = sp.run (subprocess.run), called as run(…)',
      'Runs commands or child processes: run (subprocess.run)',
      'Runs code built at runtime: __builtins__.__dict__.get("eval") (builtins.eval)',
      'Loads a module from a computed name: __builtins__.__dict__.get(…) with a computed name',
    ]);
  });

  it('report one finding per rule per line and respect maxPerRule', () => {
    assert.equal(scanPyCapabilities('eval(a); eval(b)').length, 1);
    const many = Array.from({ length: 30 }, (_, i) => `eval(x${i})`).join('\n');
    assert.equal(scanPyCapabilities(many).length, 10);
    assert.equal(scanPyCapabilities(many, { maxPerRule: 3 }).length, 3);
    assert.throws(() => scanPyCapabilities('', { maxPerRule: 0 }), RangeError);
  });

  it('show untrusted module names safely', () => {
    const [f] = scanPyCapabilities("__import__('requests.\\u200b\\n')");
    assert.equal(f?.message, 'Makes network connections: loads "requests.<U+200B> "');
  });

  // The timeout turns a quadratic regression on these inputs into a failure instead of a hang.
  it('scan a large file and stay linear on pathological input', { timeout: 15_000 }, () => {
    const big = `${'def f(x):\n    """os.system in a docstring"""\n    return x  # eval\n'.repeat(20_000)}eval(z)\n`;
    assert.deepEqual(hits(big), ['capability.eval@60001']);
    const stars = `${Array.from({ length: 20_000 }, (_, i) => `from m${i} import *\n`).join('')}${'x '.repeat(80_000)}`;
    const aliases = `${'a = b\n'.repeat(150_000)}b = os\nimport os\n`;
    assert.equal(hits(aliases).length, 0);
    const chains = [
      'import os\nos' + '.a'.repeat(200_000),
      'import a' + '.a'.repeat(200_000),
      'import sys\nsys.modules' + "['a']".repeat(100_000),
      '__builtins__' + ".get('__dict__')".repeat(100_000),
      '__builtins__' + '.__dict__'.repeat(200_000),
      'globals()'.repeat(100_000),
      'vars(vars(' .repeat(50_000),
      `${'a = b.c\n'.repeat(100_000)}${'a()\n'.repeat(100_000)}`,
    ];
    for (const evil of ['open('.repeat(100_000), 'f"{'.repeat(100_000), '('.repeat(200_000), `'''${'a\\'.repeat(200_000)}`, 'a.'.repeat(300_000), stars, ...chains]) {
      assert.deepEqual(hits(evil), []);
    }
  });

  it('stay linear with many and deeply nested scopes', { timeout: 15_000 }, () => {
    const siblings = `${Array.from({ length: 20_000 }, (_, i) => `def f${i}():\n    from json import loads as eval\n    eval(s)\n`).join('')}eval(z)\n`;
    assert.deepEqual(hits(siblings), ['capability.eval@60001']);
    const deepDefs = `${Array.from({ length: 1400 }, (_, i) => `${' '.repeat(i)}def f(x):\n`).join('')}${' '.repeat(1400)}eval(x)\n`;
    assert.deepEqual(hits(deepDefs), ['capability.eval@1401']);
    const deepComps = `${'[a for a, b in '.repeat(40_000)}eval(x)${']'.repeat(40_000)}`;
    assert.deepEqual(hits(deepComps), ['capability.eval@1']);
    const waits = `${Array.from({ length: 50_000 }, (_, i) => `def g${i}():\n    a = b\n`).join('')}b = os\nimport os\n`;
    for (const evil of ['[(x for x in '.repeat(100_000), `f = ${'lambda a=1: '.repeat(100_000)}x`, `class A:\n${'    x = y\n'.repeat(200_000)}`, waits]) {
      assert.deepEqual(hits(evil), []);
    }
  });

  it('report text past the length limit', () => {
    const findings = scanPyCapabilities(`${' '.repeat(MAX_PY_SOURCE_LENGTH)}eval(x)`);
    assert.deepEqual(findings.map((f) => f.ruleId), [PY_TOO_LONG_RULE.id]);
  });

  it('use the same rule ids, severities and titles as the JavaScript rules', () => {
    const shape = (rules: typeof PY_CAPABILITY_RULES) => rules.map(({ id, capability, severity, title }) => ({ id, capability, severity, title }));
    assert.deepEqual(shape(PY_CAPABILITY_RULES), shape(JS_CAPABILITY_RULES));
    for (const rule of PY_CAPABILITY_RULES) assert.ok(rule.rationale.length > 0);
  });
});
