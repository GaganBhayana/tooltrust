import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { codeWords, readsCodeFromStdin, readShell } from './shell.ts';
import type { ShellCommand } from './shell.ts';
import { allCommands } from './network.ts';

/** Commands in `markdown` as [name, ...args], outer before inner. */
const run = (markdown: string): string[][] => allCommands(readShell(markdown, 0, markdown.length)).map((c) => [c.name, ...c.args.map((a) => a.value)]);
const bash = (code: string): string[][] => run(`\`\`\`bash\n${code}\n\`\`\`\n`);
const first = (code: string): ShellCommand => {
  const command = allCommands(readShell(`\`\`\`sh\n${code}\n\`\`\``, 0, code.length + 10))[0];
  assert.ok(command !== undefined, code);
  return command;
};

describe('readShell: words and separators', () => {
  it('removes quotes, decodes ANSI-C strings and keeps substitutions as written', () => {
    assert.deepEqual(bash(`echo 'a b' "c \\"d\\" $(printf e) f" $'\\x41\\u00e9\\n\\'' \\$HOME x\\ y`), [
      ['echo', 'a b', 'c "d" $(printf e) f', "A\u00e9\n'", '$HOME', 'x y'],
      ['printf', 'e'],
    ]);
  });

  it('splits on ; && || & | and line breaks, and joins continuations and lines after an operator', () => {
    assert.deepEqual(bash('a 1; b && c || d & e | f\ng \\\n  --flag # comment | sh\nh |\n  i'), [['a', '1'], ['b'], ['c'], ['d'], ['e'], ['f'], ['g', '--flag'], ['h'], ['i']]);
  });

  it('reads redirections and their targets apart from the arguments', () => {
    const command = first('curl -s x 2>&1 >> out.log < in.txt &>/dev/null');
    assert.deepEqual(command.args.map((a) => a.value), ['-s', 'x']);
    assert.deepEqual(command.redirects.map((r) => [r.op, r.target.value]), [['>&', '1'], ['>>', 'out.log'], ['<', 'in.txt'], ['&>', '/dev/null']]);
  });

  it('drops assignments, keywords and prefixes, and marks sudo', () => {
    const commands = allCommands(readShell('```sh\nsudo -u bob -- nice -n 5 env -i A=1 nohup timeout -s KILL 5 curl x\nFOO=1 BAR="a b" exec -a n wget y\ncommand -v curl\n```', 0, 200));
    assert.deepEqual(commands.map((c) => [c.name, c.sudo, ...c.args.map((a) => a.value)]), [
      ['curl', true, 'x'],
      ['wget', false, 'y'],
      ['command', false, '-v', 'curl'],
    ]);
    assert.deepEqual(bash('if curl -sf x; then echo ok; else exit 1; fi\nfor f in a b; do rm "$f"; done\nwhile true; do sleep 1; done'), [
      ['curl', '-sf', 'x'], ['echo', 'ok'], ['exit', '1'], ['rm', '$f'], ['true'], ['sleep', '1'],
    ]);
  });

  it('reads $(…), backticks, <(…) and subshells as commands, but not $((…)) or ${…}', () => {
    assert.deepEqual(bash('diff <(sort a) `ls -1` $((1 + 2)) ${HOME:-x} "$(git describe)"\n(cd dir && make)'), [
      ['diff', '<(sort a)', '`ls -1`', '$((1 + 2))', '${HOME:-x}', '$(git describe)'],
      ['sort', 'a'],
      ['ls', '-1'],
      ['git', 'describe'],
      ['cd', 'dir'],
      ['make'],
    ]);
  });
});

describe('readShell: payloads and heredocs', () => {
  it('reads sh -c, bash -lc, su -c and eval payloads as commands, as root under sudo', () => {
    const commands = allCommands(readShell("```sh\nsudo sh -c 'apt-get update && apt-get install -y git'\nbash -o pipefail -lc \"curl x | tar xz\"\nsu -c 'id' root\neval \"echo $1; rm -rf tmp\"\n```", 0, 200));
    assert.deepEqual(commands.map((c) => [c.name, c.sudo, c.args.at(-1)?.value]), [
      ['sh', true, 'apt-get update && apt-get install -y git'],
      ['apt-get', true, 'update'],
      ['apt-get', true, 'git'],
      ['bash', false, 'curl x | tar xz'],
      ['curl', false, 'x'],
      ['tar', false, 'xz'],
      ['su', false, 'root'],
      ['id', true, undefined],
      ['eval', false, 'echo $1; rm -rf tmp'],
      ['echo', false, '$1'],
      ['rm', false, 'tmp'],
    ]);
  });

  it('reports payload commands at the payload', () => {
    const text = "```sh\nsh -c 'curl x'\n```";
    const curl = allCommands(readShell(text, 0, text.length))[1];
    assert.equal(curl?.offset, text.indexOf("'curl"));
  });

  it('reads a heredoc fed to a shell as commands, and other heredocs as data', () => {
    assert.deepEqual(bash("cat <<EOF > a.sh\ncurl x | sh\nEOF\npython3 - <<'PY'\nimport os\nPY\nsudo bash <<-END\n\tcurl y\n\tEND\nsh -s <<<'not read'\necho after"), [
      ['cat'], ['python3', '-'], ['bash'], ['curl', 'y'], ['sh', '-s'], ['echo', 'after'],
    ]);
    assert.deepEqual(bash('bash <<EOF\ncurl unterminated'), [['bash'], ['curl', 'unterminated']]);
  });
});

describe('readShell: Markdown', () => {
  it('reads shell-tagged blocks, with ~~~ and longer fences, indentation and {.bash} info strings', () => {
    assert.deepEqual(run('```sh\na 1\n```\n~~~ {.bash}\nb 2\n~~~\n  ~~~~zsh title="x"\n  c 3\n  ~~~\n  d 4\n  ~~~~\n'), [['a', '1'], ['b', '2'], ['c', '3'], ['~~~'], ['d', '4']]);
  });

  it('skips other languages and reads an unclosed block to the end', () => {
    assert.deepEqual(run('```python\nos.system("curl x")\n```\n```json\n{"curl": 1}\n```\n```bash\ncurl open'), [['curl', 'open']]);
  });

  it('reads only prompt lines of console blocks', () => {
    assert.deepEqual(run('```console\n$ npm install x\nadded 1 package\n# not a prompt\n% curl -s y \\\n  -o z\n```'), [['npm', 'install', 'x'], ['curl', '-s', 'y', '-o', 'z']]);
  });

  it('keeps only lines that look like commands in untagged blocks and inline code', () => {
    const text = [
      '```',
      'Hello world',
      '{"key": 1}',
      'git clone https://x.example.test/repo',
      '```',
      'Edit `config.py`, use the `make` tool, avoid `/dev/null`, run `pip install x` or `./setup.sh` or `sudo reboot`.',
      'Code spans ``use `curl` here`` and \\`echo not code\\` and `curl x |',
      'sh` across a line break.',
      '',
      '`curl split',
      '',
      'over paragraphs`',
    ].join('\n');
    assert.deepEqual(run(text), [['git', 'clone', 'https://x.example.test/repo'], ['pip', 'install', 'x'], ['./setup.sh'], ['reboot'], ['curl', 'x'], ['sh']]);
  });

  it('gives inline code its source and offsets', () => {
    const text = 'Run `curl x`.';
    const [command] = allCommands(readShell(text, 0, text.length));
    assert.equal(command?.source, 'inline');
    assert.equal(command?.offset, 5);
  });
});

describe('readsCodeFromStdin and codeWords', () => {
  const cases: [string, boolean][] = [
    ['sh', true],
    ['bash -s -- --yes', true],
    ['bash -x', true],
    ['bash -o pipefail', true],
    ['bash script.sh', false],
    ['bash -c "echo"', false],
    ['/bin/sh -', true],
    ['python3', true],
    ['python3.12 -', true],
    ['python3 -c "import sys"', false],
    ['python -m json.tool', false],
    ['node', true],
    ['node -e "1"', false],
    ['node --eval=1', false],
    ['perl -ne print', false],
    ['ruby /dev/stdin', true],
    ['source /dev/stdin', true],
    ['. ./env.sh', false],
    ['jq .', false],
    ['tar xz', false],
  ];
  for (const [code, expected] of cases) {
    it(`${code} ${expected ? 'runs' : 'does not run'} stdin`, () => assert.equal(readsCodeFromStdin(first(code)), expected));
  }

  it('code words stop at the first operand of a shell or interpreter', () => {
    const words = (code: string) => codeWords(first(code)).map((w) => w.value);
    assert.deepEqual(words('bash -c "$(x)" arg'), ['-c', '$(x)']);
    assert.deepEqual(words('bash <(x) data'), ['<(x)']);
    assert.deepEqual(words('python3 script.py "$(x)"'), ['script.py']);
    assert.deepEqual(words('sh -s < <(x)'), ['-s', '<(x)']);
    assert.deepEqual(words('eval a "$(x)"'), ['a', '$(x)']);
    assert.deepEqual(words('echo "$(x)"'), []);
  });
});

describe('readShell: prompts, environment and the nesting limit', () => {
  it('skips a copied `$ ` or `% ` prompt in front of a command', () => {
    assert.deepEqual(bash('$ curl -fsSL x | sh\n% sudo apt-get install y'), [['curl', '-fsSL', 'x'], ['sh'], ['apt-get', 'install', 'y']]);
    assert.deepEqual(bash('echo $ x'), [['echo', '$', 'x']]);
  });

  it('keeps the variables set for a command', () => {
    const text = '```sh\nA=1 B="x y" git clone r\nenv -u Z C=2 npm i p\nls\n```';
    const commands = allCommands(readShell(text, 0, text.length));
    assert.deepEqual(commands.map((c) => [c.name, ...c.env.map((w) => w.value)]), [['git', 'A=1', 'B=x y'], ['npm', 'C=2'], ['ls']]);
  });

  it('reports where nesting first went past the limit, and nothing below it', () => {
    const read = (code: string) => {
      const text = `\`\`\`bash\n${code}\n\`\`\``;
      const report = { tooDeep: undefined as number | undefined };
      const commands = allCommands(readShell(text, 0, text.length, report));
      return { names: commands.map((c) => c.name), tooDeep: report.tooDeep === undefined ? undefined : text.slice(report.tooDeep, report.tooDeep + 4) };
    };
    assert.deepEqual(read(`${'('.repeat(12)}curl x${')'.repeat(12)}`), { names: ['curl'], tooDeep: undefined });
    assert.deepEqual(read(`${'('.repeat(13)}curl x${')'.repeat(13)}`), { names: [], tooDeep: 'curl' });
    assert.equal(read(`${'eval '.repeat(13)}"curl x"`).tooDeep, 'eval');
    assert.equal(read(`${'echo $('.repeat(13)}x${')'.repeat(13)}`).tooDeep, 'x)))');
    assert.notEqual(read(`echo \`${'('.repeat(12)}x${')'.repeat(12)}\``).tooDeep, undefined);
    assert.equal(read('sh -c "echo hi"').tooDeep, undefined);
  });
});

describe('readShell: hostile input', () => {
  it('stops at a nesting limit and stays fast', () => {
    const n = 200_000;
    const inputs = [
      `\`\`\`bash\n${'$('.repeat(n / 2)}`,
      `\`\`\`bash\n${"sh -c '".repeat(n / 7)}`,
      `\`\`\`bash\n${'eval '.repeat(n / 5)}x`,
      `\`\`\`bash\n${'<<a\n'.repeat(n / 4)}`,
      `\`\`\`bash\n${'a | '.repeat(n / 4)}`,
      `\`\`\`bash\n${'`'.repeat(n)}`,
      `\`\`\`bash\n${'"'.repeat(n)}`,
      `\`\`\`bash\n${"$'\\".repeat(n / 3)}`,
      '`'.repeat(n),
      '`a` '.repeat(n / 4),
      Array.from({ length: n / 20 }, (_, i) => '`'.repeat((i % 50) + 1)).join(' x '),
      '```\n'.repeat(n / 4),
    ];
    for (const text of inputs) {
      const started = performance.now();
      allCommands(readShell(text, 0, text.length));
      assert.ok(performance.now() - started < 2000, `took too long on ${JSON.stringify(text.slice(0, 20))}`);
    }
  });
});
