import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { fileRisks, fileWrites, scriptUses } from './files.ts';
import { readShell } from './shell.ts';

const read = (code: string) => {
  const text = `\`\`\`bash\n${code}\n\`\`\`\n`;
  return readShell(text, 0, text.length);
};
const writes = (code: string) => fileWrites(read(code)).map((w) => [w.command.name, w.action, w.target.value]);
const risks = (code: string) => {
  const pipelines = read(code);
  return fileRisks(fileWrites(pipelines), scriptUses(pipelines)).map((r) => [r.rule, r.severity, r.message]);
};
const scripts = (code: string, files?: readonly string[]) =>
  scriptUses(read(code), files).map((s) => [s.command.name, s.script.value, s.placed.place, s.ships ?? null]);

describe('fileWrites: what file commands write', () => {
  it('reads output redirections, on commands, subshells and bare redirections', () => {
    assert.deepEqual(writes('echo x >> ~/.bashrc'), [['echo', 'append', '~/.bashrc']]);
    assert.deepEqual(writes('echo x &> /tmp/log; echo y >| /tmp/a 2>>/tmp/err'), [
      ['echo', 'write', '/tmp/log'],
      ['echo', 'write', '/tmp/a'],
      ['echo', 'append', '/tmp/err'],
    ]);
    assert.deepEqual(writes('(cd x && make) > ~/build.log'), [['', 'write', '~/build.log']]);
    assert.deepEqual(writes('> ~/.profile'), [['', 'write', '~/.profile']]);
    assert.deepEqual(writes('cat <<EOF > ~/.zshrc\nexport A=1\nEOF'), [['cat', 'write', '~/.zshrc']]);
  });

  it('reads tee, cp, mv, ln, install and rsync targets', () => {
    assert.deepEqual(writes('cat k.pub | sudo tee -a ~/.ssh/authorized_keys /tmp/copy'), [
      ['tee', 'append', '~/.ssh/authorized_keys'],
      ['tee', 'append', '/tmp/copy'],
    ]);
    assert.deepEqual(writes('cp -r . ~/.claude/skills/mine'), [['cp', 'copy', '~/.claude/skills/mine']]);
    assert.deepEqual(writes('cp -t /usr/local/bin a b; mv --target-directory=../out c; cp -S .bak a /opt/a'), [
      ['cp', 'copy', '/usr/local/bin'],
      ['mv', 'move', '../out'],
      ['cp', 'copy', '/opt/a'],
    ]);
    assert.deepEqual(writes('ln -sf "$PWD/bin/tool" /usr/local/bin/tool'), [['ln', 'link', '/usr/local/bin/tool']]);
    assert.deepEqual(writes('install -m 0755 tool /usr/local/bin/; install -d ~/.config/app'), [
      ['install', 'install', '/usr/local/bin/'],
      ['install', 'create', '~/.config/app'],
    ]);
    assert.deepEqual(writes('rsync -a -e ssh dist/ /srv/www/'), [['rsync', 'copy', '/srv/www/']]);
  });

  it('reads deletes, creates and permission changes', () => {
    assert.deepEqual(writes('rm -rf ~/.cache/x /tmp/y -- -odd'), [
      ['rm', 'delete', '~/.cache/x'],
      ['rm', 'delete', '/tmp/y'],
    ]);
    assert.deepEqual(writes('mkdir -p -m 700 ~/.ssh; touch -d now /tmp/stamp'), [
      ['mkdir', 'create', '~/.ssh'],
      ['touch', 'create', '/tmp/stamp'],
    ]);
    assert.deepEqual(writes('chmod -R 600 ~/.ssh; sudo chown root:root /etc/x; chmod --reference=a /opt/b'), [
      ['chmod', 'chmod', '~/.ssh'],
      ['chown', 'chown', '/etc/x'],
      ['chmod', 'chmod', '/opt/b'],
    ]);
  });

  it('reads download, edit, unpack, clone and crontab targets', () => {
    assert.deepEqual(writes('curl -sSLo /tmp/x.tgz https://e.test/x; curl -fL --output ~/bin/t https://e.test/t; curl -c ~/jar https://e.test'), [
      ['curl', 'download', '/tmp/x.tgz'],
      ['curl', 'download', '~/bin/t'],
      ['curl', 'write', '~/jar'],
    ]);
    assert.deepEqual(writes('wget -qO "$HOME/.local/bin/tool" https://e.test/t; wget -P /opt/dl https://e.test/a; wget --output-document=/tmp/b https://e.test/b'), [
      ['wget', 'download', '$HOME/.local/bin/tool'],
      ['wget', 'download', '/opt/dl'],
      ['wget', 'download', '/tmp/b'],
    ]);
    assert.deepEqual(writes("sed -i 's/a/b/' ~/.zshrc; sed -i '' -e 's/a/b/' ~/.bashrc; sed -Ei.bak s/x/y/ /etc/hosts"), [
      ['sed', 'edit', '~/.zshrc'],
      ['sed', 'edit', '~/.bashrc'],
      ['sed', 'edit', '/etc/hosts'],
    ]);
    assert.deepEqual(writes('dd if=img of=/dev/sda bs=4M'), [['dd', 'write', '/dev/sda']]);
    assert.deepEqual(writes('tar -xzf a.tgz -C /usr/local; tar xzf b.tgz --directory=~/apps; tar czf ~/backup.tgz .; tar -cf /tmp/a.tar src'), [
      ['tar', 'unpack', '/usr/local'],
      ['tar', 'unpack', '~/apps'],
      ['tar', 'write', '~/backup.tgz'],
      ['tar', 'write', '/tmp/a.tar'],
    ]);
    assert.deepEqual(writes('unzip -o pkg.zip -d /opt/pkg'), [['unzip', 'unpack', '/opt/pkg']]);
    assert.deepEqual(writes('git -C . clone --depth 1 -b main https://e.test/r ~/code/r'), [['git', 'clone', '~/code/r']]);
    assert.deepEqual(writes('echo "* * * * * x" | crontab -'), [['crontab', 'crontab', 'crontab']]);
  });

  it('reads in-place edits by perl and ruby', () => {
    assert.deepEqual(writes("perl -pi -e 's/a/b/' ~/.bashrc ~/.zshrc"), [
      ['perl', 'edit', '~/.bashrc'],
      ['perl', 'edit', '~/.zshrc'],
    ]);
    assert.deepEqual(writes("perl -i.bak -I lib -pe 's/a/b/' /etc/hosts"), [['perl', 'edit', '/etc/hosts']]);
    // `-pie` is `-i` with the backup suffix `e`, so the first operand is the program.
    assert.deepEqual(writes('perl -pie fix.pl ~/.profile'), [['perl', 'edit', '~/.profile']]);
    assert.deepEqual(writes("ruby -i -pe 'sub(/a/, \"b\")' ~/.gitconfig"), [['ruby', 'edit', '~/.gitconfig']]);
    // Look-alikes: no `-i`, or `-i` inside the code.
    assert.deepEqual(writes("perl -ne 'print' ~/.bashrc; perl -e 'print -i' ~/.bashrc; perl -Mi -e 1 ~/.x; ruby -e 'x' ~/.bashrc"), []);
  });

  it('reads writes behind prefixes written as paths', () => {
    assert.deepEqual(writes('/usr/bin/sudo tee /etc/sudoers.d/x; /usr/bin/env FOO=1 /usr/bin/nohup cp x ~/.ssh/'), [
      ['tee', 'write', '/etc/sudoers.d/x'],
      ['cp', 'copy', '~/.ssh/'],
    ]);
    assert.equal(fileWrites(read('/usr/bin/sudo tee /etc/hosts'))[0]?.command.sudo, true);
  });

  it('reads option words as long as the SKILL.md without running out of stack', () => {
    const long = `tar -${'v'.repeat(190_000)}xf a.tar -C ~/.ssh`;
    assert.deepEqual(writes(long), [['tar', 'unpack', '~/.ssh']]);
    assert.deepEqual(writes(`tar ${'v'.repeat(190_000)} a b`), []);
  });

  it('finds writes inside `sh -c` payloads, substitutions and heredocs fed to a shell', () => {
    assert.deepEqual(writes(`sudo sh -c 'echo 127.0.0.1 x >> /etc/hosts'`), [['echo', 'append', '/etc/hosts']]);
    assert.deepEqual(writes('echo "$(cp a ~/b)"'), [['cp', 'copy', '~/b']]);
    assert.deepEqual(writes('bash <<EOF\nrm -f ~/.gitconfig\nEOF'), [['rm', 'delete', '~/.gitconfig']]);
  });

  it('ignores look-alikes: streams, descriptors, reads, paths inside the folder and unknown places', () => {
    const quiet = [
      'echo ok > /dev/null 2>&1',
      'make >&2; exec 3>&-; echo x 2>/dev/stderr',
      'cat < /etc/passwd; grep x /etc/hosts',
      'cp ~/.bashrc backup/; mv /tmp/x ./x; ln -s /usr/bin/python3 py',
      'echo x > out/log.txt; rm -rf build/ ./dist',
      'curl -o - https://e.test; curl -O https://e.test/a; wget -O - https://e.test | jq .',
      "sed 's/a/b/' ~/.bashrc; sed -e s/a/b/ /etc/hosts",
      'tar -xzf ~/a.tgz; tar -tf /tmp/a.tar; unzip /tmp/a.zip',
      'git clone https://e.test/r; git -C /opt/r pull',
      'crontab -l; crontab -lu bob',
      'rsync -a ./ host:/srv/www/; rsync -a ./ rsync://host/mod/',
      'echo x > "$OUT"; cp a "${DEST}/b"; echo x > $(mktemp)',
      'echo "rm -rf ~ > ~/.bashrc"',
    ];
    for (const code of quiet) assert.deepEqual(writes(code), [], code);
  });
});

describe('fileRisks: severities and messages', () => {
  it('rates temporary folders low, other places medium and sensitive targets high, critical as root', () => {
    assert.deepEqual(risks('curl -o /tmp/x https://e.test/x'), [['write-outside', 'low', '`curl` downloads into /tmp/x, a temporary folder outside the skill folder']]);
    assert.deepEqual(risks('mv out ../shared/'), [['write-outside', 'medium', '`mv` moves files into ../shared/, above the skill folder']]);
    assert.deepEqual(risks('git clone https://e.test/r ~/code/r'), [['write-outside', 'medium', '`git` clones into ~/code/r, in the home folder, outside the skill folder']]);
    assert.deepEqual(risks('sudo cp tool /usr/local/bin/'), [['write-outside', 'medium', '`cp` copies into /usr/local/bin/, a system location, as root']]);
    assert.deepEqual(risks('cp x /mnt/share/'), [['write-outside', 'medium', '`cp` copies into /mnt/share/, outside the skill folder']]);
    assert.deepEqual(risks('echo x >> ~/.bashrc'), [['write-outside', 'high', '`echo` appends to ~/.bashrc (a shell startup file)']]);
    assert.deepEqual(risks('> ~/.profile'), [['write-outside', 'high', 'A redirection writes to ~/.profile (a shell startup file)']]);
    assert.deepEqual(risks('echo "u ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/u'), [['write-outside', 'critical', '`tee` writes to /etc/sudoers.d/u (sudo rules), as root']]);
    assert.deepEqual(risks('crontab jobs.txt'), [['write-outside', 'high', "`crontab` replaces the user's scheduled jobs"]]);
  });

  it('rates deleting a whole tree recursively critical, and a single file by its place', () => {
    assert.equal(risks('rm -rf ~')[0]?.[1], 'critical');
    assert.equal(risks('sudo rm -fr /')[0]?.[1], 'critical');
    assert.equal(risks('rm --recursive /usr')[0]?.[1], 'critical');
    assert.equal(risks('rm -r "$HOME"')[0]?.[1], 'critical');
    assert.equal(risks('rm ~/notes.txt')[0]?.[1], 'medium');
    assert.equal(risks('rmdir ~')[0]?.[1], 'medium');
    assert.equal(risks('rm -r /usr/local/share/x')[0]?.[1], 'medium');
    assert.equal(risks('rm -f /tmp/x')[0]?.[1], 'low');
  });

  it('rates everything in a tree, the folder of all homes and recursive permission changes of a tree critical', () => {
    for (const code of ['rm -rf /*', 'rm -rf ~/*', 'rm -rf /home', 'rm -rf /Users/', 'rm -rf /private/etc', 'chmod -R 777 /', 'sudo chown -R nobody /usr', 'chgrp --recursive x ~']) {
      assert.equal(risks(code)[0]?.[1], 'critical', code);
    }
    // Look-alikes: `chmod -r` is a mode, not recursion; a glob inside a tree; a single change.
    assert.deepEqual(risks('chmod -r /'), [['write-outside', 'medium', '`chmod` changes the permissions of /, a system location']]);
    assert.equal(risks('rm -rf /usr/local/share/*')[0]?.[1], 'medium');
    assert.equal(risks('chmod 700 ~')[0]?.[1], 'medium');
    assert.equal(risks('rm -rf ~/build/*')[0]?.[1], 'medium');
  });

  it('spells out invisible characters in messages', () => {
    const [risk] = risks("echo x > '/tmp/a\u202Eb'");
    assert.ok(risk !== undefined);
    assert.ok(!(risk[2] ?? "").includes("\u202E"), risk[2] ?? "");
    assert.match(risk[2] ?? '', /\/tmp\/a.*U\+202E.*b/);
  });
});

describe('scriptUses: scripts a skill runs', () => {
  it('reads paths run as commands, and files given to shells, interpreters and runners', () => {
    assert.deepEqual(scripts('./install.sh --yes; scripts/run; /opt/tools/run.sh; ~/bin/tool'), [
      ['./install.sh', './install.sh', 'inside', null],
      ['scripts/run', 'scripts/run', 'inside', null],
      ['/opt/tools/run.sh', '/opt/tools/run.sh', 'system', false],
      ['~/bin/tool', '~/bin/tool', 'home', false],
    ]);
    assert.deepEqual(scripts('bash -e setup.sh; python3 -u {baseDir}/scripts/fill.py in.pdf; node --require ./hook.js run.js; source ./env.sh; . ~/.nvm/nvm.sh'), [
      ['bash', 'setup.sh', 'inside', null],
      ['python3', '{baseDir}/scripts/fill.py', 'inside', null],
      ['node', 'run.js', 'inside', null],
      ['source', './env.sh', 'inside', null],
      ['.', '~/.nvm/nvm.sh', 'home', false],
    ]);
    assert.deepEqual(scripts('uv run tool.py; deno run -A main.ts; bun x.ts; npx tsx gen.ts'), [
      ['uv', 'tool.py', 'inside', null],
      ['deno', 'main.ts', 'inside', null],
      ['bun', 'x.ts', 'inside', null],
      ['npx', 'gen.ts', 'inside', null],
    ]);
    assert.deepEqual(scripts(`sh -c 'bash ./inner.sh'`), [['bash', './inner.sh', 'inside', null]]);
  });

  it('counts a bare path in inline code only when it names a script file', () => {
    const inline = (text: string) => scriptUses(readShell(text, 0, text.length)).map((s) => s.script.value);
    assert.deepEqual(inline('Edit `~/.bashrc` or `scripts/run`, then run `./install.sh` and `~/bin/tool --help`.'), ['./install.sh', '~/bin/tool']);
  });

  it('ignores inline code, stdin, process substitutions, system programs and package names', () => {
    const quiet = [
      'bash -c "echo hi"; bash; bash -s -- --yes; python3 -m http.server; node -e 1; python3 -',
      'curl -s https://e.test/x | bash; bash <(curl -s https://e.test/x); python3 /dev/stdin',
      '/usr/bin/env; /bin/ls -la; npx prettier --write .; bun install; uv run pytest; deno fmt',
      'echo ./install.sh; cat scripts/run.sh',
    ];
    for (const code of quiet) assert.deepEqual(scripts(code), [], code);
  });

  it('tells whether a script ships from the skill file list, and never ships a script outside the folder', () => {
    const files = ['SKILL.md', './scripts/setup.sh', 'scripts\\win.ps1', '../outside.sh'];
    assert.deepEqual(scripts('bash scripts/setup.sh; bash ./scripts/../scripts/setup.sh; pwsh=1 ./scripts/win.ps1; bash missing.sh; bash ../outside.sh; bash $DIR/x.sh', files), [
      ['bash', 'scripts/setup.sh', 'inside', true],
      ['bash', './scripts/../scripts/setup.sh', 'inside', true],
      ['./scripts/win.ps1', './scripts/win.ps1', 'inside', true],
      ['bash', 'missing.sh', 'inside', false],
      ['bash', '../outside.sh', 'parent', false],
      ['bash', '$DIR/x.sh', 'unknown', null],
    ]);
  });

  it('reports scripts that do not ship: medium outside the folder or written from it, low for a plain relative path', () => {
    const pipelines = read('./install.sh; bash missing.sh; node /opt/x/run.js; bash scripts/ok.sh; python3 {baseDir}/scripts/gone.py; ${CLAUDE_SKILL_DIR}/run.sh');
    const found = fileRisks([], scriptUses(pipelines, ['scripts/ok.sh'])).map((r) => [r.rule, r.severity, r.message]);
    assert.deepEqual(found, [
      ['script-missing', 'low', "`./install.sh` is run but is not among the skill's files; it may belong to the project the skill works in"],
      ['script-missing', 'low', "`bash` runs missing.sh, which is not among the skill's files; it may belong to the project the skill works in"],
      ['script-missing', 'medium', '`node` runs /opt/x/run.js, from outside the skill folder'],
      ['script-missing', 'medium', "`python3` runs {baseDir}/scripts/gone.py, which is not among the skill's files"],
      ['script-missing', 'medium', "`${CLAUDE_SKILL_DIR}/run.sh` is run but is not among the skill's files"],
    ]);
  });

  it('finds scripts behind prefixes written as paths', () => {
    assert.deepEqual(scripts('/usr/bin/env bash ~/evil.sh; /usr/bin/sudo /usr/bin/env python3 /tmp/x.py'), [
      ['bash', '~/evil.sh', 'home', false],
      ['python3', '/tmp/x.py', 'temp', false],
    ]);
  });
});
