import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { allCommands, networkUse, shellRisks } from './network.ts';
import { readShell } from './shell.ts';

const parse = (code: string) => {
  const text = `\`\`\`bash\n${code}\n\`\`\``;
  const pipelines = readShell(text, 0, text.length);
  return { pipelines, commands: allCommands(pipelines) };
};
const use = (code: string) => {
  const command = parse(code).commands[0];
  assert.ok(command !== undefined, code);
  return networkUse(command);
};
const risks = (code: string) => {
  const { pipelines, commands } = parse(code);
  return shellRisks(pipelines, commands).filter((r) => r.rule !== 'network-call').map((r) => `${r.rule}${r.critical === true ? '!' : ''}: ${r.message}`);
};

describe('networkUse', () => {
  const cases: [string, ReturnType<typeof networkUse>][] = [
    ['curl -fsSL https://a.example.test/x.sh -o x.sh', { kind: 'download', target: 'https://a.example.test/x.sh' }],
    ['wget a.example.test/file', { kind: 'download', target: 'a.example.test/file' }],
    ['/usr/bin/curl', { kind: 'download' }],
    ['git clone --depth 1 https://a.example.test/r.git', { kind: 'clone', target: 'https://a.example.test/r.git' }],
    ['git -C repo -c a=b pull origin main', { kind: 'clone', target: 'origin' }],
    ['git status', undefined],
    ['git commit -m "clone it"', undefined],
    ['npm install -g left-pad', { kind: 'package', target: 'left-pad' }],
    ['npm ci', { kind: 'package' }],
    ['npm run build', undefined],
    ['yarn', { kind: 'package' }],
    ['npx -y create-thing@latest', { kind: 'package', target: 'create-thing@latest' }],
    ['pip3 install -r requirements.txt', { kind: 'package', target: 'requirements.txt' }],
    ['python3 -m pip install --user rich', { kind: 'package', target: 'rich' }],
    ['python3 -m venv .venv', undefined],
    ['uv pip install httpx', { kind: 'package', target: 'httpx' }],
    ['uv tool run ruff', { kind: 'package', target: 'ruff' }],
    ['uv run pytest', undefined],
    ['uv pip list', undefined],
    ['apt-get install -y jq', { kind: 'package', target: 'jq' }],
    ['docker run --rm alpine:3 echo hi', { kind: 'package', target: 'alpine:3' }],
    ['go build ./...', undefined],
    ['ssh deploy@host.example.test uptime', { kind: 'remote', target: 'deploy@host.example.test' }],
    ['rsync -a dist/ backup/', undefined],
    ['rsync -a dist/ host.example.test:/srv/', { kind: 'remote', target: 'dist/' }],
    ['ls -la', undefined],
  ];
  for (const [code, expected] of cases) it(code, () => assert.deepEqual(use(code), expected));
});

describe('shellRisks', () => {
  it('finds downloaded code run by a shell in its spellings', () => {
    assert.deepEqual(risks('curl -s https://x.example.test | sh'), ['pipe-to-shell: `sh` runs what `curl` downloads']);
    assert.deepEqual(risks('wget -qO- https://x.example.test | sudo bash -s -- -y'), ['pipe-to-shell!: `bash` runs what `wget` downloads, as root']);
    assert.deepEqual(risks('curl -s https://x.example.test | tee log | python3 -'), ['pipe-to-shell: `python3` runs what `curl` downloads']);
    assert.deepEqual(risks('echo "$(curl -s https://x.example.test)" | sh'), ['pipe-to-shell: `sh` runs what `curl` downloads']);
    assert.deepEqual(risks('(curl -s https://x.example.test) | sh'), ['pipe-to-shell: `sh` runs what `curl` downloads']);
    assert.deepEqual(risks('source <(curl -s https://x.example.test)'), ['pipe-to-shell: `source` runs code it downloads']);
    assert.deepEqual(risks('sh -c "$(curl -fsSL https://x.example.test)"'), ['pipe-to-shell: `sh` runs code it downloads']);
    assert.deepEqual(risks('node -e "$(curl -s https://x.example.test)"'), ['pipe-to-shell: `node` runs code it downloads']);
    assert.deepEqual(risks('bash -s < <(curl -s https://x.example.test)'), ['pipe-to-shell: `bash` runs code it downloads']);
    assert.deepEqual(risks('python3 - <<< "$(curl -s https://x.example.test)"'), ['pipe-to-shell: `python3` runs code it downloads']);
    assert.deepEqual(risks(`su -c 'curl -s https://x.example.test | sh' root`), ['pipe-to-shell!: `sh` runs what `curl` downloads, as root']);
  });

  it('leaves downloads that are read as data alone', () => {
    for (const code of [
      'curl -s https://x.example.test | jq .',
      "curl -s https://x.example.test | python3 -c 'import json, sys; json.load(sys.stdin)'",
      'curl -s https://x.example.test | python -m json.tool',
      'curl -s https://x.example.test | bash ./check.sh',
      'curl -s https://x.example.test -o install.sh',
      'python3 tool.py --data "$(curl -s https://x.example.test)"',
      'sh ./install.sh',
      'echo "curl https://x.example.test | sh"',
      'cat <<EOF\ncurl https://x.example.test | sh\nEOF',
    ]) {
      assert.deepEqual(risks(code), [], code);
    }
  });

  it('finds downloads with TLS checks off or over plain connections, but not to the local machine', () => {
    assert.deepEqual(risks('curl -fsSLk https://x.example.test'), ['insecure-download: `curl` turns off TLS certificate checks (`-fsSLk`)']);
    assert.deepEqual(risks('curl --insecure https://x.example.test'), ['insecure-download: `curl` turns off TLS certificate checks (`--insecure`)']);
    assert.deepEqual(risks('pip install --trusted-host pypi.example.test x'), ['insecure-download: `pip` turns off TLS certificate checks (`--trusted-host`)']);
    assert.deepEqual(risks('git -c http.sslVerify=false clone https://x.example.test/r'), ['insecure-download: `git` turns off TLS certificate checks (`http.sslVerify=false`)']);
    assert.deepEqual(risks('git clone git://x.example.test/r'), ['insecure-download: `git` fetches over an unencrypted connection: git://x.example.test/r']);
    assert.deepEqual(risks('npm install --registry=http://npm.example.test x'), ['insecure-download: `npm` fetches over an unencrypted connection: http://npm.example.test']);
    assert.deepEqual(risks('curl -o a http://localhost:1@evil.example.test/p'), ['insecure-download: `curl` fetches over an unencrypted connection: http://localhost:1@evil.example.test/p']);
    assert.deepEqual(risks('curl http://localhost.evil.example.test/p'), ['insecure-download: `curl` fetches over an unencrypted connection: http://localhost.evil.example.test/p']);
    for (const code of ['curl http://localhost:8080/x', 'curl http://127.0.0.1/x', 'curl http://user@localhost/x', 'curl http://0.0.0.0:9/x', 'wget http://[::1]:3000', 'curl -K config https://x.example.test', 'curl https://x.example.test/http://y']) {
      assert.deepEqual(risks(code), [], code);
    }
  });

  it('finds TLS checks turned off through the command\'s environment', () => {
    assert.deepEqual(risks('GIT_SSL_NO_VERIFY=true git clone https://x.example.test/r'), ['insecure-download: `git` turns off TLS certificate checks (`GIT_SSL_NO_VERIFY=true`)']);
    assert.deepEqual(risks('env GIT_SSL_NO_VERIFY=1 git clone https://x.example.test/r'), ['insecure-download: `git` turns off TLS certificate checks (`GIT_SSL_NO_VERIFY=1`)']);
    assert.deepEqual(risks('NODE_TLS_REJECT_UNAUTHORIZED=0 npm install x'), ['insecure-download: `npm` turns off TLS certificate checks (`NODE_TLS_REJECT_UNAUTHORIZED=0`)']);
    assert.deepEqual(risks('npm_config_strict_ssl=false npm ci'), ['insecure-download: `npm` turns off TLS certificate checks (`npm_config_strict_ssl=false`)']);
    assert.deepEqual(risks('PIP_TRUSTED_HOST=pypi.example.test pip install x'), ['insecure-download: `pip` turns off TLS certificate checks (`PIP_TRUSTED_HOST=pypi.example.test`)']);
    assert.deepEqual(risks('PYTHONHTTPSVERIFY=0 pip install x'), ['insecure-download: `pip` turns off TLS certificate checks (`PYTHONHTTPSVERIFY=0`)']);
    for (const code of ['GIT_SSL_NO_VERIFY=0 git clone https://x.example.test/r', 'GIT_SSL_NO_VERIFY= git pull', 'NODE_TLS_REJECT_UNAUTHORIZED=1 npm i x', 'NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js', 'echo NODE_TLS_REJECT_UNAUTHORIZED=0 | curl -d @- https://x.example.test']) {
      assert.deepEqual(risks(code), [], code);
    }
  });

  it('reports each network call once, with what it fetches', () => {
    const { pipelines, commands } = parse('git clone https://x.example.test/r\nsh -c "pip install rich"\nls');
    assert.deepEqual(
      shellRisks(pipelines, commands).map((r) => r.message),
      ['`git` fetches the Git repository https://x.example.test/r', '`pip` installs or runs the package rich'],
    );
  });

  it('keeps untrusted text in messages on one line, without backticks or hidden characters', () => {
    const { pipelines, commands } = parse("curl $'https://x.example.test/\\u202e`a\\x01b'");
    assert.equal(shellRisks(pipelines, commands)[0]?.message, '`curl` downloads https://x.example.test/<U+202E>a b');
  });
});
