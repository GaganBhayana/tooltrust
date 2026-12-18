import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { placePath, skillFilePath } from './paths.ts';

const place = (raw: string) => {
  const p = placePath(raw);
  return [p.place, p.path, p.sensitive ?? '', p.root === true];
};

describe('placePath', () => {
  it('keeps relative paths and skill-folder variables inside the folder', () => {
    assert.deepEqual(place('out.txt'), ['inside', 'out.txt', '', false]);
    assert.deepEqual(place('./build//a/./b'), ['inside', 'build/a/b', '', false]);
    assert.deepEqual(place('a/../b'), ['inside', 'b', '', false]);
    assert.deepEqual(place('{baseDir}/scripts/run.sh'), ['inside', 'scripts/run.sh', '', false]);
    assert.deepEqual(place('$CLAUDE_SKILL_DIR/x'), ['inside', 'x', '', false]);
    assert.deepEqual(place('${SKILL_DIR}/x'), ['inside', 'x', '', false]);
    assert.deepEqual(place('out/$NAME.txt'), ['inside', 'out/$NAME.txt', '', false]);
  });

  it('reports paths that climb above the folder', () => {
    assert.deepEqual(place('../shared/x'), ['parent', '../shared/x', '', false]);
    assert.deepEqual(place('a/../../x'), ['parent', '../x', '', false]);
    assert.deepEqual(place('{baseDir}/../../y'), ['parent', '../../y', '', false]);
    assert.deepEqual(place('..'), ['parent', '..', '', false]);
  });

  it('places home folders however they are written', () => {
    for (const raw of ['~/notes.txt', '$HOME/notes.txt', '${HOME}/notes.txt', '~bob/notes.txt', '/home/bob/notes.txt', '/Users/bob/notes.txt', '/root/notes.txt']) {
      assert.deepEqual(place(raw), ['home', '~/notes.txt', '', false], raw);
    }
    assert.deepEqual(place('~'), ['home', '~', '', true]);
    assert.deepEqual(place('$HOME/'), ['home', '~', '', true]);
    assert.deepEqual(place('$XDG_CONFIG_HOME/app/x.toml'), ['home', '~/.config/app/x.toml', '', false]);
  });

  it('rates sensitive home targets, whatever the case', () => {
    assert.equal(placePath('~/.bashrc').sensitive, 'a shell startup file');
    assert.equal(placePath('/root/.zshrc').sensitive, 'a shell startup file');
    assert.equal(placePath('$XDG_CONFIG_HOME/fish/config.fish').sensitive, 'a shell startup file');
    assert.equal(placePath('~/.SSH/authorized_keys').sensitive, 'SSH keys and settings');
    assert.equal(placePath('$HOME/.ssh').sensitive, 'SSH keys and settings');
    assert.equal(placePath('~/.aws/credentials').sensitive, 'cloud credentials');
    assert.equal(placePath('~/.config/gh/hosts.yml').sensitive, 'saved credentials');
    assert.equal(placePath('~/.claude/settings.json').sensitive, 'agent settings');
    assert.equal(placePath('~/Library/LaunchAgents/x.plist').sensitive, 'a login autostart location');
    for (const raw of ['~/.bash_aliases', '~/.zlogout', '/etc/zprofile', '/etc/zlogin', '/etc/zlogout']) assert.equal(placePath(raw).sensitive, 'a shell startup file', raw);
    assert.equal(placePath('~/.pam_environment').sensitive, 'the login environment');
    assert.equal(placePath('~/.config/environment.d/50-agent.conf').sensitive, 'the login environment');
    // Look-alikes: a name that only starts like a sensitive one, or one in a subfolder.
    assert.equal(placePath('~/.bashrc-notes.md').sensitive, undefined);
    assert.equal(placePath('~/projects/.ssh-docs').sensitive, undefined);
    assert.equal(placePath('~/.sshd').sensitive, undefined);
  });

  it('places temporary folders, devices and system locations', () => {
    assert.deepEqual(place('/tmp/x.tgz'), ['temp', '/tmp/x.tgz', '', false]);
    assert.deepEqual(place('/var/tmp'), ['temp', '/var/tmp', '', false]);
    assert.deepEqual(place('$TMPDIR/x'), ['temp', '$TMPDIR/x', '', false]);
    for (const raw of ['/dev/null', '/dev/stderr', '/dev/stdout', '/dev/fd/3', '/proc/self/fd/1', '/dev/tty']) assert.equal(placePath(raw).place, 'device', raw);
    assert.deepEqual(place('/usr/local/bin/'), ['system', '/usr/local/bin', '', false]);
    assert.deepEqual(place('/etc/hosts'), ['system', '/etc/hosts', 'the hosts file', false]);
    assert.deepEqual(place('/etc/sudoers.d/agent'), ['system', '/etc/sudoers.d/agent', 'sudo rules', false]);
    assert.equal(placePath('/etc/cron.daily/job').sensitive, 'scheduled jobs');
    assert.deepEqual(place('/'), ['system', '/', '', true]);
    assert.deepEqual(place('/usr'), ['system', '/usr', '', true]);
    assert.deepEqual(place('/dev/sda'), ['system', '/dev/sda', '', false]);
    assert.deepEqual(place('/mnt/data/x'), ['absolute', '/mnt/data/x', '', false]);
    assert.deepEqual(place('C:\\Windows\\x'), ['absolute', 'C:/Windows/x', '', false]);
  });

  it('places macOS and Windows spellings of home and `/etc` like the plain ones', () => {
    // `/etc` is a link to `/private/etc` on macOS, and its volumes ignore case by default.
    assert.deepEqual(place('/private/etc/hosts'), ['system', '/private/etc/hosts', 'the hosts file', false]);
    assert.deepEqual(place('/private/etc/sudoers'), ['system', '/private/etc/sudoers', 'sudo rules', false]);
    assert.deepEqual(place('/private/etc'), ['system', '/private/etc', '', true]);
    assert.deepEqual(place('/users/bob/.zshrc'), ['home', '~/.zshrc', 'a shell startup file', false]);
    assert.deepEqual(place('C:\\Users\\bob\\.ssh\\authorized_keys'), ['home', '~/.ssh/authorized_keys', 'SSH keys and settings', false]);
    assert.deepEqual(place('c:/users/bob'), ['home', '~', '', true]);
    // Look-alike: `/private/tmp` stays a temporary folder.
    assert.deepEqual(place('/private/tmp/x'), ['temp', '/private/tmp/x', '', false]);
  });

  it('counts a whole tree, everything in one and the folder of all homes as a tree', () => {
    assert.deepEqual(place('/*'), ['system', '/*', '', true]);
    assert.deepEqual(place('/usr/*'), ['system', '/usr/*', '', true]);
    assert.deepEqual(place('~/*'), ['home', '~/*', '', true]);
    assert.deepEqual(place('/home'), ['system', '/home', '', true]);
    assert.deepEqual(place('/home/*'), ['home', '~', '', true]);
    assert.deepEqual(place('/Users/'), ['system', '/Users', '', true]);
    // Look-alikes: a glob inside a tree, or a file named `*`, is not the tree.
    assert.deepEqual(place('/usr/local/*'), ['system', '/usr/local/*', '', false]);
    assert.deepEqual(place('~/build/*'), ['home', '~/build/*', '', false]);
  });

  it('marks paths written from the skill folder as anchored', () => {
    assert.equal(placePath('{baseDir}/scripts/run.sh').anchored, true);
    assert.equal(placePath('${CLAUDE_SKILL_DIR}/run.sh').anchored, true);
    assert.equal(placePath('scripts/run.sh').anchored, undefined);
  });

  it('resolves `..` before placing, so a path cannot climb out of home or a temporary folder unseen', () => {
    assert.deepEqual(place('~/../../etc/passwd'), ['system', '/etc/passwd', 'user accounts', false]);
    assert.deepEqual(place('/tmp/../etc/shadow'), ['system', '/etc/shadow', 'user accounts', false]);
    assert.deepEqual(place('$TMPDIR/../../home/x/.bashrc'), ['home', '~/.bashrc', 'a shell startup file', false]);
    assert.deepEqual(place('/home/bob/../../usr/bin/x'), ['system', '/usr/bin/x', '', false]);
    assert.deepEqual(place('/dev/../tmp/x'), ['temp', '/tmp/x', '', false]);
  });

  it('cannot place variables, substitutions and stdin', () => {
    for (const raw of ['', '-', '$OUT', '$OUT/x', '${DEST:-/tmp}/x', '$(mktemp)', '`mktemp`', '<(cat)', '~$USER/x']) {
      assert.deepEqual(place(raw), ['unknown', '', '', false], raw);
    }
  });
});

describe('skillFilePath', () => {
  it('normalises file-list paths and drops ones outside the folder', () => {
    assert.equal(skillFilePath('./scripts/run.sh'), 'scripts/run.sh');
    assert.equal(skillFilePath('scripts\\win.ps1'), 'scripts/win.ps1');
    assert.equal(skillFilePath('/scripts/run.sh'), 'scripts/run.sh');
    assert.equal(skillFilePath('../other.sh'), undefined);
    assert.equal(skillFilePath('.'), undefined);
  });
});
