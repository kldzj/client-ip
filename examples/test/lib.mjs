// Starts a copy of an example in Docker with the package built from this checkout, or with --published exactly as it
// is committed. Run `pnpm build` first unless you pass --published.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const examples = fileURLToPath(new URL('..', import.meta.url));
const root = join(examples, '..');
const published = process.argv.includes('--published');

/** Replaces `from` in a file of the copy and fails if it isn't there. */
export function edit(dir, file, from, to) {
  const text = readFileSync(join(dir, file), 'utf8');
  assert.ok(text.includes(from), `${file} no longer contains ${from}`);
  writeFileSync(join(dir, file), text.replace(from, () => to));
}

function usePackedPackage(dir) {
  const npm = (args, cwd) => execFileSync('npm', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const [{ filename }] = JSON.parse(npm(['pack', '--json', '--ignore-scripts', '--pack-destination', dir], root));
  npm(['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', `./${filename}`], dir);
  edit(dir, 'Dockerfile', 'COPY package.json package-lock.json ./', `COPY package.json package-lock.json ${filename} ./`);
}

/**
 * Copies the example, starts it before the tests of the calling file and removes it afterwards. `override` is a Compose
 * file for the test clients. `prepare(dir)` changes the copy before it starts.
 */
export function startExample(name, { override, prepare = () => {} }) {
  const dir = mkdtempSync(join(tmpdir(), `client-ip-${name}-`));
  const project = `client-ip-example-${name}-${randomBytes(4).toString('hex')}`;

  async function compose(...args) {
    const { stdout, stderr } = await exec('docker', ['compose', '-p', project, '-f', 'compose.yaml', '-f', 'test.yaml', ...args], {
      cwd: dir,
      maxBuffer: 32 * 1024 * 1024,
    });
    return stdout + stderr;
  }

  before(async () => {
    const skip = /[\\/](node_modules|\.next|\.env(?!\.example$).*|certs)$/;
    cpSync(join(examples, name), dir, { recursive: true, filter: (path) => !skip.test(path) });
    if (!published) usePackedPackage(dir);
    writeFileSync(join(dir, 'test.yaml'), override);
    prepare(dir);
    await compose('build');
    await compose('up', '-d', '--wait', '--wait-timeout', '120').catch(async (error) => {
      throw new Error(`${error.message}\n${await compose('logs')}`);
    });
  });

  after(async () => {
    try {
      await compose('down', '--volumes', '--rmi', 'local', '--timeout', '3');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  return {
    dir,
    compose,
    /** Runs an ES module in a service's container and returns the JSON it prints. */
    async run(service, source, ...args) {
      const { stdout } = await exec(
        'docker',
        ['compose', '-p', project, '-f', 'compose.yaml', '-f', 'test.yaml', 'exec', '-T', service, 'node', '--input-type=module', '-e', source, ...args],
        { cwd: dir },
      );
      return JSON.parse(stdout);
    },
    /** Requests `url` from a service's container. */
    request(service, url, headers = {}) {
      const source = `
        const [url, headers] = process.argv.slice(1);
        const response = await fetch(url, { headers: JSON.parse(headers) });
        console.log(JSON.stringify({ status: response.status, body: await response.text() }));`;
      return this.run(service, source, url, JSON.stringify(headers));
    },
    /** The address on this machine where Compose published a port. */
    async published(service, port) {
      return (await compose('port', service, String(port))).trim();
    },
  };
}

/** The Node.js image the example itself uses, so the clients need no other. */
export function nodeImage(name) {
  return /^FROM (\S+)/m.exec(readFileSync(join(examples, name, 'Dockerfile'), 'utf8'))[1];
}
