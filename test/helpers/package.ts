import { execFileSync, spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** The repository, from build/test/helpers. */
export const ROOT = join(__dirname, '..', '..', '..');

/** Runs npm, which Windows starts through a shell, and returns what it printed. */
export function npm(args: readonly string[], cwd: string): string {
  const windows = process.platform === 'win32';
  return execFileSync(windows ? 'npm.cmd' : 'npm', windows ? args.map((arg) => `"${arg}"`) : args, {
    cwd,
    encoding: 'utf8',
    shell: windows,
    stdio: ['ignore', 'pipe', 'pipe'],
    // npm's own update check and funding notes would reach the network or the output
    env: { ...process.env, npm_config_update_notifier: 'false', npm_config_fund: 'false', npm_config_audit: 'false' },
  });
}

export interface PackedFile {
  path: string;
}

/** What `npm pack` would put in the tarball, from the built dist/. */
export function packedFiles(): string[] {
  const [pack] = JSON.parse(npm(['pack', '--dry-run', '--json', '--ignore-scripts'], ROOT)) as [{ files: PackedFile[] }];
  return pack.files.map((file) => file.path).sort();
}

/**
 * Packs the built package and installs the tarball into a new project, as an app would get it from npm. Returns the
 * project's directory and a function that removes it. Needs `pnpm build` first.
 */
export function installPacked(): { dir: string; tarball: string; remove: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'client-ip-packed-'));
  const remove = () => rmSync(dir, { recursive: true, force: true });
  try {
    const [pack] = JSON.parse(npm(['pack', '--json', '--ignore-scripts', '--pack-destination', dir], ROOT)) as [{ filename: string }];
    const project = join(dir, 'app');
    mkdirSync(project);
    writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', private: true }));
    npm(['install', '--offline', '--ignore-scripts', '--no-package-lock', join(dir, pack.filename)], project);
    return { dir: project, tarball: join(dir, pack.filename), remove };
  } catch (error) {
    remove();
    throw error;
  }
}

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs a script with this Node.js in `cwd`: `.mjs` as an ES module, `.cjs` as CommonJS. */
export function runScript(cwd: string, file: string, source: string, args: readonly string[] = [], timeout = 20_000): Promise<RunResult> {
  writeFileSync(join(cwd, file), source);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [file, ...args], { cwd, stdio: ['ignore', 'pipe', 'pipe'], timeout, killSignal: 'SIGKILL' });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d));
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d));
    child.once('error', reject);
    child.once('close', (code) => resolve({ code, stdout, stderr }));
  });
}

/** Runs `source` and parses the one line of JSON it prints, failing with its output if it exits otherwise. */
export async function runJson(cwd: string, file: string, source: string, args: readonly string[] = []): Promise<any> {
  const result = await runScript(cwd, file, source, args);
  if (result.code !== 0 || result.stderr !== '') throw new Error(`${file} exited with ${result.code}:\n${result.stderr}${result.stdout}`);
  return JSON.parse(result.stdout);
}
