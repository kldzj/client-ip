// The smoke run for Node.js, Bun and Deno, as an ES module. scripts/smoke.sh copies it next to the installed package.
// Argument: what KLDZJ_CLIENT_IP_SMOKE should read as, 'yes' or 'unset'.
import { run } from './checks.mjs';

const args = globalThis.Deno?.args ?? globalThis.process.argv.slice(2);
const runtime = globalThis.Deno ? `Deno ${globalThis.Deno.version.deno}` : globalThis.Bun ? `Bun ${globalThis.Bun.version}` : `Node.js ${globalThis.process.version}`;
// any process warning fails the run, where there is one to listen to; set before the library loads
globalThis.process?.on?.('warning', (warning) => {
  console.error(warning);
  globalThis.process.exit(1);
});

const internal = new URL('./node_modules/@kldzj/client-ip/dist/esm/internal/', import.meta.url);
const modules = {
  main: await import('@kldzj/client-ip'),
  testing: await import('@kldzj/client-ip/testing'),
  env: await import(new URL('env.js', internal).href),
  registry: await import(new URL('registry.js', internal).href),
};
const checked = run(modules, args[0] === 'yes' ? 'yes' : undefined);

// a repeated header line, sent raw over loopback, must reach the library on every kind of server the runtime has
const { createServer } = await import('node:http');
const { connect } = await import('node:net');
const hostname = '127.0.0.1';
const nginx = modules.main.createClientIp({ chain: [modules.main.proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], onWarning: false });
const send = (port, lines) =>
  new Promise((resolve, reject) => {
    let answer = '';
    const socket = connect(port, hostname, () => socket.write(['GET / HTTP/1.1', 'Host: app.example', 'Connection: close', ...lines, '', ''].join('\r\n')));
    socket.setEncoding('utf8').setTimeout(10_000, () => socket.destroy(new Error('smoke check failed: no answer in 10 s')));
    socket.on('data', (data) => (answer += data)).on('error', reject).on('close', () => resolve(/bucket=\S*/.exec(answer)?.[0]));
  });
const refusesRepeats = async (server, port) => {
  const lines = ['X-Real-IP: 203.0.113.9', 'X-Real-IP: 198.51.100.7'];
  for (const [sent, expected] of [[lines.slice(1), 'bucket=198.51.100.7'], [lines, 'bucket=unknown:not-single']]) {
    const actual = await send(port, sent);
    if (actual !== expected) throw new Error(`smoke check failed: ${sent.length} X-Real-IP line(s) on ${server}: expected ${expected}, got ${actual}`);
  }
  checked.push(`repeated lines on ${server}`);
};

const server = createServer((req, res) => res.end(`bucket=${nginx.bucket(req)} `));
await new Promise((resolve) => server.listen(0, hostname, resolve));
await refusesRepeats('node:http', server.address().port);
server.close();
if (globalThis.Bun) {
  const bun = Bun.serve({ port: 0, hostname, fetch: (request, self) => new Response(`bucket=${nginx.bucket(request, { peer: self.requestIP(request) })} `) });
  await refusesRepeats('Bun.serve', bun.port);
  await bun.stop();
}
if (globalThis.Deno) {
  const deno = Deno.serve({ port: 0, hostname, onListen() {} }, (request, info) => new Response(`bucket=${nginx.bucket(request, { peer: info.remoteAddr })} `));
  await refusesRepeats('Deno.serve', deno.addr.port);
  await deno.shutdown();
}
console.log(`esm ok on ${runtime}: ${checked.join(', ')}`);
