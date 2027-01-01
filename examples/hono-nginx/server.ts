import { type HttpBindings, serve } from '@hono/node-server';
import { createClientIp, proxy } from '@kldzj/client-ip';
import { Hono } from 'hono';

const clientIp = createClientIp({
  // `at` is nginx's address in compose.yaml, and `writes` the header nginx.conf sets.
  chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: '10.87.1.2' })],
});
console.info(clientIp.describe());

const LIMIT = 10;
const WINDOW_MS = 60_000;
const MAX_BUCKETS = 100_000;

// One process only. Keep the counts in a shared store such as Redis if you run several.
const counts = new Map<string, number>();
let windowEnds = Date.now() + WINDOW_MS;
setInterval(() => {
  counts.clear();
  windowEnds = Date.now() + WINDOW_MS;
}, WINDOW_MS);

const app = new Hono<{ Bindings: HttpBindings; Variables: { count: number } }>();

// Docker's health check calls this from inside the container, without passing nginx.
app.get('/health', (c) => c.text('ok\n'));

app.use(async (c, next) => {
  const bucket = clientIp.bucket(c.env.incoming);
  // When the map is full, new visitors share one count until the window ends.
  const key = counts.has(bucket) || counts.size < MAX_BUCKETS ? bucket : 'others';
  const count = (counts.get(key) ?? 0) + 1;
  counts.set(key, count);
  if (count > LIMIT) {
    c.header('Retry-After', String(Math.ceil((windowEnds - Date.now()) / 1000)));
    return c.text('Too many requests\n', 429);
  }
  c.set('count', count);
  await next();
});

app.get('/', (c) => {
  const bucket = clientIp.bucket(c.env.incoming);
  return c.text(`${bucket} has used ${c.var.count} of ${LIMIT} requests\n`);
});

serve({ fetch: app.fetch, port: 3000 });
