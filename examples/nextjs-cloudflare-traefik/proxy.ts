import { clientIp } from './lib/client-ip';

// Called from inside the container, without passing Cloudflare. Add cron jobs and probes by their exact path.
const exempt = new Set(['/api/health']);

export function proxy(request: Request) {
  if (exempt.has(new URL(request.url).pathname)) return;
  if (clientIp.refuses(request)) return new Response('Forbidden\n', { status: 403 });
}

// Nothing checks a path the matcher leaves out.
export const config = { matcher: ['/((?!_next/static/).*)'] };
