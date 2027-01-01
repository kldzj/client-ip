import { adminIps, clientIp } from '../../../lib/client-ip';

// An address list narrows who can try. Real admin pages need a login as well.
export function GET(request: Request) {
  if (!clientIp.within(request, adminIps)) return new Response('Not on the list\n', { status: 403 });
  return new Response(`Welcome, ${clientIp(request)}\n`);
}
