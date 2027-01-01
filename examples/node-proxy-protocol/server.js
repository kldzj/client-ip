import { createServer } from 'node:http';
import { createClientIp, proxyProtocolPeer } from '@kldzj/client-ip';
import { attach, proxyHeader } from '@kldzj/proxy-protocol';

const clientIp = createClientIp({
  // The load balancer adds no HTTP headers, so there is no proxy to list.
  chain: [],
  // Your own machine reaches Docker from a private address. Leave this off on a server.
  privateVisitors: process.env.PRIVATE_VISITORS === 'true',
});
console.info(clientIp.describe());

const server = createServer((req, res) => {
  const header = proxyHeader(req.socket);
  // Health checks have no visitor. HAProxy marks its own as LOCAL, and Docker's asks for /health.
  if (header?.command === 'local' || req.url === '/health') {
    res.end('ok\n');
    return;
  }
  const peer = proxyProtocolPeer(header);
  if (peer === null) {
    res.writeHead(400).end();
    return;
  }
  const visitor = clientIp(req, { peer });
  res.end(`Your address is ${visitor ?? 'unknown'}\n`);
});

// HAProxy's address in compose.yaml. Connections from any other address are closed.
attach(server, { from: ['10.87.2.2'], overrideRemote: false });
server.on('proxyProtocolError', (error, socket) => {
  console.warn(`Closed a connection from ${socket.remoteAddress}: ${error.message}`);
});
server.listen(3000, '0.0.0.0');
