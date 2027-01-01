import { clientIp } from './lib/client-ip';

// Next.js logs an error thrown here and keeps running, so exit.
try {
  console.info(clientIp.describe());
} catch (error) {
  console.error(String(error));
  process.exit(1);
}
