import { headers } from 'next/headers';
import { clientIp } from '../lib/client-ip';

export default async function Page() {
  const visitor = clientIp(await headers());
  return <p>{`Your address is ${visitor ?? 'unknown'}`}</p>;
}
