// The smoke checks as a Worker. run.mjs copies this next to the installed package and bundles it as Wrangler does,
// resolving the package's `exports` with the workerd conditions.
import { run } from './checks.mjs';
import * as main from '@kldzj/client-ip';
import * as testing from '@kldzj/client-ip/testing';
import * as env from './node_modules/@kldzj/client-ip/dist/esm/internal/env.js';
import * as registry from './node_modules/@kldzj/client-ip/dist/esm/internal/registry.js';

export default {
  async fetch(_request, bindings) {
    try {
      const checked = run({ main, testing, env, registry }, bindings.EXPECT_ENV === 'yes' ? 'yes' : undefined);
      return Response.json({ ok: true, checked, process: typeof globalThis.process });
    } catch (error) {
      return Response.json({ ok: false, error: String(error?.stack ?? error) }, { status: 500 });
    }
  },
};
