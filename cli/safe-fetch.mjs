import { lookup } from "node:dns/promises";
import {
  validatePublicTarget,
  validateResolvedHost,
} from "../site/sdk/agentguard-gate.js";

const MAX_REDIRECT_HOPS = 3;

async function resolveHost(hostname) {
  return lookup(hostname, { all: true, verbatim: true });
}

export function createCliGuardedFetch({
  fetchImpl = globalThis.fetch,
  resolveHost: resolveHostImpl = resolveHost,
  allowLocalOrigin = null,
} = {}) {
  async function validateTarget(rawUrl) {
    const url = validatePublicTarget(rawUrl, {
      allowHttp: true,
      allowLocalOrigin,
    });
    if (!allowLocalOrigin || new URL(url).origin !== allowLocalOrigin) {
      await validateResolvedHost(new URL(url), resolveHostImpl);
    }
    return url;
  }

  return async (input, init = {}) => {
    let currentUrl = await validateTarget(
      typeof input === "string" ? input : input.url
    );

    for (let redirects = 0; ; redirects += 1) {
      const response = await fetchImpl(currentUrl, {
        ...init,
        redirect: "manual",
      });
      const location = response.headers?.get?.("location");
      if (response.status < 300 || response.status > 399 || !location) {
        return response;
      }
      if (redirects >= MAX_REDIRECT_HOPS) {
        throw new Error("CLI fetch exceeded the 3-hop redirect limit.");
      }
      currentUrl = await validateTarget(new URL(location, currentUrl).href);
    }
  };
}
