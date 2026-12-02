import type { StreamData } from "@/apiClient";

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_COOKIE_KEYS = 128;
const SESSION_COOKIE_NAME_RE =
  /(?:session|sess|sid|auth|token|jwt|login|user)/i;

function decodedDirection(data: StreamData, direction: number): string {
  let decoded = "";
  for (const chunk of data.Data) {
    if (chunk.Direction !== direction || decoded.length >= MAX_HEADER_BYTES)
      continue;
    try {
      decoded += atob(chunk.Content).slice(
        0,
        MAX_HEADER_BYTES - decoded.length,
      );
    } catch {
      // Invalid captured base64 is ignored for grouping; raw stream viewing
      // still reports the underlying converter/index error.
    }
  }
  return decoded;
}

function parsedPair(
  pair: string,
): { name: string; identity: string } | undefined {
  const equals = pair.indexOf("=");
  if (equals <= 0) return undefined;
  const name = pair.slice(0, equals).trim().toLowerCase();
  const value = pair.slice(equals + 1).trim();
  if (!name || !value || name.length > 256 || value.length > 4096)
    return undefined;
  // The value remains in-memory only. It is never rendered, persisted, placed
  // in a route, or sent back to the monitoring API.
  return { name, identity: `${name}\u0000${value}` };
}

/** Extract exact HTTP cookie name/value identities without exposing them. */
export function extractCookieKeys(data: StreamData): string[] {
  const pairs = new Map<string, string>();
  const request = decodedDirection(data, 0);
  const response = decodedDirection(data, 1);

  for (const match of request.matchAll(/^cookie\s*:\s*([^\r\n]*)/gim)) {
    for (const raw of match[1].split(";")) {
      const pair = parsedPair(raw);
      if (pair && pairs.size < MAX_COOKIE_KEYS)
        pairs.set(pair.identity, pair.name);
    }
  }
  for (const match of response.matchAll(/^set-cookie\s*:\s*([^\r\n]*)/gim)) {
    const pair = parsedPair(match[1].split(";", 1)[0]);
    if (pair && pairs.size < MAX_COOKIE_KEYS)
      pairs.set(pair.identity, pair.name);
  }
  const sessionKeys = [...pairs]
    .filter(([, name]) => SESSION_COOKIE_NAME_RE.test(name))
    .map(([identity]) => identity);
  return sessionKeys.length ? sessionKeys : [...pairs.keys()];
}
