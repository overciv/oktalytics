import { createHmac } from 'crypto';
import { config } from '../config';

const cache = new Map<string, string>();

/** HMAC of an identifier so distinct counts work without storing Okta ids. 128 bits is plenty. */
export function hashId(id: string): string {
  let h = cache.get(id);
  if (!h) {
    h = createHmac('sha256', config.hashSecret).update(id).digest('hex').slice(0, 32);
    if (cache.size > 200000) cache.clear();
    cache.set(id, h);
  }
  return h;
}
