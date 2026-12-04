// Deliberate weak-hash sample used to prove that the report freshness check
// fails a pull request whose scan result no longer matches the committed
// SECURITY.md. The finding is MEDIUM, so the verdict stays SHIP and only the
// stale-report step can fail the job.
import { createHash } from 'node:crypto';

export function cacheKey(value) {
  return createHash('md5').update(value).digest('hex');
}
