// Have I Been Pwned "breached account" lookups. Requires a paid HIBP API key (HIBP_API_KEY).
// Password exposure checks do NOT go through the server: clients use the free k-anonymity range API directly.
import { HttpError } from './util.js';

export function createHibp(cfg, fetchImpl = globalThis.fetch) {
  return {
    configured: !!cfg.hibpApiKey,
    async breachesFor(email) {
      if (!cfg.hibpApiKey) throw new HttpError(501, 'breach_service_not_configured', 'Breach monitoring is not configured on this server (HIBP_API_KEY).');
      const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=true`;
      const res = await fetchImpl(url, { headers: { 'hibp-api-key': cfg.hibpApiKey, 'user-agent': 'Vybrium-self-hosted' } });
      if (res.status === 404) return [];
      if (res.status === 429) throw new HttpError(503, 'breach_service_busy', 'The breach service is rate limiting this server. Try again later.');
      if (!res.ok) throw new HttpError(502, 'breach_service_error', `Breach service returned ${res.status}`);
      const data = await res.json();
      return data.map((b) => b.Name);
    },
  };
}
