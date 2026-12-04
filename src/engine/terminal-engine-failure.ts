/**
 * onError reasons the engine adapters raise for failures an automatic retry cannot fix: each one
 * already carries a remedy only the operator can apply (re-scan, stop another instance, delete a
 * stale profile, resolve an account block). The adapters build their messages from these constants,
 * so the session lifecycle can tell them apart from a failed launch or a network error, which a
 * service-level reconnect retries instead of landing FAILED.
 */
export const AUTH_FAILURE_REASON = 'Authentication failed';
export const STALE_PROFILE_ADVICE = "WhatsApp Web's page context was destroyed during startup.";
export const CONNECTION_REPLACED_REASON = 'Connection replaced by another instance (440)';
export const ACCOUNT_REJECTED_REASON = 'Account rejected by WhatsApp (403)';
export const LOGOUT_CLEANUP_FAILED_REASON = 'Logged out by WhatsApp, but the local credential cleanup failed';

const TERMINAL_PREFIXES = [
  AUTH_FAILURE_REASON,
  CONNECTION_REPLACED_REASON,
  ACCOUNT_REJECTED_REASON,
  LOGOUT_CLEANUP_FAILED_REASON,
];

export function isKnownTerminalEngineFailure(reason: string): boolean {
  return TERMINAL_PREFIXES.some(prefix => reason.startsWith(prefix)) || reason.includes(STALE_PROFILE_ADVICE);
}

/** Chromium net errors, Node socket and DNS codes, and Puppeteer's navigation deadline: the network said no. */
const TRANSIENT_NETWORK_FAILURE = new RegExp(
  'net::ERR_(NAME_NOT_RESOLVED|NAME_RESOLUTION_FAILED|INTERNET_DISCONNECTED|NETWORK_CHANGED|ADDRESS_UNREACHABLE|' +
    'CONNECTION_(REFUSED|RESET|CLOSED|TIMED_OUT|ABORTED|FAILED)|TIMED_OUT|PROXY_CONNECTION_FAILED)\\b|' +
    '\\b(ENOTFOUND|EAI_AGAIN|ECONNRESET|ECONNREFUSED|ETIMEDOUT|ENETUNREACH|EHOSTUNREACH)\\b|' +
    'Navigation timeout of \\d+ ms exceeded',
);

/** A launch failure that a later attempt can get past on its own, so it must never leave a session FAILED. */
export function isTransientNetworkFailure(reason: string): boolean {
  return !isKnownTerminalEngineFailure(reason) && TRANSIENT_NETWORK_FAILURE.test(reason);
}
