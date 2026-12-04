import {
  ACCOUNT_REJECTED_REASON,
  AUTH_FAILURE_REASON,
  CONNECTION_REPLACED_REASON,
  isTransientNetworkFailure,
  LOGOUT_CLEANUP_FAILED_REASON,
  STALE_PROFILE_ADVICE,
} from './terminal-engine-failure';

describe('isTransientNetworkFailure', () => {
  it.each([
    ...[
      'NAME_NOT_RESOLVED',
      'NAME_RESOLUTION_FAILED',
      'INTERNET_DISCONNECTED',
      'NETWORK_CHANGED',
      'ADDRESS_UNREACHABLE',
      'CONNECTION_REFUSED',
      'CONNECTION_RESET',
      'CONNECTION_CLOSED',
      'CONNECTION_TIMED_OUT',
      'CONNECTION_ABORTED',
      'CONNECTION_FAILED',
      'TIMED_OUT',
      'PROXY_CONNECTION_FAILED',
    ].map(code => `net::ERR_${code} at https://web.whatsapp.com/`),
    'getaddrinfo ENOTFOUND web.whatsapp.com',
    'getaddrinfo EAI_AGAIN web.whatsapp.com',
    'read ECONNRESET',
    'connect ECONNREFUSED 1.2.3.4:443',
    'connect ETIMEDOUT 1.2.3.4:443',
    'connect ENETUNREACH 1.2.3.4:443',
    'connect EHOSTUNREACH 1.2.3.4:443',
    'Navigation timeout of 30000 ms exceeded',
  ])('is true for %s', reason => {
    expect(isTransientNetworkFailure(reason)).toBe(true);
  });

  it.each([
    `${AUTH_FAILURE_REASON}: net::ERR_CONNECTION_RESET`,
    `${CONNECTION_REPLACED_REASON}. Stop the other instance.`,
    `${ACCOUNT_REJECTED_REASON}: ECONNRESET`,
    `${LOGOUT_CLEANUP_FAILED_REASON}: ETIMEDOUT`,
    `net::ERR_CONNECTION_RESET ${STALE_PROFILE_ADVICE}`,
    'Protocol error: Target closed',
    'net::ERR_INVALID_AUTH_CREDENTIALS',
    'engine.initialize() timed out after 90000ms',
    'auth timeout',
    '',
  ])('is false for %p', reason => {
    expect(isTransientNetworkFailure(reason)).toBe(false);
  });
});
