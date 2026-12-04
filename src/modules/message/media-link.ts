/**
 * Signed, expiring download links for stored message media (docs/designs/mcp-media-links.md). A link is a bearer
 * credential for one file: it is not tied to the API key that minted it. The payload is signed, not encrypted, so it
 * shows the chat id, and it is kept out of logs.
 */
import { Injectable } from '@nestjs/common';
import { createHmac, randomBytes, timingSafeEqual } from 'crypto';
import { createLogger } from '../../common/services/logger.service';

export const MEDIA_LINK_TTL_SECONDS = 3600;
const MIN_SECRET_LENGTH = 32;

export interface MediaLinkPayload {
  /** Session id */
  s: string;
  /** Chat id */
  c: string;
  /** WhatsApp message id */
  m: string;
  /** Expiry, epoch seconds */
  e: number;
}

const signature = (key: Buffer, body: string): string => createHmac('sha256', key).update(body).digest('base64url');

export function signMediaToken(key: Buffer, payload: MediaLinkPayload): string {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${body}.${signature(key, body)}`;
}

/** The payload of a token this key signed and that has not expired, else null. Never throws. */
export function verifyMediaToken(
  key: Buffer,
  token: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): MediaLinkPayload | null {
  try {
    const [body, given, ...rest] = token.split('.');
    if (given === undefined || rest.length > 0) return null;
    const expected = Buffer.from(signature(key, body));
    const actual = Buffer.from(given);
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) return null;
    // Parsed only once the signature holds.
    const { s, c, m, e } = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as MediaLinkPayload;
    if (typeof s !== 'string' || typeof c !== 'string' || typeof m !== 'string') return null;
    if (!Number.isInteger(e) || e <= nowSeconds) return null;
    return { s, c, m, e };
  } catch {
    return null;
  }
}

/** `path` with the token of a media link cut out, for a log line. */
export function redactMediaLinkPath(path: string): string {
  return path.replace(/(\/media-links\/)[^?#]+/i, '$1<redacted>');
}

/** `Content-Disposition` for a download under `filename`: an ASCII fallback and the RFC 5987 form. */
export function attachmentDisposition(filename: string): string {
  const ascii = filename.replace(/[^\x20-\x7e]|["\\]/g, '_');
  // The round trip replaces a lone surrogate, which encodeURIComponent throws on.
  const encoded = encodeURIComponent(Buffer.from(filename, 'utf8').toString('utf8')).replace(
    /['()*]/g,
    char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

@Injectable()
export class MediaLinkService {
  private readonly key: Buffer;

  constructor() {
    const secret = process.env.MEDIA_LINK_SECRET ?? '';
    if (secret.length >= MIN_SECRET_LENGTH) {
      this.key = Buffer.from(secret);
      return;
    }
    if (secret) {
      createLogger('MediaLinkService').warn(
        `MEDIA_LINK_SECRET is shorter than ${MIN_SECRET_LENGTH} characters and is not used`,
      );
    }
    // ponytail: a random per-process key means links die on restart and do not work across nodes; set
    // MEDIA_LINK_SECRET on a multi-node deployment.
    this.key = randomBytes(32);
  }

  mint(sessionId: string, chatId: string, waMessageId: string): { token: string; expiresAt: string } {
    const e = Math.floor(Date.now() / 1000) + MEDIA_LINK_TTL_SECONDS;
    return {
      token: signMediaToken(this.key, { s: sessionId, c: chatId, m: waMessageId, e }),
      expiresAt: new Date(e * 1000).toISOString(),
    };
  }

  verify(token: string): MediaLinkPayload | null {
    return verifyMediaToken(this.key, token);
  }
}
