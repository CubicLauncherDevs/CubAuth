export interface ErrorDetails {
  service?: 'discord' | 'cloudflare';
  operation?: string;
  upstreamStatus?: number;
  upstreamCode?: string;
  banReason?: string | null;
  bannedAt?: string | null;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: ErrorDetails) {
    super(message);
    this.name = code;
  }
}

/** The reason is only delivered after the caller proved control of the Discord account and tab. */
export const accountBanned = (reason?: string | null, bannedAt?: number | null) =>
  new ApiError(403, 'AccountBanned', 'This account is disabled.', {
    banReason: reason ?? null,
    bannedAt: bannedAt ? new Date(bannedAt * 1000).toISOString() : null,
  });

export const invalidToken = () => new ApiError(403, 'ForbiddenOperationException', 'Invalid token.');
export const invalidCredentials = () => new ApiError(403, 'ForbiddenOperationException', 'Invalid credentials. Invalid username or password.');
export const badRequest = (message: string) => new ApiError(400, 'IllegalArgumentException', message);
