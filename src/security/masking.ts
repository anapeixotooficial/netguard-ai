export interface RedactionSummary {
  emails: number;
  hostnames: number;
  tokens: number;
  cpfs: number;
  usernames: number;
  total: number;
}

export interface MaskingResult {
  masked: string;
  redactions: RedactionSummary;
}

const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const INTERNAL_FQDN_REGEX =
  /\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)*\.(?:internal|local|corp|lan|intranet|priv)\b/gi;
const INTERNAL_HOST_PREFIX_REGEX =
  /\b(?:srv|db|fw|dc|app|adm|vpn|k8s|prod|stg)-[a-zA-Z0-9-]{2,32}\b/gi;
const TOKEN_REGEX =
  /\b(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:sk|ghp|gho|pat|api)_[A-Za-z0-9_-]{12,})\b/g;
const CPF_REGEX = /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g;
const USERNAME_KV_REGEX = /\b(user|username|account|login)=([A-Za-z0-9._-]{2,32})\b/gi;

/**
 * Masks sensitive identifiers (emails, internal hostnames, tokens/JWTs, CPFs, usernames)
 * before sending context to AI summarization or writing sanitized audit logs.
 */
export function maskSensitiveData(input: string): MaskingResult {
  const redactions: RedactionSummary = {
    emails: 0,
    hostnames: 0,
    tokens: 0,
    cpfs: 0,
    usernames: 0,
    total: 0,
  };

  let masked = input;

  masked = masked.replace(TOKEN_REGEX, () => {
    redactions.tokens += 1;
    return '[TOKEN_MASKED]';
  });

  masked = masked.replace(EMAIL_REGEX, () => {
    redactions.emails += 1;
    return '[EMAIL_MASKED]';
  });

  masked = masked.replace(INTERNAL_FQDN_REGEX, () => {
    redactions.hostnames += 1;
    return '[HOST_MASKED]';
  });

  masked = masked.replace(INTERNAL_HOST_PREFIX_REGEX, () => {
    redactions.hostnames += 1;
    return '[HOST_MASKED]';
  });

  masked = masked.replace(CPF_REGEX, () => {
    redactions.cpfs += 1;
    return '[CPF_MASKED]';
  });

  masked = masked.replace(USERNAME_KV_REGEX, (_match, key: string) => {
    redactions.usernames += 1;
    return `${key}=[USER_MASKED]`;
  });

  redactions.total =
    redactions.emails +
    redactions.hostnames +
    redactions.tokens +
    redactions.cpfs +
    redactions.usernames;

  return { masked, redactions };
}

/**
 * Recursively masks string fields in an object before exporting to logs or AI advisors.
 */
export function maskStructuredContext(value: unknown): unknown {
  if (typeof value === 'string') {
    return maskSensitiveData(value).masked;
  }
  if (Array.isArray(value)) {
    return value.map((item) => maskStructuredContext(item));
  }
  if (value !== null && typeof value === 'object') {
    const output: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value)) {
      output[key] = maskStructuredContext(val);
    }
    return output;
  }
  return value;
}
