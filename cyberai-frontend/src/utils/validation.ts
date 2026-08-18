const IP_RE = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
const URL_RE = /^https?:\/\/.+/;

export function isValidIP(s: string): boolean {
  return IP_RE.test(s.trim());
}

export function isValidDomain(s: string): boolean {
  return DOMAIN_RE.test(s.trim());
}

export function isValidTarget(s: string): boolean {
  const v = s.trim();
  return IP_RE.test(v) || DOMAIN_RE.test(v) || URL_RE.test(v) || v === 'localhost';
}

export function sanitizeTarget(s: string): string {
  return s.trim().replace(/[^a-zA-Z0-9.:/\-_]/g, '');
}
