import { ApiError } from '../services/api';

export type ApiErrorCategory =
  | 'tenant_required'
  | 'unauthorized'
  | 'forbidden'
  | 'not_found'
  | 'conflict'
  | 'validation'
  | 'timeout'
  | 'network'
  | 'server'
  | 'unknown';

export interface FormattedApiError {
  category: ApiErrorCategory;
  title: string;
  message: string;
  status?: number;
  code?: string;
  endpoint?: string;
  retryable: boolean;
}

function sanitizeMessage(raw: string): string {
  const collapsed = String(raw || '')
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/\b(sk-[A-Za-z0-9_\-]{8,}|AIza[0-9A-Za-z\-_]{8,}|xai-[A-Za-z0-9_\-]{8,}|gsk_[A-Za-z0-9_\-]{8,})\b/g, '[REDACTED_KEY]')
    .replace(/\s+/g, ' ')
    .trim();
  if (!collapsed) return '';
  return collapsed.length > 260 ? `${collapsed.slice(0, 257)}...` : collapsed;
}

export function formatApiError(err: unknown, fallbackMessage = 'Request failed'): FormattedApiError {
  if (err instanceof ApiError) {
    const detail = sanitizeMessage(err.detail || err.message);
    const code = err.code;
    const status = err.status;

    if (code === 'TIMEOUT' || status === 408) {
      return {
        category: 'timeout',
        title: 'Request Timed Out',
        message: detail || 'The server did not respond in time. Please try again.',
        status,
        code: code || 'TIMEOUT',
        endpoint: err.endpoint,
        retryable: true,
      };
    }

    if (code === 'NETWORK_ERROR' || status === 0) {
      return {
        category: 'network',
        title: 'Network Unreachable',
        message: detail || 'Unable to reach the AegisCore backend service.',
        status,
        code: code || 'NETWORK_ERROR',
        endpoint: err.endpoint,
        retryable: true,
      };
    }

    if (
      status === 400 &&
      (code === 'TENANT_SELECTION_REQUIRED' || detail.toUpperCase().includes('TENANT_SELECTION_REQUIRED'))
    ) {
      return {
        category: 'tenant_required',
        title: 'Tenant Context Required',
        message: 'Select an authorized Organization and Workspace before performing this action.',
        status,
        code: 'TENANT_SELECTION_REQUIRED',
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status === 401 || code === 'AUTH_FAILED' || detail === 'AUTH_FAILED') {
      return {
        category: 'unauthorized',
        title: 'Authentication Expired',
        message: 'Your session is missing or has expired. Please sign in again.',
        status: 401,
        code: 'AUTH_FAILED',
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status === 403 || code === 'PERMISSION_DENIED' || detail.toUpperCase().includes('PERMISSION_DENIED')) {
      return {
        category: 'forbidden',
        title: 'Permission Denied',
        message: detail || 'Your active tenant role lacks permission for this operation.',
        status: 403,
        code: code || 'PERMISSION_DENIED',
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status === 404) {
      return {
        category: 'not_found',
        title: 'Resource Not Found',
        message: detail || 'The requested resource or endpoint could not be found.',
        status,
        code,
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status === 409) {
      return {
        category: 'conflict',
        title: 'Version Conflict',
        message: detail || 'This resource was modified elsewhere. Reload the latest version and try again.',
        status: 409,
        code: code || 'CONFLICT',
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status === 400 || status === 422) {
      return {
        category: 'validation',
        title: 'Validation Error',
        message: detail || 'The server rejected the submitted parameters.',
        status,
        code,
        endpoint: err.endpoint,
        retryable: false,
      };
    }

    if (status >= 500) {
      return {
        category: 'server',
        title: 'Server Error',
        message: detail && !detail.startsWith('HTTP ') ? detail : `Backend returned an internal error (HTTP ${status}).`,
        status,
        code,
        endpoint: err.endpoint,
        retryable: true,
      };
    }

    return {
      category: 'unknown',
      title: 'Request Failed',
      message: detail || fallbackMessage,
      status,
      code,
      endpoint: err.endpoint,
      retryable: status >= 500,
    };
  }

  if (err && typeof err === 'object') {
    const anyErr = err as { name?: string; message?: string; status?: number; code?: string };
    const name = anyErr.name || '';
    const msg = sanitizeMessage(anyErr.message || '');

    if (name === 'AbortError' || name === 'TimeoutError' || msg.toLowerCase().includes('timed out')) {
      return {
        category: 'timeout',
        title: 'Request Timed Out',
        message: msg || 'The request timed out before completion.',
        status: 408,
        code: 'TIMEOUT',
        retryable: true,
      };
    }

    if (name === 'TypeError' || msg.toLowerCase().includes('failed to fetch') || msg.toLowerCase().includes('networkerror')) {
      return {
        category: 'network',
        title: 'Network Unreachable',
        message: 'Unable to reach the AegisCore backend service.',
        status: 0,
        code: 'NETWORK_ERROR',
        retryable: true,
      };
    }

    if (msg) {
      return {
        category: 'unknown',
        title: 'Request Failed',
        message: msg,
        status: anyErr.status,
        code: anyErr.code,
        retryable: false,
      };
    }
  }

  return {
    category: 'unknown',
    title: 'Request Failed',
    message: fallbackMessage,
    retryable: false,
  };
}

export function getApiErrorMessage(err: unknown, fallback = 'Request failed'): string {
  const formatted = formatApiError(err, fallback);
  return `${formatted.title}: ${formatted.message}`;
}

export function notifyFeedback(
  type: 'success' | 'error' | 'warning' | 'info',
  message: string,
  title?: string,
): void {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(
      new CustomEvent('cyberai:notify', {
        detail: { type, title, message },
      }),
    );
  }
}
