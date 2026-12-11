import { ENV_CONFIG } from '@/config/constants';

export type ApiErrorCode = 'NETWORK_UNAVAILABLE' | 'TIMEOUT' | 'HTTP_ERROR';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode;

  constructor(message: string, status: number, code: ApiErrorCode = 'HTTP_ERROR') {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  params?: Record<string, string | number | boolean | undefined>;
  signal?: AbortSignal;
  timeoutMs?: number;
}

class HttpApiClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = baseUrl.replace(/\/$/, '');
  }

  private buildUrl(path: string, params?: RequestOptions['params']): string {
    const cleanPath = path.startsWith('/') ? path : `/${path}`;
    const url = new URL(`${this.baseUrl}${cleanPath}`);
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== '') {
          url.searchParams.set(key, String(value));
        }
      }
    }
    return url.toString();
  }

  async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const { method = 'GET', body, params, signal, timeoutMs = 12_000 } = options;
    const url = this.buildUrl(path, params);

    const controller = new AbortController();
    const timeoutId = globalThis.setTimeout(() => controller.abort('TIMEOUT'), timeoutMs);

    const onExternalAbort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) {
        controller.abort(signal.reason);
      } else {
        signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    try {
      const response = await fetch(url, {
        method,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      if (!response.ok) {
        let message = `HTTP ${response.status} ${response.statusText}`;
        try {
          const errorJson = (await response.json()) as { detail?: string; message?: string };
          message = errorJson.detail ?? errorJson.message ?? message;
        } catch {
          // Keep status message
        }
        throw new ApiClientError(message, response.status, 'HTTP_ERROR');
      }

      return (await response.json()) as T;
    } catch (err) {
      if (err instanceof ApiClientError) {
        throw err;
      }
      if (controller.signal.aborted && controller.signal.reason === 'TIMEOUT') {
        throw new ApiClientError(
          `Backend request timed out after ${Math.round(timeoutMs / 1000)}s.`,
          0,
          'TIMEOUT',
        );
      }
      if (err instanceof DOMException && err.name === 'AbortError') {
        throw err;
      }
      throw new ApiClientError(
        `Unable to reach RED TEAM RECON backend at ${this.baseUrl}. Verify uvicorn is running.`,
        0,
        'NETWORK_UNAVAILABLE',
      );
    } finally {
      globalThis.clearTimeout(timeoutId);
      signal?.removeEventListener('abort', onExternalAbort);
    }
  }
}

export const apiClient = new HttpApiClient(ENV_CONFIG.apiBaseUrl);
