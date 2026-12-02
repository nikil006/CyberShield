const API_BASE = '/api';

export function getStoredToken() {
  return localStorage.getItem('cybershield_token');
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem('cybershield_token', token);
  } else {
    localStorage.removeItem('cybershield_token');
  }
}

export class ApiError extends Error {
  constructor(message, status = 500, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

export async function apiRequest(path, options = {}) {
  const {
    method = 'GET',
    body = null,
    headers = {},
    timeoutMs = 15000,
    isBlob = false,
  } = options;

  const token = getStoredToken();
  const requestHeaders = {
    ...headers,
  };

  if (token && !requestHeaders.Authorization) {
    requestHeaders.Authorization = `Bearer ${token}`;
  }

  if (body !== null && !(body instanceof FormData)) {
    requestHeaders['Content-Type'] = 'application/json';
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      method,
      headers: requestHeaders,
      body: body !== null ? (body instanceof FormData ? body : JSON.stringify(body)) : undefined,
      signal: controller.signal,
    });

    if (isBlob) {
      if (!response.ok) {
        let message = 'Failed to download file.';
        try {
          const errJson = await response.json();
          message = errJson.error || message;
        } catch {
          // ignore
        }
        throw new ApiError(message, response.status);
      }
      return await response.blob();
    }

    let data = null;
    const text = await response.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text };
      }
    }

    if (!response.ok) {
      if (response.status === 401) {
        window.dispatchEvent(new CustomEvent('cybershield:unauthorized'));
      }
      const message =
        data?.error ||
        data?.message ||
        `Request failed with status ${response.status}.`;
      throw new ApiError(message, response.status, data);
    }

    return data;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err.name === 'AbortError') {
      throw new ApiError('Request timed out. Please check your connection and try again.', 408);
    }
    throw new ApiError(
      'Unable to connect to CyberShield backend service. Ensure the Flask server is running.',
      0
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function downloadCsv(path, filename) {
  const blob = await apiRequest(path, { isBlob: true });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', filename);
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
