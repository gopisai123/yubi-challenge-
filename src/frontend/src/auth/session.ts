export const API_TOKEN_STORAGE_KEY = "yubi-api-token";

const listeners = new Set<() => void>();

export function getApiToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(API_TOKEN_STORAGE_KEY) || null;
}

function notifyListeners(): void {
  listeners.forEach((listener) => listener());
}

export function subscribeToAuth(listener: () => void): () => void {
  listeners.add(listener);
  const onStorage = (event: StorageEvent) => {
    if (event.storageArea === window.sessionStorage &&
      (event.key === API_TOKEN_STORAGE_KEY || event.key === null)) {
      listener();
    }
  };
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", onStorage);
  };
}

export function setApiToken(token: string): void {
  window.sessionStorage.setItem(API_TOKEN_STORAGE_KEY, token);
  notifyListeners();
}

export function clearApiToken(): void {
  window.sessionStorage.removeItem(API_TOKEN_STORAGE_KEY);
  notifyListeners();
}
