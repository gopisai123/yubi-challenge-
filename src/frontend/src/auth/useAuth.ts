import { useSyncExternalStore } from "react";
import { clearApiToken, getApiToken, setApiToken, subscribeToAuth } from "./session";

export function useAuth() {
  const token = useSyncExternalStore(subscribeToAuth, getApiToken, () => null);

  return {
    token,
    isAuthenticated: token !== null,
    authenticate: setApiToken,
    disconnect: clearApiToken,
  };
}
