import { useCallback, useMemo, useState, type ReactNode } from "react";
import { AuthContext, type AuthContextValue } from "./authStore";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [accessToken, setAccessTokenState] = useState<string | null>(null);
  const [tokenRejected, setTokenRejected] = useState(false);

  const setAccessToken = useCallback((token: string) => {
    setAccessTokenState(token);
    setTokenRejected(false);
  }, []);

  const clearAccessToken = useCallback(() => {
    setAccessTokenState(null);
    setTokenRejected(false);
  }, []);

  const markTokenRejected = useCallback(() => {
    setTokenRejected(true);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      accessToken,
      tokenRejected,
      setAccessToken,
      clearAccessToken,
      markTokenRejected,
    }),
    [accessToken, tokenRejected, setAccessToken, clearAccessToken, markTokenRejected],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
