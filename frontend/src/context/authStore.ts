import { createContext } from "react";

export interface AuthContextValue {
  /** In-memory Bearer JWT only - never persisted to web storage or logged. */
  accessToken: string | null;
  /** True when APIShield rejected the current active token with 401. */
  tokenRejected: boolean;
  setAccessToken: (token: string) => void;
  clearAccessToken: () => void;
  markTokenRejected: () => void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);
