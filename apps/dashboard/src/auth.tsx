import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { z } from "zod";
import { ApiError, api, setCsrf, setUnauthenticatedHandler } from "./api/client";
import { Me } from "./api/schemas";

type State = { me: Me | null; ready: boolean; signIn: (me: Me) => void; signOut: () => Promise<void> };
const Ctx = createContext<State>({ me: null, ready: false, signIn: () => {}, signOut: async () => {} });
export const useAuth = () => useContext(Ctx);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);
  const apply = useCallback((m: Me | null) => {
    setCsrf(m?.csrf ?? "");
    setMe(m);
  }, []);
  useEffect(() => {
    setUnauthenticatedHandler(() => apply(null));
    api
      .get("/api/v1/auth/me", Me)
      .then(apply)
      .catch(() => apply(null))
      .finally(() => setReady(true));
  }, [apply]);
  const signOut = useCallback(async () => {
    try {
      await api.post("/api/v1/auth/logout", {}, z.object({ ok: z.boolean() }));
    } catch (e) {
      if (!(e instanceof ApiError)) throw e;
    }
    apply(null);
  }, [apply]);
  return <Ctx.Provider value={{ me, ready, signIn: apply, signOut }}>{children}</Ctx.Provider>;
}

export const useIsAdmin = () => useAuth().me?.role === "admin";
