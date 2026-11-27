import { createContext, useCallback, useContext, useEffect, useMemo, useState, type AnchorHTMLAttributes, type ReactNode } from "react";

// A small history-API router: the server falls back to index.html for any
// non-API path, so deep links and reloads work.
type Nav = { path: string; go: (to: string) => void };
const Ctx = createContext<Nav>({ path: "/", go: () => {} });

export function Router({ children }: { children: ReactNode }) {
  const [path, setPath] = useState(window.location.pathname);
  useEffect(() => {
    const on = () => setPath(window.location.pathname);
    window.addEventListener("popstate", on);
    return () => window.removeEventListener("popstate", on);
  }, []);
  const go = useCallback((to: string) => {
    if (to !== window.location.pathname) window.history.pushState(null, "", to);
    setPath(to);
    window.scrollTo(0, 0);
  }, []);
  const v = useMemo(() => ({ path, go }), [path, go]);
  return <Ctx.Provider value={v}>{children}</Ctx.Provider>;
}

export const useNav = () => useContext(Ctx);

export function Link({ to, onClick, ...p }: { to: string } & AnchorHTMLAttributes<HTMLAnchorElement>) {
  const { go } = useNav();
  return (
    <a
      href={to}
      {...p}
      onClick={(e) => {
        onClick?.(e);
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) return;
        e.preventDefault();
        go(to);
      }}
    />
  );
}
