import { useCallback, useEffect, useRef, useState } from "react";
import type { z } from "zod";
import { ApiError, api } from "./api/client";

export type Resource<T> = {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  // stale: a refresh failed or has not succeeded for a while, so what is
  // shown may be out of date.
  stale: boolean;
  updatedAt: number | undefined;
  refresh: () => void;
};

// useResource loads a GET endpoint, keeps the last good data when a refresh
// fails (and says so), and refreshes on an interval while the tab is visible.
export function useResource<T extends z.ZodType>(path: string | null, schema: T, refreshMs = 15000): Resource<z.infer<T>> {
  const [data, setData] = useState<z.infer<T>>();
  const [error, setError] = useState<ApiError>();
  const [loading, setLoading] = useState(path !== null);
  const [updatedAt, setUpdatedAt] = useState<number>();
  const [tick, setTick] = useState(0);
  const [now, setNow] = useState(Date.now());
  const seq = useRef(0);

  useEffect(() => {
    if (path === null) return;
    const mine = ++seq.current;
    let alive = true;
    api
      .get(path, schema)
      .then((d) => {
        if (!alive || mine !== seq.current) return;
        setData(d);
        setError(undefined);
        setUpdatedAt(Date.now());
      })
      .catch((e: unknown) => {
        if (!alive || mine !== seq.current) return;
        setError(e instanceof ApiError ? e : new ApiError(0, "error", "Something went wrong."));
      })
      .finally(() => alive && mine === seq.current && setLoading(false));
    return () => {
      alive = false;
    };
    // schema objects are module constants
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick]);

  useEffect(() => {
    if (path === null || refreshMs <= 0) return;
    const t = setInterval(() => {
      setNow(Date.now());
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    }, refreshMs);
    return () => clearInterval(t);
  }, [path, refreshMs]);

  const refresh = useCallback(() => setTick((n) => n + 1), []);
  const stale = data !== undefined && (error !== undefined || (refreshMs > 0 && updatedAt !== undefined && now - updatedAt > refreshMs * 3));
  return { data, error, loading: loading && data === undefined, stale, updatedAt, refresh };
}
