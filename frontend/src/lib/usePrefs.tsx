"use client";

import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { DEFAULT_PREFS, PREF_COOKIES, htmlAttributes, prefCookie, type Prefs } from "./prefs";

interface PrefsContextValue extends Prefs {
  set: <K extends keyof Prefs>(key: K, value: Prefs[K]) => void;
}

const PrefsContext = createContext<PrefsContextValue | null>(null);

const ATTRS = ["data-theme", "data-density", "data-nav"] as const;

/** Holds the display preferences; a change is stamped on <html> at once and remembered in a cookie. */
export function PrefsProvider({ initial = DEFAULT_PREFS, children }: { initial?: Prefs; children: ReactNode }) {
  const [prefs, setPrefs] = useState<Prefs>(initial);
  const latest = useRef(prefs);
  const set = useCallback(<K extends keyof Prefs>(key: K, value: Prefs[K]) => {
    const next = { ...latest.current, [key]: value };
    latest.current = next;
    const attrs = htmlAttributes(next);
    const root = document.documentElement;
    for (const a of ATTRS) {
      const v = attrs[a];
      if (v) root.setAttribute(a, v);
      else root.removeAttribute(a);
    }
    document.cookie = prefCookie(PREF_COOKIES[key], value);
    setPrefs(next);
  }, []);
  const value = useMemo(() => ({ ...prefs, set }), [prefs, set]);
  return <PrefsContext.Provider value={value}>{children}</PrefsContext.Provider>;
}

/** Outside a provider (a component rendered alone in a test) the defaults apply and set() does nothing. */
export function usePrefs(): PrefsContextValue {
  return useContext(PrefsContext) ?? { ...DEFAULT_PREFS, set: () => {} };
}
