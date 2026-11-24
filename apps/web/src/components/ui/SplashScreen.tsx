"use client";
import React, { useEffect, useState } from "react";

const SPLASH_SESSION_KEY = "poleaxe_splash_seen";

export function triggerPoleaxeSplash(durationMs = 2200) {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("poleaxe:splash", { detail: { durationMs } }));
  }
}

export default function SplashScreen() {
  const [visible, setVisible] = useState(false);
  const [fading, setFading] = useState(false);
  const [durationMs, setDurationMs] = useState(2200);
  const [runKey, setRunKey] = useState(0);

  useEffect(() => {
    let fadeTimer: ReturnType<typeof setTimeout> | undefined;
    let hideTimer: ReturnType<typeof setTimeout> | undefined;

    const showSplash = (nextDurationMs: number) => {
      if (fadeTimer) clearTimeout(fadeTimer);
      if (hideTimer) clearTimeout(hideTimer);
      const safeDuration = Math.max(1200, nextDurationMs);
      setDurationMs(safeDuration);
      setRunKey((k) => k + 1);
      setFading(false);
      setVisible(true);
      fadeTimer = setTimeout(() => setFading(true), safeDuration);
      hideTimer = setTimeout(() => setVisible(false), safeDuration + 500);
    };

    try {
      if (!sessionStorage.getItem(SPLASH_SESSION_KEY)) {
        sessionStorage.setItem(SPLASH_SESSION_KEY, "1");
        showSplash(1800);
      }
    } catch {
      /* ignore storage errors */
    }

    const onCustomSplash = (ev: Event) => {
      const detail = (ev as CustomEvent<{ durationMs?: number }>).detail;
      showSplash(detail?.durationMs ?? 2200);
    };

    window.addEventListener("poleaxe:splash", onCustomSplash);
    return () => {
      window.removeEventListener("poleaxe:splash", onCustomSplash);
      if (fadeTimer) clearTimeout(fadeTimer);
      if (hideTimer) clearTimeout(hideTimer);
    };
  }, []);

  if (!visible) return null;

  const barDurationSec = Math.max(1.0, (durationMs - 150) / 1000).toFixed(2);

  return (
    <div
      className={`fixed inset-0 z-[100] flex flex-col items-center justify-center bg-px-bg px-hero-grid transition-opacity duration-500 ${
        fading ? "opacity-0 pointer-events-none" : "opacity-100"
      }`}
      aria-label="Loading POLEAXE"
    >
      <div className="relative flex flex-col items-center gap-7">
        <div className="relative flex items-center justify-center">
          <div className="absolute -inset-8 rounded-full bg-px-accent/15 blur-2xl" />
          <img
            src="/brand/logo.svg"
            alt="POLEAXE"
            className="relative w-20 h-20 object-contain drop-shadow-lg"
          />
        </div>

        <div className="w-44 h-[3px] rounded-full bg-px-border overflow-hidden">
          <div
            key={runKey}
            style={{ animationDuration: `${barDurationSec}s` }}
            className="h-full w-full rounded-full bg-gradient-to-r from-px-brand via-px-accent to-orange-400 animate-px-splash-bar"
          />
        </div>

        <p className="font-mono text-xs uppercase tracking-[0.34em] text-px-muted select-none">
          Find. Analyze. Fix.
        </p>
      </div>
    </div>
  );
}
