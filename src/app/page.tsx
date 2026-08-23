"use client";

import { useRef, useState } from "react";
import type { AnalysisResult } from "@/types/analysis";
import { ScannerForm } from "@/components/ScannerForm";
import { ScanningState } from "@/components/ScanningState";
import { ResultsView } from "@/components/ResultsView";

type ViewState =
  | { status: "idle" }
  | { status: "loading"; target: string }
  | { status: "result"; result: AnalysisResult }
  | { status: "error"; message: string };

export default function Home() {
  const [state, setState] = useState<ViewState>({ status: "idle" });
  const resultsRef = useRef<HTMLDivElement>(null);

  async function handleAnalyze(url: string) {
    setState({ status: "loading", target: url });
    // Give the investigation animation a minimum stage time so the flow
    // reads as a real investigation even when the API responds instantly.
    const minDelay = new Promise((resolve) => setTimeout(resolve, 1600));

    try {
      const [response] = await Promise.all([
        fetch("/api/analyze", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ url }),
        }),
        minDelay,
      ]);

      const data = await response.json();

      if (!response.ok) {
        setState({ status: "error", message: data?.error ?? "Couldn't analyze this URL." });
        return;
      }

      setState({ status: "result", result: data.result as AnalysisResult });
      requestAnimationFrame(() => {
        resultsRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    } catch {
      setState({
        status: "error",
        message: "Network error — couldn't reach the analysis service. Please try again.",
      });
    }
  }

  function reset() {
    setState({ status: "idle" });
  }

  const isLoading = state.status === "loading";
  const errorMessage = state.status === "error" ? state.message : null;

  return (
    <main className="flex-1 flex flex-col">
      {/* --- Top bar --- */}
      <header className="w-full border-b" style={{ borderColor: "var(--hairline)" }}>
        <div className="max-w-6xl mx-auto px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <BrandMark />
            <span className="font-display font-semibold text-[15px] tracking-tight">CyberByte AI</span>
          </div>
          <span
            className="hidden sm:inline-flex items-center gap-1.5 text-xs font-mono rounded-full border px-3 py-1"
            style={{ borderColor: "var(--hairline)", color: "var(--text-muted)" }}
          >
            <span className="h-1.5 w-1.5 rounded-full animate-pulse-dot" style={{ background: "var(--signal)" }} />
            analyst online
          </span>
        </div>
      </header>

      {/* --- Hero / scanner (shown when idle or loading) --- */}
      {state.status !== "result" && (
        <section className="grid-texture flex-1 flex flex-col items-center justify-center px-6 py-20 sm:py-28">
          <div className="w-full max-w-2xl flex flex-col items-center text-center">
            <span
              className="mb-5 inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-mono"
              style={{ borderColor: "var(--hairline-bright)", color: "var(--text-secondary)", background: "var(--panel)" }}
            >
              AI-powered intelligence for a safer web
            </span>
            <h1 className="font-display text-4xl sm:text-5xl font-semibold tracking-tight leading-[1.1] mb-4">
              Analyze suspicious websites
              <br />
              before you trust them.
            </h1>
            <p className="mb-10 max-w-lg text-[15px] sm:text-base" style={{ color: "var(--text-secondary)" }}>
              Paste any URL. CyberByte AI investigates domain structure, phishing
              language, and brand-impersonation patterns, then explains the
              evidence in plain English.
            </p>

            {!isLoading && (
              <ScannerForm onSubmit={handleAnalyze} isLoading={isLoading} errorMessage={errorMessage} />
            )}
            {isLoading && <ScanningState target={state.target} />}
          </div>
        </section>
      )}

      {/* --- Results --- */}
      {state.status === "result" && (
        <section ref={resultsRef} className="flex-1 px-6 py-12 sm:py-16">
          <ResultsView result={state.result} onReset={reset} />
        </section>
      )}

      <footer className="border-t px-6 py-6" style={{ borderColor: "var(--hairline)" }}>
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs font-mono" style={{ color: "var(--text-muted)" }}>
          <span>CyberByte AI — built for a university hackathon demo.</span>
          <span>Not a substitute for enterprise threat intelligence.</span>
        </div>
      </footer>
    </main>
  );
}

function BrandMark() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden>
      <path
        d="M12 2 4 5.5v6c0 5.2 3.4 9.4 8 10.5 4.6-1.1 8-5.3 8-10.5v-6L12 2Z"
        stroke="var(--signal)"
        strokeWidth="1.6"
        strokeLinejoin="round"
      />
      <path
        d="M9 12.3l2 2 4-4.4"
        stroke="var(--signal)"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
