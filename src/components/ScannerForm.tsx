"use client";

import { useState, type FormEvent } from "react";

const EXAMPLES = [
  { label: "paypa1-secure-login.verify-account.xyz", risk: "high" },
  { label: "github.com", risk: "safe" },
  { label: "http://192.168.4.21/wp-admin/update.php", risk: "critical" },
  { label: "amazon.account-billing-update.support", risk: "high" },
];

export function ScannerForm({
  onSubmit,
  isLoading,
  errorMessage,
}: {
  onSubmit: (url: string) => void;
  isLoading: boolean;
  errorMessage: string | null;
}) {
  const [value, setValue] = useState("");

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!value.trim() || isLoading) return;
    onSubmit(value.trim());
  }

  return (
    <div className="w-full max-w-2xl">
      <form onSubmit={handleSubmit} className="relative">
        <div
          className="flex items-center gap-3 rounded-xl border px-4 py-3.5 sm:px-5 sm:py-4 transition-colors focus-within:border-[var(--signal)]"
          style={{ borderColor: "var(--hairline-bright)", background: "var(--panel)" }}
        >
          <span className="font-mono text-sm hidden sm:block" style={{ color: "var(--signal)" }}>
            &gt;
          </span>
          <input
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="Paste a URL to analyze — e.g. secure-login-update.com"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            disabled={isLoading}
            className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm sm:text-base placeholder:opacity-60 disabled:opacity-50"
            style={{ color: "var(--text-primary)" }}
            aria-label="URL to analyze"
          />
          <button
            type="submit"
            disabled={isLoading || !value.trim()}
            className="flex-shrink-0 rounded-lg px-3.5 py-2 sm:px-5 sm:py-2.5 font-display font-semibold text-xs sm:text-sm transition-all disabled:opacity-40 disabled:cursor-not-allowed hover:brightness-110 active:scale-[0.98] whitespace-nowrap"
            style={{ background: "var(--signal)", color: "#06231f" }}
          >
            {isLoading ? "Analyzing…" : "Analyze Website"}
          </button>
        </div>
      </form>

      {errorMessage && (
        <p className="mt-3 text-sm font-mono" style={{ color: "var(--sev-high)" }}>
          {errorMessage}
        </p>
      )}

      <div className="mt-5 flex flex-wrap items-center gap-2">
        <span className="text-xs font-mono uppercase tracking-widest mr-1" style={{ color: "var(--text-muted)" }}>
          Try:
        </span>
        {EXAMPLES.map((ex) => (
          <button
            key={ex.label}
            type="button"
            disabled={isLoading}
            onClick={() => {
              setValue(ex.label);
              onSubmit(ex.label);
            }}
            className="rounded-full border px-3 py-1.5 text-xs font-mono transition-colors disabled:opacity-40"
            style={{
              borderColor: "var(--hairline)",
              color: "var(--text-secondary)",
              background: "var(--panel-raised)",
            }}
            onMouseEnter={(e) => (e.currentTarget.style.borderColor = "var(--hairline-bright)")}
            onMouseLeave={(e) => (e.currentTarget.style.borderColor = "var(--hairline)")}
          >
            {ex.label}
          </button>
        ))}
      </div>
    </div>
  );
}
