"use client";

import React from "react";
import { CheckCircle2, Clock, RotateCcw, Sparkles } from "lucide-react";

interface HeaderProps {
  apiStatus: "online" | "offline" | "checking";
  uptime: { h: number; m: number; s: number };
  onResetSession: () => void;
  modelName?: string;
  onOpenAiModal?: () => void;
  hasCustomKey?: boolean;
}

export default function Header({
  apiStatus,
  uptime,
  onResetSession,
  modelName = "OLLAMA (LLAMA3.2)",
  onOpenAiModal,
  hasCustomKey = false,
}: HeaderProps) {
  const pad = (n: number) => n.toString().padStart(2, "0");

  const handleReset = () => {
    const confirmed = window.confirm(
      "Confirm session reset? All chat history and active indicator tracking will be flushed to clean state."
    );
    if (confirmed) {
      onResetSession();
    }
  };

  return (
    <header className="border-b border-[var(--border-subtle)] bg-[var(--surface-panel)] px-6 py-3.5 flex items-center justify-between">
      <div className="flex items-center gap-3.5">
        <div className="h-9 px-2 rounded-md bg-[var(--surface-elevated)] border border-[var(--border-distinct)] flex items-center justify-center shrink-0">
          <img src="/logo.png" alt="Cybersicker Logo" className="h-6 w-auto object-contain" />
        </div>
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="font-heading font-extrabold text-lg text-[var(--text-high)] tracking-tight">
              CYBERSICKER
            </h1>
            <span className="font-mono text-[0.65rem] px-2 py-0.5 rounded bg-[var(--surface-elevated)] border border-[var(--border-subtle)] text-[var(--text-muted)] tracking-wider">
              DEFENSE CONSOLE // v2.5
            </span>
          </div>
          <p className="text-[0.72rem] text-[var(--text-muted)] font-body mt-0.5">
            Open-source blue-team workbench: Deep neural autoencoder anomaly scoring &amp; automated threat enrichment.
          </p>
        </div>
      </div>

      <div className="flex items-center gap-2.5 md:gap-3.5">
        {/* Status Badges */}
        <div className="hidden md:flex items-center gap-3 font-mono text-[0.7rem] border-r border-[var(--border-subtle)] pr-4">
          <div className="flex items-center gap-1.5">
            <span
              className={`w-2 h-2 rounded-full ${
                apiStatus === "online"
                  ? "bg-[var(--status-success-bd)] animate-pulse-live"
                  : "bg-[var(--status-danger-bd)]"
              }`}
            />
            <span className="text-[var(--text-muted)]">API :8000</span>
          </div>
          <button
            onClick={onOpenAiModal}
            className="flex items-center gap-1.5 hover:text-white transition-colors cursor-pointer group"
            title="Click to configure AI Engine (Google Gemini / Groq / Local)"
          >
            <CheckCircle2 className={`w-3.5 h-3.5 ${hasCustomKey ? "text-[#00ff9d]" : "text-[var(--accent-light)]"}`} />
            <span className="text-[var(--text-muted)] group-hover:text-white uppercase tracking-wider">{modelName}</span>
          </button>
        </div>

        {/* AI Engine Config Button */}
        <button
          onClick={onOpenAiModal}
          title="Configure AI Engine (Google Gemini, Groq, or Local Backend)"
          className={`font-mono text-[0.68rem] px-2.5 py-1.5 rounded bg-[var(--surface-elevated)] border transition-all duration-150 flex items-center gap-1.5 cursor-pointer uppercase tracking-wider font-semibold active:scale-95 ${
            hasCustomKey
              ? "border-[#00ff9d]/60 text-[#00ff9d] hover:bg-[#00ff9d]/10 shadow-[0_0_12px_rgba(0,255,157,0.15)]"
              : "border-[var(--border-distinct)] text-[var(--accent-light)] hover:border-[var(--accent-light)] hover:bg-[var(--accent-primary)]/15"
          }`}
        >
          <Sparkles className={`w-3 h-3 ${hasCustomKey ? "text-[#00ff9d] animate-pulse" : "text-[var(--accent-light)]"}`} />
          <span>{hasCustomKey ? "AI: CLOUD LLM" : "AI ENGINE"}</span>
        </button>

        {/* Uptime Timer */}
        <div className="hidden sm:flex items-center gap-2 font-mono text-[0.68rem]">
          <Clock className="w-3.5 h-3.5 text-[var(--text-muted)]" />
          <span className="text-[var(--text-high)] font-semibold">
            {pad(uptime.h)}:{pad(uptime.m)}:{pad(uptime.s)}
          </span>
        </div>

        {/* [RESET SESSION] Control */}
        <button
          onClick={handleReset}
          title="Reset session history and telemetry logs to boot state"
          className="font-mono text-[0.68rem] px-2.5 py-1.5 rounded bg-[var(--surface-elevated)] border border-[var(--border-distinct)] text-[var(--text-medium)] hover:text-[var(--status-danger)] hover:border-[var(--status-danger-bd)] hover:bg-[var(--status-danger-bg)]/20 active:scale-95 transition-all duration-150 flex items-center gap-1.5 cursor-pointer uppercase tracking-wider font-semibold"
        >
          <RotateCcw className="w-3 h-3 text-[var(--accent-light)] group-hover:text-[var(--status-danger)]" />
          <span className="hidden sm:inline">RESET SESSION</span>
          <span className="sm:hidden">RESET</span>
        </button>
      </div>
    </header>
  );
}
