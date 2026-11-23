"use client";
import React from "react";
import ToolRunnerPanel from "@/components/ui/ToolRunnerPanel";

export default function ScanningPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Scanning &amp; Enumeration</h1>
        <p className="text-sm text-px-muted">
          Execute Nuclei (curated templates) and FFUF (SecLists wordlists) with strict rate limits, safe presets, and automatic finding normalization.
        </p>
      </div>
      <ToolRunnerPanel category="scanning" />
    </div>
  );
}
