"use client";
import React from "react";
import ToolRunnerPanel from "@/components/ui/ToolRunnerPanel";

export default function ReconPage() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Reconnaissance &amp; Asset Discovery</h1>
        <p className="text-sm text-px-muted">
          Run Subfinder, OWASP Amass, DNSX, HTTPX, Naabu, GAU, and Katana through schema-validated GUI forms with live command preview and automatic asset deduplication.
        </p>
      </div>
      <ToolRunnerPanel category="reconnaissance" />
    </div>
  );
}
