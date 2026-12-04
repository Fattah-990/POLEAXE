"use client";
import React, { useEffect, useState } from "react";
import { Database, FileCode2, Folder, RefreshCw, Search } from "lucide-react";
import { apiFetch } from "@/lib/api";

export default function RepositoryCenterPage() {
  const [repos, setRepos] = useState<any[]>([]);
  const [selectedRepo, setSelectedRepo] = useState<string>("SecLists");
  const [subpath, setSubpath] = useState<string>("");
  const [query, setQuery] = useState<string>("");
  const [files, setFiles] = useState<any[]>([]);
  const [preview, setPreview] = useState<any>(null);
  const [syncing, setSyncing] = useState<string>("");
  const [error, setError] = useState<string>("");

  const loadRepos = () => apiFetch("/repositories").then(setRepos).catch((e) => setError(e.message));
  const loadFiles = (repo: string, p: string, q: string) => {
    apiFetch(`/repositories/${repo}/files?path=${encodeURIComponent(p)}&q=${encodeURIComponent(q)}`)
      .then((res) => setFiles(res.items || []))
      .catch(() => setFiles([]));
  };

  useEffect(() => {
    loadRepos();
  }, []);

  useEffect(() => {
    loadFiles(selectedRepo, subpath, query);
  }, [selectedRepo, subpath]);

  const handleSync = async (name: string) => {
    setSyncing(name);
    setError("");
    try {
      await apiFetch(`/repositories/${name}/sync`, { method: "POST" });
      await loadRepos();
      loadFiles(selectedRepo, "", "");
    } catch (e: any) {
      setError(e.message);
    } finally {
      setSyncing("");
    }
  };

  const openFile = async (relPath: string) => {
    try {
      const res = await apiFetch(`/repositories/${selectedRepo}/preview?path=${encodeURIComponent(relPath)}`);
      setPreview(res);
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Repository Center</h1>
        <p className="text-sm text-px-muted">
          Curated, version-pinned offensive security knowledge bases (SecLists, PayloadsAllTheThings, Nuclei-Templates). Read-only browsing with checksum &amp; license tracking.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-px-danger/15 border border-px-danger/40 text-xs text-px-danger">{error}</div>}

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {repos.map((r) => (
          <div
            key={r.name}
            onClick={() => {
              setSelectedRepo(r.name);
              setSubpath("");
              setPreview(null);
            }}
            className={`px-card p-5 cursor-pointer transition space-y-3 ${
              selectedRepo === r.name ? "border-px-accent ring-1 ring-px-accent/50 bg-px-elevated/80" : "hover:border-px-accent/40"
            }`}
          >
            <div className="flex items-center justify-between">
              <div className="font-semibold flex items-center gap-2">
                <Database className="w-4 h-4 text-px-accent" /> {r.name}
              </div>
              <span className={`text-[11px] font-mono px-2 py-0.5 rounded ${r.installed ? "bg-px-success/15 border border-px-success/35 text-px-success font-medium" : "bg-px-warning/15 border border-px-warning/35 text-px-warning font-medium"}`}>
                {r.installed ? r.version : "Not Synced"}
              </span>
            </div>
            <div className="text-xs text-px-muted font-mono">
              Category: {r.category} • License: {r.license}
            </div>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                handleSync(r.name);
              }}
              disabled={syncing === r.name}
              className="w-full px-btn-secondary text-xs py-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncing === r.name ? "animate-spin" : ""}`} />
              {syncing === r.name ? "Syncing from Git..." : r.installed ? "Sync / Update Repository" : "Clone Repository"}
            </button>
          </div>
        ))}
      </div>

      {/* Browser & Previewer */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="px-card p-5 space-y-4">
          <div className="flex items-center gap-2">
            <input
              className="px-input text-xs"
              placeholder={`Search files inside ${selectedRepo}...`}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <button onClick={() => loadFiles(selectedRepo, subpath, query)} className="px-btn-primary text-xs">
              <Search className="w-4 h-4" />
            </button>
          </div>

          {subpath && (
            <button
              onClick={() => setSubpath(subpath.split("/").slice(0, -1).join("/"))}
              className="text-xs font-mono text-px-accent hover:underline"
            >
              ← Back to parent ({subpath})
            </button>
          )}

          <div className="divide-y divide-px-border/50 max-h-[420px] overflow-y-auto">
            {files.map((item) => (
              <button
                key={item.path}
                onClick={() => (item.is_dir ? setSubpath(item.path) : openFile(item.path))}
                className="w-full flex items-center justify-between py-2 px-2 hover:bg-px-elevated rounded text-left text-xs"
              >
                <span className="flex items-center gap-2 font-mono truncate">
                  {item.is_dir ? <Folder className="w-4 h-4 text-px-accent shrink-0" /> : <FileCode2 className="w-4 h-4 text-px-muted shrink-0" />}
                  {item.path}
                </span>
                {!item.is_dir && <span className="text-[11px] text-px-muted ml-2 shrink-0">{(item.size_bytes / 1024).toFixed(1)} KB</span>}
              </button>
            ))}
            {files.length === 0 && (
              <div className="py-10 text-center text-xs text-px-muted">
                Repository not synced yet or no files match. Click <strong>Clone Repository</strong> above or run <code>scripts/sync_repositories.sh</code>.
              </div>
            )}
          </div>
        </div>

        <div className="px-card p-5 space-y-3">
          <div className="flex items-center justify-between border-b border-px-border pb-2">
            <span className="text-xs font-mono text-px-accent">{preview ? preview.path : "File / Wordlist / Template Preview"}</span>
            {preview?.truncated && <span className="text-[11px] text-px-warning">Preview truncated (first 32KB)</span>}
          </div>
          <pre className="font-mono text-xs text-px-text bg-px-bg p-4 rounded-lg border border-px-border max-h-[440px] overflow-auto whitespace-pre-wrap">
            {preview ? preview.content : "Select a wordlist, payload guide, or Nuclei YAML template to inspect its contents."}
          </pre>
        </div>
      </div>
    </div>
  );
}
