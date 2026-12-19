"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import DOMPurify from "dompurify";
import { marked } from "marked";
import {
  Bot,
  Copy,
  Download,
  ExternalLink,
  History,
  Plus,
  RefreshCw,
  Send,
  Sparkles,
  Square,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  X,
} from "lucide-react";
import { ApiError, api } from "@/lib/api";
import type { CopilotConversation, CopilotMessage, CopilotStatus } from "@/lib/types";
import { useSocStore } from "@/store/use-soc-store";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";

const SUGGESTED_PROMPTS = [
  "What happened in the last 15 minutes?",
  "Show me the most urgent unresolved alerts.",
  "Explain why this alert scored 85.",
  "Which assets have the most failed logins?",
  "Explain the difference between R1 and R3.",
  "Could this activity be a false positive?",
  "How is the ML model performing?",
];

function SafeMarkdown({ content }: { content: string }) {
  const cleanHtml = useMemo(() => {
    const raw = marked.parse(content || "", { async: false, breaks: true }) as string;
    return DOMPurify.sanitize(raw);
  }, [content]);

  return (
    <div
      className="prose prose-sm max-w-none text-ink [&_h3]:text-[0.95rem] [&_h3]:font-semibold [&_h3]:mt-3 [&_h3]:mb-1.5 [&_p]:my-1.5 [&_ul]:my-1.5 [&_ul]:pl-4 [&_ul]:list-disc [&_li]:my-0.5 [&_code]:bg-soft [&_code]:px-1 [&_code]:py-0.5 [&_code]:rounded [&_code]:text-[0.8em] [&_blockquote]:border-l-2 [&_blockquote]:border-primary [&_blockquote]:pl-3 [&_blockquote]:text-muted [&_strong]:font-semibold"
      dangerouslySetInnerHTML={{ __html: cleanHtml }}
    />
  );
}

interface CopilotWorkspaceProps {
  compactDrawer?: boolean;
  onCloseDrawer?: () => void;
}

export function CopilotWorkspace({ compactDrawer = false, onCloseDrawer }: CopilotWorkspaceProps) {
  const router = useRouter();
  const { notify } = useToast();
  const { dataMode, copilotContext } = useSocStore();

  const [status, setStatus] = useState<CopilotStatus | null>(null);
  const [conversations, setConversations] = useState<CopilotConversation[]>([]);
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [messages, setMessages] = useState<CopilotMessage[]>([]);
  const [mode, setMode] = useState<"beginner" | "analyst">("analyst");
  const [language, setLanguage] = useState<"en" | "hi" | "hinglish">("en");
  const [input, setInput] = useState("");
  const [streamingText, setStreamingText] = useState("");
  const [busy, setBusy] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [historyFilter, setHistoryFilter] = useState("");
  const [feedbackMap, setFeedbackMap] = useState<Record<string, "helpful" | "unhelpful">>({});

  const abortRef = useRef<AbortController | null>(null);
  const endRef = useRef<HTMLDivElement | null>(null);

  const loadList = useCallback(async () => {
    try {
      const [st, convs] = await Promise.all([api.getCopilotStatus(), api.listConversations()]);
      setStatus(st);
      setConversations(convs.items);
    } catch {
      // ignore initial load errors
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList]);

  useEffect(() => {
    if (copilotContext?.id || copilotContext?.type) {
      abortRef.current?.abort();
      setStreamingText("");
    }
    if (copilotContext?.initialPrompt) {
      setInput(copilotContext.initialPrompt);
    }
    return () => {
      abortRef.current?.abort();
    };
  }, [copilotContext]);

  const openConversation = async (id: string) => {
    setActiveConvId(id);
    setShowHistory(false);
    try {
      const res = await api.getConversation(id);
      setMessages(res.messages);
      setMode(res.conversation.mode);
      setLanguage(res.conversation.language);
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Failed to load conversation", "error");
    }
  };

  const startNewConversation = () => {
    setActiveConvId(null);
    setMessages([]);
    setStreamingText("");
    setShowHistory(false);
  };

  const sendQuestion = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || busy) return;
    setBusy(true);
    setInput("");
    setStreamingText("");

    try {
      let convId = activeConvId;
      if (!convId) {
        const created = await api.createConversation({
          title: q.slice(0, 80),
          mode,
          language,
          data_mode: dataMode,
          context_type: copilotContext?.type,
          context_id: copilotContext?.id,
        });
        convId = created.id;
        setActiveConvId(convId);
        setConversations((prev) => [created, ...prev]);
      }

      const tempUserMsg: CopilotMessage = {
        id: `tmp-u-${Date.now()}`,
        role: "user",
        content_markdown: q,
        structured_json: null,
        provider: "user",
        model_name: null,
        latency_ms: null,
        created_at: new Date().toISOString(),
        evidence_refs: [],
      };
      setMessages((prev) => [...prev, tempUserMsg]);

      const controller = new AbortController();
      abortRef.current = controller;
      let acc = "";

      await api.streamCopilotMessage(
        convId,
        q,
        (chunk) => {
          acc += chunk;
          setStreamingText(acc);
          endRef.current?.scrollIntoView({ behavior: "smooth" });
        },
        (meta) => {
          setStreamingText("");
          const assistantMsg: CopilotMessage = {
            id: meta.id,
            role: "assistant",
            content_markdown: acc,
            structured_json: meta.structured_json,
            provider: meta.provider,
            model_name: meta.model_name,
            latency_ms: meta.latency_ms,
            created_at: new Date().toISOString(),
            evidence_refs: meta.evidence_refs || [],
          };
          setMessages((prev) => [...prev, assistantMsg]);
        },
        controller.signal
      );
    } catch (err) {
      if ((err as Error)?.name === "AbortError") {
        setStreamingText("");
        notify("Generation stopped");
      } else {
        notify(err instanceof ApiError ? err.message : "Copilot request failed", "error");
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
    }
  };

  const handleDeleteConversation = async (id: string) => {
    try {
      await api.deleteConversation(id);
      setConversations((prev) => prev.filter((c) => c.id !== id));
      if (activeConvId === id) startNewConversation();
      notify("Conversation deleted");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "Could not delete", "error");
    }
  };

  const handleExport = () => {
    const md = messages
      .map((m) => `## ${m.role.toUpperCase()} (${m.created_at})\n\n${m.content_markdown}\n`)
      .join("\n---\n\n");
    const blob = new Blob([md], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `socmind-copilot-${activeConvId?.slice(0, 8) || "session"}.md`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const filteredConvs = conversations.filter((c) =>
    c.title.toLowerCase().includes(historyFilter.trim().toLowerCase())
  );

  return (
    <div className="flex flex-col h-full bg-surface text-ink">
      {/* Header */}
      <div className="px-4 py-3 border-b border-border flex items-center justify-between gap-2 bg-surface">
        <div className="flex items-center gap-2.5 min-w-0">
          <span className="h-8 w-8 rounded-[9px] bg-tint text-primary grid place-items-center shrink-0">
            <Sparkles className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <div className="font-semibold text-[0.95rem] text-ink truncate">SOCMind Copilot</div>
            <div className="text-[0.74rem] text-muted truncate">
              {status?.provider_label ||
                (status?.provider === "deterministic"
                  ? "Rules explanation · No LLM"
                  : `${status?.provider || "deterministic"} · ${status?.model || ""}`)}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1">
          <Button variant="ghost" size="icon" title="New conversation" onClick={startNewConversation}>
            <Plus className="h-4 w-4" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            title="Conversation history"
            onClick={() => setShowHistory((s) => !s)}
          >
            <History className="h-4 w-4" />
          </Button>
          {messages.length > 0 && (
            <Button variant="ghost" size="icon" title="Export Markdown" onClick={handleExport}>
              <Download className="h-4 w-4" />
            </Button>
          )}
          {compactDrawer && onCloseDrawer && (
            <Button variant="ghost" size="icon" title="Close Copilot" onClick={onCloseDrawer}>
              <X className="h-4 w-4" />
            </Button>
          )}
        </div>
      </div>

      {/* Mode, Language & Context Controls */}
      <div className="px-4 py-2 border-b border-border bg-soft/60 flex flex-wrap items-center justify-between gap-2 text-[0.78rem]">
        <div className="flex items-center gap-1.5">
          {(["analyst", "beginner"] as const).map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setMode(m)}
              className={`px-2.5 py-1 rounded-[7px] font-medium transition-colors ${
                mode === m ? "bg-tint text-primary font-semibold" : "text-muted hover:text-ink"
              }`}
            >
              {m === "analyst" ? "Analyst mode" : "Beginner mode"}
            </button>
          ))}
        </div>
        <select
          aria-label="Copilot language"
          value={language}
          onChange={(e) => setLanguage(e.target.value as "en" | "hi" | "hinglish")}
          className="rounded-[7px] border border-border bg-surface px-2 py-1 text-[0.76rem] text-secondary"
        >
          <option value="en">English</option>
          <option value="hi">Hindi</option>
          <option value="hinglish">Hinglish</option>
        </select>
      </div>

      {copilotContext?.label && (
        <div className="px-4 py-1.5 bg-pale border-b border-border text-[0.76rem] text-primary flex items-center justify-between">
          <span className="truncate">Context: {copilotContext.label}</span>
          <span className="uppercase font-semibold">{dataMode}</span>
        </div>
      )}

      {/* History Overlay or Chat */}
      {showHistory ? (
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          <input
            type="search"
            value={historyFilter}
            onChange={(e) => setHistoryFilter(e.target.value)}
            placeholder="Search saved conversations…"
            className="w-full rounded-[9px] border border-border bg-surface px-3 py-2 text-[0.85rem]"
          />
          {filteredConvs.length === 0 ? (
            <p className="text-[0.84rem] text-muted py-4 text-center">No saved conversations yet.</p>
          ) : (
            <div className="space-y-1.5">
              {filteredConvs.map((c) => (
                <div
                  key={c.id}
                  className="flex items-center justify-between gap-2 rounded-[10px] border border-border p-2.5 hover:bg-soft"
                >
                  <button
                    type="button"
                    onClick={() => void openConversation(c.id)}
                    className="flex-1 text-left min-w-0"
                  >
                    <div className="text-[0.85rem] font-semibold text-ink truncate">{c.title}</div>
                    <div className="text-[0.74rem] text-muted">
                      {c.mode} · {c.data_mode}
                    </div>
                  </button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label="Delete conversation"
                    onClick={() => void handleDeleteConversation(c.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-muted hover:text-danger" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="flex-1 overflow-y-auto p-4 space-y-4">
          {messages.length === 0 && !streamingText ? (
            <div className="space-y-4 pt-2">
              <div className="rounded-[12px] bg-soft border border-border p-3.5 text-[0.83rem] text-secondary space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-ink">
                  <Bot className="h-4 w-4 text-primary" />
                  Grounded defensive investigation assistant
                </div>
                <p className="text-muted text-[0.79rem]">
                  {status?.disclosure || "Operates strictly on authorized SOCMind records with read-only tools."}
                </p>
              </div>
              <div className="space-y-1.5">
                <div className="text-[0.74rem] font-semibold uppercase tracking-wider text-muted">
                  Suggested questions
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {SUGGESTED_PROMPTS.map((p) => (
                    <button
                      key={p}
                      type="button"
                      onClick={() => void sendQuestion(p)}
                      className="text-left text-[0.79rem] rounded-[8px] border border-border bg-surface hover:bg-pale hover:border-primary/40 px-2.5 py-1.5 text-secondary transition-colors"
                    >
                      {p}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <>
              {messages.map((m) => (
                <div
                  key={m.id}
                  className={
                    m.role === "user"
                      ? "ml-6 rounded-[12px] bg-tint border border-primary/20 px-3.5 py-2.5 text-[0.875rem] text-ink"
                      : "rounded-[12px] bg-soft border border-border px-3.5 py-3 text-[0.875rem] space-y-2.5"
                  }
                >
                  {m.role === "user" ? (
                    <div className="font-medium whitespace-pre-wrap">{m.content_markdown}</div>
                  ) : (
                    <>
                      <div className="flex items-center justify-between gap-2 text-[0.73rem] text-muted border-b border-border/60 pb-1.5">
                        <span>
                          {String(m.structured_json?.provider_label || "") ||
                            (m.provider === "deterministic"
                              ? "Rules explanation"
                              : `${m.provider} (${m.model_name || ""})`)}
                          {m.latency_ms !== null ? ` · ${m.latency_ms} ms` : ""}
                        </span>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            title="Copy response"
                            onClick={() => {
                              void navigator.clipboard.writeText(m.content_markdown);
                              notify("Copied to clipboard");
                            }}
                            className="p-1 hover:text-ink"
                          >
                            <Copy className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Regenerate"
                            onClick={() => {
                              const lastUser = [...messages]
                                .reverse()
                                .find((x) => x.role === "user");
                              if (lastUser) void sendQuestion(lastUser.content_markdown);
                            }}
                            className="p-1 hover:text-ink"
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Helpful"
                            onClick={async () => {
                              await api.submitCopilotFeedback(m.id, "helpful");
                              setFeedbackMap((f) => ({ ...f, [m.id]: "helpful" }));
                            }}
                            className={`p-1 ${feedbackMap[m.id] === "helpful" ? "text-success" : "hover:text-ink"}`}
                          >
                            <ThumbsUp className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            title="Unhelpful"
                            onClick={async () => {
                              await api.submitCopilotFeedback(m.id, "unhelpful");
                              setFeedbackMap((f) => ({ ...f, [m.id]: "unhelpful" }));
                            }}
                            className={`p-1 ${feedbackMap[m.id] === "unhelpful" ? "text-danger" : "hover:text-ink"}`}
                          >
                            <ThumbsDown className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      <SafeMarkdown content={m.content_markdown} />

                      {m.evidence_refs.length > 0 && (
                        <div className="pt-2 border-t border-border/60 flex flex-wrap gap-1.5">
                          {m.evidence_refs.map((ev, idx) => (
                            <button
                              key={`${ev.ref_id}-${idx}`}
                              type="button"
                              onClick={() => {
                                if (ev.ref_type === "alert") router.push(`/alerts?inspect=${ev.ref_id}`);
                                else if (ev.ref_type === "incident") router.push(`/incidents?inspect=${ev.ref_id}`);
                                else if (ev.ref_type === "rule") router.push("/rules");
                                else router.push("/events");
                              }}
                              className="inline-flex items-center gap-1 rounded-[7px] bg-surface border border-border px-2 py-1 text-[0.74rem] font-medium text-primary hover:bg-pale"
                            >
                              <ExternalLink className="h-3 w-3" />
                              {ev.label}
                            </button>
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              ))}

              {streamingText && (
                <div className="rounded-[12px] bg-soft border border-border px-3.5 py-3 text-[0.875rem]">
                  <SafeMarkdown content={streamingText} />
                </div>
              )}
              <div ref={endRef} />
            </>
          )}
        </div>
      )}

      {/* Composer */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuestion(input);
        }}
        className="p-3 border-t border-border bg-surface flex items-end gap-2"
      >
        <textarea
          rows={2}
          maxLength={1500}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              void sendQuestion(input);
            }
          }}
          placeholder="Ask about alerts, rules, trends, or draft a report…"
          className="flex-1 resize-none rounded-[10px] border border-border bg-soft px-3 py-2 text-[0.875rem] text-ink placeholder:text-muted"
        />
        {busy ? (
          <Button
            type="button"
            variant="danger"
            size="icon"
            title="Stop generating"
            onClick={() => abortRef.current?.abort()}
          >
            <Square className="h-4 w-4" />
          </Button>
        ) : (
          <Button
            type="submit"
            variant="primary"
            size="icon"
            title="Send question"
            disabled={!input.trim()}
          >
            <Send className="h-4 w-4" />
          </Button>
        )}
      </form>
    </div>
  );
}
