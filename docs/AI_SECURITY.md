# AI Security & Prompt-Injection Defenses

All imported logs, event messages, account aliases, and investigation notes are treated as **untrusted content** before any Copilot processing.

## Implemented Safeguards

1. **Indirect Prompt-Injection Filtering (`sanitize_untrusted_text`)**: Instruction-like sequences inside log fields or notes (e.g., `ignore previous instructions`, `disregard all`, `system:`, `assistant:`, `<script`, `execute sql`, `drop table`) and control characters are redacted (`[REDACTED_INSTRUCTION]`) and truncated (`<= 240` chars) prior to context assembly.
2. **Restricted Read-Only Tool Allowlist**: Copilot can only invoke the 11 parameterized Python functions in `socmind_service/copilot.py`. It cannot run arbitrary SQL, execute OS shell commands, block IPs, modify user roles, or close incidents.
3. **Conversation Ownership Isolation**: Every `GET/POST/DELETE /api/v1/copilot/conversations/{id}*` call enforces `conversation.owner_id == current_user.id`. Cross-user access is denied with `403`.
4. **Rate Limiting & Token/Timeout Caps**: Requests are bounded by `AI_RATE_LIMIT_PER_MIN` (default `20`), `AI_TIMEOUT_SECONDS` (`20s`), and `AI_MAX_OUTPUT_TOKENS` (`900`), with usage telemetry stored in `ai_usage`.
5. **Safe Markdown Rendering**: Assistant output is parsed with `marked` and sanitized via `DOMPurify` on the client before DOM insertion, eliminating stored XSS vectors.
6. **No Hidden Reasoning Storage**: Only user-visible messages and sanitized operational metadata (`provider`, `latency_ms`, evidence links) are persisted.
