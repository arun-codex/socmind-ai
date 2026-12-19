# SOCMind AI Phase 3.8 — Demo Script & Viva Guide

## 1. Five-Minute Presentation Walkthrough

| Time | Action | What to Say |
| :--- | :--- | :--- |
| `0:00–0:45` | Show workspace, mode, and Admin AI Provider Status | “SOCMind detects suspicious sign-in patterns locally. I explicitly choose whether to request a cloud suggestion for a verified synthetic example.” |
| `0:45–1:40` | Open the four ranked alerts (`100, 85, 55, 45`) and the `85`-point Payroll case | “Five failures happened in `80` seconds. The same account signed in `18` seconds later. Strongest rule `R3` adds `75` and the critical asset adds `10`.” |
| `1:40–2:40` | Click **Ask Gemini** to open the **Consent Preview Modal** | “Before anything leaves the laptop, I see the exact JSON summary: only counts, intervals, and rule codes. IPs, accounts, timestamps, logs, and notes stay local.” |
| `2:40–3:30` | Explain accepted response vs local rules (or show labelled mock/offline output if cloud is off) | “Gemini chooses a defensible next check and phrasing. SOCMind validates every field and citation. The analyst still owns the decision.” |
| `3:30–4:20` | Cancel or switch to **Explain locally** / Live Mode | “In Live Mode or without internet, the score, evidence, and rules explanation continue working normally.” |
| `4:20–5:00` | Show Phase 3.8 status matrix | “Here are the `21` offline tests, `34` Copilot eval cases, and what remains pending: a fresh key for the single real cloud smoke call and host RAM headroom for the rebuilt Docker stack.” |

---

## 2. One-Minute Hinglish Explanation

> "SOCMind AI pehle login events ko locally check karta hai. Is example mein **80 seconds** ke andar paanch login attempts fail hue. Phir **18 seconds** baad login successful hua. **R3** ke **75 points** aur critical asset ke **10 points** milakar score **85** hai. Isse account takeover confirm nahi hota. Demo mode mein main Gemini ko sirf selected synthetic facts bhej sakta hoon — preview modal mein exact JSON dikhta hai, aur IP, account name, timestamp ya notes laptop se bahar nahi jaate. Gemini sirf ek follow-up question suggest karta hai. Main evidence kholkar check karta hoon aur final decision khud leta hoon. Internet band ho to rules aur investigation phir bhi kaam karte hain."

---

## 3. Ten Examiner Q&As (Simple English)

1. **Why doesn't SOCMind let Gemini calculate the risk score?** Risk scoring must be deterministic, reproducible, and auditable. Rules `R1–R3` compute the score locally (`75 + 10 = 85`); Gemini only suggests a follow-up check and question.
2. **Can a real company's Live logs ever be sent to Gemini?** No. `check_alert_provenance()` enforces `data_mode == "demo"`, rules-only alerts (`model_version is None`), and a server-verified SHA-256 digest matching the immutable built-in `demo.csv` or `demo.json` fixture.
3. **What if an attacker renames a file with real logs to `demo.csv`?** The backend hashes the uploaded bytes and rejects any digest not in `gemini_trusted_fixture_digests` (`untrusted_upload_digest`), making zero outbound calls.
4. **How do you prevent API keys from leaking to the browser?** The key lives only in backend env or a read-only secret file (`gemini_api_key_file`). It is never in `NEXT_PUBLIC_*`, API responses, logs, screenshots, or client bundles.
5. **What does the preview modal prove?** It gives explicit per-turn consent and binds a single-use server token (`gpv_...`) to the user, alert version, intent, language, reading level, and summary digest.
6. **What happens if Gemini invents evidence `F9` or says `"confirmed compromise"`?** `parse_and_validate_gemini_response()` rejects it (`schema_validation_failed` / `unsupported_certainty`), discards the model text, records the rejection, and falls back to the verified local rules explanation.
7. **Does `store: false` guarantee zero data retention at Google?** No — it disables interaction storage in the Interactions API, but we still review Google's terms and enforce synthetic-only data disclosure.
8. **How are costs bounded?** Hard defaults `GEMINI_MAX_CALLS_PER_RUN=0`, `GEMINI_MAX_CALLS_PER_DAY=0`, `GEMINI_MAX_CONCURRENT=1`, zero automatic retries, a 3-failure/`60 s` circuit breaker, and idempotency keyed by `(user_id, alert_id, client_request_id)`.
9. **Are you claiming Gemini already ran live inside the app?** No. Offline transport tests and mocked reference turns passed; real cloud checks (`G01–G04`) remain **`BLOCKED`** pending a fresh API key and explicit approval.
10. **What if the internet drops during my presentation?** Clicking **Explain locally** (or automatic fallback on timeout/network failure) renders the complete five-section rules explanation offline.
