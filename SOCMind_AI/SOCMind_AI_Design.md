# SOCMind AI
An AI-based platform for security alert detection, risk prioritization and incident investigation

Design proposal for Arun Singh, BCA (CSBC), Parul University. Individual project. Six months. 18 December 2026.

## The project in one question
Can a student analyst find more genuinely suspicious login episodes in the first ten alerts when a machine-learning model helps rank the queue?

# Project brief
An analyst has time to inspect ten alerts. SOCMind AI should help them decide where to start and show the evidence behind that decision.

## The problem
A login record tells you what happened once. A failed password might mean a typing mistake. Five failures followed by a success deserve a closer look, especially on a sensitive system. Repeated warnings about that one episode can crowd other cases out of view.

The application accepts a file of synthetic logins. It groups related events, detects three patterns and produces a ranked list. The analyst can inspect the timeline, write a note, open an incident and record the outcome. NIST's incident response guidance provides background for this workflow [1].

## What counts as success
| Goal | Evidence to present at the viva |
| --- | --- |
| Correct detection | Show the four expected alerts in the supplied example. Trace each alert back to exactly the right events. |
| Useful ranking | Compare two queues on the same unseen data. Count how many of the first ten alerts deserve investigation. |
| Reproducible decisions | Reconstruct a score from its rule version, facts, asset flag and optional model output. |
| Safe investigation | Show a blocked admin action, an analyst's note, a case resolution and the audit history. |
| Web and mobile access | Complete an investigation from a phone over HTTPS. Print the redacted report from a laptop. |

## Scope and assumptions
Plan for one private teaching lab, one developer and 24 working weeks. The mobile experience is an installable web app. Start with a laptop, CPU inference and synthetic data. The university's current submission format and acceptance of a PWA still need confirmation.

> Academic contribution  
> Measure what the model adds to rule-based prioritization. A result showing no gain is useful if the comparison is fair and the limitations are clear.

# Features and release scope
Build one investigation from beginning to end first. Expand coverage only when that workflow is reliable.

## What the finished student release includes
| ID | Capability | Acceptance condition |
| --- | --- | --- |
| F01 | Sign-in and permissions | An analyst can review the lab. Only an administrator can change roles or see the full audit trail. |
| F02 | File import | A valid CSV or JSON array enters the queue. A bad row returns a useful error with its position. |
| F03 | Event processing | Times convert to UTC. A repeated file returns the same import. A crash cannot publish partial alerts. |
| F04 | Detection and grouping | Three patterns can appear on one alert. The evidence view preserves all contributing rows. |
| F05 | Priority and explanation | Rank by risk. Display the strongest rule, each bonus and whether the model ran. |
| F06 | Overview and search | Filter by import, time, state, severity, owner and rule. A chart opens the matching queue. |
| F07 | Investigation | Claim an alert, record notes, mark a false positive or escalate it into a case. |
| F08 | Incident and report | Link related alerts. Require a resolution before closure. Export a redacted summary. |
| F09 | ML experiment | Compare rule-only ranking with two candidate models offline. Publish the measured results. |
| F10 | Mobile review | On a 360 px screen, read evidence and update a case without horizontal page scrolling. |

## Later releases
Add rolling windows across files first. Then consider a second log format, read-only notifications or an analyst training mode. Keep live monitoring, geolocation, automatic blocking, malware handling and an external chatbot outside the six-month commitment.

> First checkpoint  
> By week 4, one small CSV should produce one explainable alert in the browser. This catches integration problems before the ML work begins.

# System architecture
Run a Next.js interface, one Python application with two processes, and one PostgreSQL database. The web API and worker share the same detection and data code.

```mermaid
flowchart TD
    A["Desktop or mobile PWA"] --> B["Same-origin HTTPS gateway"]
    B --> C["Next.js interface"]
    B --> D["FastAPI service"]
    D --> E["PostgreSQL"]
    F["Python worker"] <--> E
    G["Versioned model artifact"] --> F
    H["Offline training"] --> G
```

## Responsibility boundaries
| Component | Responsibility |
| --- | --- |
| Next.js and TypeScript | Render the queue and evidence, preserve filters and poll for job progress. The browser never connects directly to PostgreSQL. |
| FastAPI and Pydantic | Authenticate, validate uploads, enforce permissions and apply workflow transitions. Return a stable JSON contract. |
| Python worker | Claim a queued batch, compute evidence and scores, then commit all alerts together. Use the same Python image as the API. |
| PostgreSQL | Store normalized events, durable job state, investigations and audit history. Enforce uniqueness and referential integrity. |
| Offline training | Build and compare models with scikit-learn. An administrator promotes a reviewed artifact through configuration. |

> Design decision  
> A small team can maintain one Python codebase. A separate worker can restart independently, and a database-backed job survives an API restart. No message broker is needed at this scale.

# Log intake and recovery
A single import is one complete experiment. The application validates every row before it publishes any part of the batch.

## Input contract
Use UTF-8 CSV with a header or a JSON array of objects. Accept 1 to 10,000 rows and at most 5 MiB. Reject archives, nested objects, extra fields and invalid encodings. Return up to 20 row errors with safe field names.

| Field | Example | Validation |
| --- | --- | --- |
| event_ref | e10-01 | Unique within the file. Reject repeated IDs. |
| occurred_at | 2026-12-01T09:00:05Z | Require a timezone. Convert to UTC before grouping. |
| source_ip | 192.0.2.10 | Parse a single IPv4 or IPv6 address without a network prefix. |
| user_ref | u10 | Use a synthetic account alias. No personal identifiers. |
| asset_ref | payroll | Must match the lab's trusted asset list. |
| outcome | failure | Accept only failure or success in lowercase. |

Use 1 to 64 ASCII letters, digits, underscores or hyphens for event and account IDs and asset aliases. Seed payroll as critical and portal as ordinary. The uploaded file cannot change an asset's importance.

## Processing sequence
1. Authorize the caller, enforce the size limit while reading, calculate SHA-256 over the file bytes and validate in bounded memory. Discard the source file after parsing.
2. In one transaction, insert the import, normalized events and audit entry. A unique digest handles concurrent retries. Return 202 for a new batch or 200 with the existing ID for identical bytes.
3. A worker claims one row using FOR UPDATE SKIP LOCKED [3]. Set a fresh lease token, a two-minute expiry and an attempt count. Commit the claim immediately.
4. Compute outside the transaction. Renew the lease every 30 seconds. Lock the job again, verify ownership and expiry, then commit alerts, evidence links and completion together.
5. Reclaim expired jobs up to three total attempts. On exhaustion, mark the import failed and display a safe reason. Preserve diagnostics for the administrator.

> Known limit  
> Changing a file's ordering or encoding changes its digest. Import either demo format once. Uploading both creates two independent batches.

# Detection and correlation
Use three transparent rules for login activity. Each rule describes evidence that deserves review. A match alone cannot establish who attempted the login or whether an account was compromised.

## Group events before applying rules
Partition by import, source IP, destination asset and a fixed five-minute UTC window. Round down to a multiple of five minutes. For example, 09:00:00 belongs to the window ending just before 09:05:00. Sort rows by event time, then event ID for consistent display.

| Rule | Trigger inside one group | Analyst's next check |
| --- | --- | --- |
| R1 / Repeated failures | At least five failures for one account within any inclusive 120-second span. Record the earliest threshold time per account. | Check for password changes, a mistyped password or an outdated saved credential. |
| R2 / Multiple accounts | Failures against at least five distinct account aliases. Multiple failures on one account count once here. | Check whether the source is a shared gateway, classroom or scheduled service. |
| R3 / Success after failures | An account that met R1 later signs in successfully in this group. The success time must be strictly after its threshold time. | Compare normal activity and ask for independent confirmation before escalating. |

## How to implement the rules
For each account, maintain a time-ordered queue of failures. On a failure, discard entries more than 120 seconds old, then append the current time. Track the set of affected accounts across the whole group. Record the earliest R1 time even after old failures leave the queue.

If at least one rule matches, create one alert with every matched rule ID. Link every event in that group, including successes, so the analyst can see context. Store the counts, time bounds, rule version and asset importance used in the decision.

## What the first version misses
Fixed windows can split one suspicious episode. The demo includes five failures across the 09:05 boundary that produce no alert. Off-network activity, slow attempts and activity across separate uploads can also go undetected.

> ATT&CK reference  
> MITRE ATT&CK T1110 provides context for repeated authentication failures [2]. Use it as an investigation tag. The available fields cannot prove a specific password technique.

# Risk scoring and explanation
Every score is a priority out of 100. It tells an analyst where to look first. A score of 85 does not mean an 85% probability of compromise.

## Version 1 scoring policy
| Component | Points | How the worker applies it |
| --- | --- | --- |
| Strongest match | 45 / 55 / 75 | R1 contributes 45, R2 contributes 55 and R3 contributes 75. Use only the largest value. |
| Breadth | +10 | Both R1 and R2 matched. R3 already implies R1. |
| Sensitive asset | +10 | The asset was marked critical in the trusted catalog. |
| Volume | +5 | At least ten failures occurred in the group. |
| Optional ML adjustment | +0 to 10 | Multiply the model output by ten and round half up. If unavailable, add zero and show rules-only mode. |

Add the first four components to obtain rule_points. Store the model score to six decimals before rounding its contribution. Cap the final total at 100. Break ties by more recent window first, then ascending alert ID. Use the same IDs for both queues in a comparison.

## Worked example from the demo
On payroll, account u10 records five failures at 20-second intervals from 09:00:05 to 09:01:25 UTC. A success follows at 09:01:43. Five failures span 80 seconds. R1 and R3 match, with no breadth or volume bonus.

```score
75 + 10 + 0 = 85
```

With an illustrative model output of 0.80 the adjustment would be eight points, bringing the total to 93. The supplied fixture uses rules alone. Model output in this example is hypothetical.

## Severity bands
Informational 0-19, low 20-39, medium 40-69, high 70-89 and critical 90-100. The first two bands are reserved for future rules. No current rule produces a score below 45.

> Calibration decision  
> These weights are design choices. Freeze them before the final experiment. Record any tuning on validation data and keep the original baseline for comparison.

# Database and relationships
The schema has eleven tables. Use UUIDs for application records, timezone-aware timestamps for events and database constraints for relationships that must always hold.

```mermaid
flowchart TD
    I["imports"] --> E["events"]
    I --> A["alerts"]
    E --> X["alert_events"]
    A --> X
    C["incidents"] --> A
    A --> N["notes"]
    C --> N
```

## Data dictionary
| Tables | Ownership and constraints |
| --- | --- |
| users, sessions | One user has many revocable sessions. Store password hashes and session-token digests. Keep deactivated users for attribution. |
| imports, events, assets | One import owns many events. Each event references one known asset. One event_ref per import prevents repeated rows. |
| alerts, alert_events | Each alert has one source, asset and window per batch. Two composite foreign keys prevent links across imports. |
| incidents, notes | A case groups one or more alerts. Each alert belongs to at most one case. A note targets exactly one alert or one incident. |
| models, audit_log | Model records identify the artifact, feature set and metrics. A separate audit trail stores actor, action, target, outcome, time and request ID. |

## Query and write design
Index open alerts by descending risk, descending window time and ID. Index event lookup by import, source, asset and time. Read related events through the junction table. Select one page at a time.

Use an integer version on alerts and incidents. An update must match both the ID and the version the analyst read. Increment on success. On a conflict, reload the current record before editing again.

> Implementation boundary  
> The SQL draft defines tables, checks and indexes. Service logic enforces ownership, state transitions and case closure. Apply database grants and migrations separately.

# API contract
Use JSON under /api/v1, with multipart file uploads. The companion OpenAPI contract specifies 25 operations across 18 paths, including request and response fields.

## Main endpoints
| Request | Behavior |
| --- | --- |
| POST /session/login | Start a session, set the cookie and return an anti-forgery token. GET /session restores the current view. |
| POST /imports | Validate one file and return its job ID. Poll GET /imports/{id} until complete or failed. |
| GET /overview | Show alert totals, open high and critical alerts, open cases and the timeline. Scope results to the selected imports and time range. |
| GET /alerts | Filter by import, time, state, severity, rule or owner. Use the priority order on page 7. |
| GET /alerts/{id}/events | Read the linked evidence in time order. GET /alerts/{id} returns facts and score components. |
| PATCH /alerts/{id} | Send the current version and allowed owner or state changes. Include a disposition when closing. |
| POST /incidents | Supply title, owner, alert ID and alert version. Create the case and escalate its first alert in one transaction. |
| POST /incidents/{id}/alerts | Attach another investigating alert. Check both versions and reject a link to a different case. |
| PATCH /incidents/{id} | Change case owner or state. To close, include the resolution and verify every linked alert is terminal. |
| GET /incidents/{id}/report | Return approved fields for the print view. Log the export. |
| GET /audit | Administrators can review a paginated, sanitized history. |

## Shared conventions
Use opaque cursors with a default of 25 records and a maximum of 100. Time filters include the start and exclude the end, using the alert window's UTC start. Count distinct open cases with at least one matching alert.

Return code, message and request_id on errors. Use 401 for sign-in, 403 for access denial, 409 for stale edits, 413 for oversized files, 422 for invalid content and 429 for throttling. Preserve unsaved notes on a conflict.

# Web and mobile experience
Design around the analyst's next decision. The first screen shows which alert deserves attention and what evidence supports it.

```wireframe
Priority queue for demo.csv, rules only
100 / Critical / payroll / R1 R2 R3
85 / High / payroll / R1 R3
55 / Medium / portal / R2
45 / Medium / portal / R1
```

## Screen map
| View | Primary actions and empty states |
| --- | --- |
| Sign-in and overview | Show session expiry clearly. Offer the example import on first use. Distinguish no data from zero matches. |
| Imports | Show field requirements, validation errors, job status, retry guidance and a link to the filtered results. |
| Queue and alert detail | Keep filters when navigating back. Show severity in words, the timeline, score breakdown and a visible claim action. |
| Incidents | Show owner, linked alerts, chronology, notes and a closure checklist. Preview exactly what the report exports. |
| Administration | List users and roles, disable an account and review the audit log. Restrict every admin request on the server. |

## Mobile and accessibility
Use a split list and detail view on desktop. On a phone, replace the table with stacked items and open a full-screen detail view. Keep the main action within reach. Provide keyboard focus, chart text alternatives and touch targets of at least 44 px.

Include a manifest, icons and HTTPS for installation [4]. Only the public shell may be cached. Show an offline notice and disable writes until reconnected. Clear private view state on sign-out.

# Investigation workflow
An alert is an automated observation. An incident is a case an analyst chooses to investigate. Keeping them separate lets one case include several related alerts.

```mermaid
flowchart TD
    A["New"] --> B["Investigating"]
    B --> C["Escalated"]
    B --> D["Resolved"]
    B --> E["False positive"]
    C --> D
    C --> E
```

## Rules for changing a record
1. Claim a new alert to start investigating. Assign it to an active staff member. Other analysts can read the record. Only the owner or an administrator can change it.
2. Add a dated note describing evidence and an alternative explanation. Notes are append-only. Preserve corrections as follow-up entries.
3. Resolve with a disposition or mark a false positive with a reason. For a wider investigation, create a case or attach to an open or investigating case. Linking sets the alert to escalated.
4. Move an open case to investigating. Resolve each linked alert individually. Close the case only when every alert is resolved or marked false positive and a resolution is recorded.
5. Save the workflow change and audit entry together. Prevent edits to terminal alerts or closed cases. Require an administrator to reassign active work before disabling its owner.

## Analyst, administrator and examiner
An analyst can import files, read the shared queue, claim work and export redacted summaries. An administrator can also reassign records, change roles and inspect audit entries. Seed accounts through a local setup command. Protect the last active administrator.

For an examiner, use a supervised walkthrough on synthetic data. The demo needs no extra role. Everyone in one installation shares the same lab, so never combine different organizations' data.

> Example closure note  
> The account owner confirmed an expired password stored on a classroom device. The sign-in time matched the lesson. Recorded as a false positive after reviewing the related successes.

# Machine-learning design
The rules decide which windows become alerts. The model answers a narrower question. Among those alerts, which ones look most like cases that warrant investigation?

## Training examples and features
One example is one alert-producing window. A positive label means the simulated scenario warrants investigation. A negative label means a benign cause was independently documented. Hold ambiguous examples out of supervised training and report how many were excluded.

| Feature family | Inputs available when the window closes |
| --- | --- |
| Volume | Counts of failures and successes, distinct affected accounts, maximum failures for one account. |
| Timing | Time from first to last event, shortest gap between failures, and the delay to a later success. Include missing-value flags. |
| Concentration | Largest account failure count divided by all failures. Divide successes by total events for a separate ratio. |
| Context | Trusted asset importance and a flag for a success following a failure on the same account. |
| Exclusions | No raw IDs, IPs, case outcomes, analyst notes, generator labels, rule scores or information from future windows. |

## Compare three rankings
1. Keep a frozen rule-only queue. It is the reference for deciding whether ML helps.
2. Fit logistic regression with training-only imputation and scaling. This provides a simple model whose coefficient directions can be inspected.
3. Fit a Random Forest on the same split. Start with 100 trees and controlled depth. Tune only on validation data. Compare both hybrid queues using the same ten-point adjustment.

## Model release and fallback
Use a reproducible pipeline, a locked dependency file and fixed seeds. Record feature order, training manifest, code revision and validation metrics. Load only a reviewed, read-only artifact whose digest matches its registry entry. Do not accept models from uploads.

If the file is missing, the feature version differs, or inference fails, keep the rule score. Save a null model version and score, log a sanitized failure and show a rules-only badge. Never re-rank historical cases silently.

> Explanation policy  
> Display observed facts, rule points and the model adjustment separately. A statement about login counts explains the rule. It does not explain every decision inside a Random Forest.

# Dataset and evaluation
Judge ranking quality separately from detection coverage. The model can move existing alerts up or down. It cannot recover an episode the rules missed.

## Create independent labels
Build simulated days containing ordinary logins, typing mistakes, stale credentials, shared gateways, repeated failures and suspicious follow-up successes. Assign the scenario's intended outcome before generating events. Include benign and suspicious cases with overlapping counts.

Aim for 30 distinct simulated review batches with at least 20 candidates each. Give each event a hidden scenario ID in a separate label file. Keep a manifest of generator versions, seeds and scenario families. Exclude mixed-label windows from model scoring and count them separately.

Keep the first 18 batches for training, the next six for validation and the last six for the final test. Keep related scenarios, near duplicates and account pools within one partition. Fit transformations on training only [5]. The small demo file is reserved for software tests.

## Measure the actual decision
| Measure | Calculation and interpretation |
| --- | --- |
| Precision at 10 | For each eligible batch, count correctly flagged cases in the first ten alerts and divide by ten. Report the mean and all paired differences. |
| Coverage | Count positive scenarios linked to any alert and divide by all positive scenarios, including those missed at window boundaries. |
| Ranking and classification | Report average precision [6]. Choose a binary threshold on validation data. At that threshold report precision, recall, F1 and a confusion matrix. |
| Review burden | Record false positives in the first ten, candidate count, tie rate and processing time. Report batches with fewer than ten eligible alerts separately. |

## Promotion rule
Select one model using validation results. Enable the ML adjustment for the demo only if mean validation precision at ten improves by at least 0.05 and the number of high-impact positives in the top ten does not fall. Define high impact as a positive involving a critical asset. Freeze the choice, run the held-out test once and publish any regression.

> External data option  
> LANL's public dataset contains de-identified authentication events with selective failure coverage [7]. Use a permitted subset for a separate transfer check. Missing labels do not establish benign activity. Synthetic results alone cannot establish real-world effectiveness.

# Security and privacy
Treat every incoming file and displayed value as untrusted. Use synthetic aliases throughout the teaching lab. A local deployment still needs authentication, access controls and a recovery plan.

## Threat model and controls
| Risk | Planned control and verification |
| --- | --- |
| Stolen or reused session | Hash passwords with Argon2id. Use random opaque session IDs, store only digests and rotate on login. Set Secure, HttpOnly and SameSite=Strict on a host-only cookie [8]. Verify logout revokes access. |
| Forged or excessive requests | Validate the Origin on writes, including login. Require the per-session CSRF token on authenticated writes. Start with five login attempts per account and IP pair per minute. Throttle imports per user. |
| Unsafe files | Allow only the declared schemas. Enforce streamed limits, row caps and strict field types [9]. Reject oversized files, unexpected columns and unsupported formats before database writes. |
| Unauthorized changes | Check roles and ownership in the API. Lock the current record and test its version. Deny by default. Verify a second analyst cannot overwrite assigned work. |
| Leaked data | Escape all rendered strings. Use bound SQL parameters, a restrictive content security policy and no-store headers. Exclude tokens, credentials, file contents and note bodies from application logs [10]. |
| Audit tampering | Put schema ownership and maintenance outside the app role. Allow the runtime to append audit entries. Restrict audit reads to admin operations. Verify update and delete fail for runtime roles. |
| Model substitution | Lock artifact paths to the deployment configuration, verify digests and test the rules-only fallback. Keep training separate from the API. |

## Retention and export
Use a proposed 30-day retention period after completion for closed synthetic data. Hold every import associated with open work. For linked cases, purge the full connected set together once all records qualify. Keep sanitized audit metadata for 90 days. Review expired records before enabling scheduled cleanup.

A report may contain the case ID, status, generation time, alert count, windows, rules, severity, risk and alert states. Exclude source IPs, account names, free text and raw events. Preview the redacted summary before printing.

> Public release gate  
> Keep the demonstration private. Revisit multi-tenant isolation, stronger authentication, hosting controls and consent before considering real user data.

# Deployment and operations
Develop and demonstrate locally first. A single laptop can host the proposed services in a Compose project. Measure performance on the actual machine before making capacity claims.

## Deployment layout
| Service | Configuration and health check |
| --- | --- |
| gateway | Terminate HTTPS. Route /api/v1 to the API and other requests to the web service. This is the only published entry point. |
| web | Next.js, TypeScript and responsive CSS. Bundle the UI assets locally. Show connection status and stop polling when hidden. |
| api | FastAPI, SQLAlchemy and Alembic. Check readiness with a lightweight database query. Run migrations once as a separate owner. |
| worker | Same Python package with a different entry point. Claim one import at a time. Record a heartbeat and model availability. |
| db | PostgreSQL on a private network with a persistent volume. Use distinct owner, application and maintenance credentials. |

## Repository plan
Keep the interface in apps/web. Put HTTP routes, schemas, workflow services, detection and the worker under apps/service. Keep training scripts and evaluation notebooks in ml. Use db/migrations, tests/fixtures, infra and docs for shared work.

## Operations checklist
1. Pin tested dependencies, keep secrets outside version control and use synthetic fixtures in continuous integration. On each change, run unit tests, schema checks, API tests and the frontend build.
2. Track pending jobs, oldest job age, worker heartbeat, validation failures, inference fallback and API latency. Include request and import IDs in structured logs. Hide sensitive payloads.
3. Take an encrypted daily database backup during active development. Keep seven daily copies in a separate location. Test restore into an empty database and match counts and links.
4. Before a release, tag the code and save the previous model digest. Test a clean startup, a prior-version rollback and a demonstration with internet access disabled.

> Phone demonstration  
> Use the same trusted HTTPS origin on the laptop and phone over a private network. Verify certificates and installation before the viva. Keep a screen recording as a backup if the venue blocks local networking.

# Acceptance and test plan
Each test should leave evidence such as a saved assertion, a short recording or a metrics file. The numbers below are targets and test expectations. They have not been measured on a running application.

## Functional and security checks
| ID | Test | Expected outcome |
| --- | --- | --- |
| T01 | Import demo.csv with ML disabled | 43 events, nine groups and four alerts. Scores in queue order are 100, 85, 55 and 45. |
| T02 | Try invalid.csv and duplicate-id.csv | Each returns 422 on the second data row. Neither writes a partial batch. |
| T03 | Submit the same bytes twice | One import, one event set and one alert set. The second request returns the original ID. |
| T04 | Compare time boundaries | Five failures spanning 120 seconds trigger R1. The 121-second and split-window examples do not. |
| T05 | Stop a worker during processing | A new lease can reclaim the job. The old worker cannot commit late or duplicate alerts. |
| T06 | Try a stale edit and an admin-only request | An outdated edit returns 409. An analyst calling the audit endpoint receives 403. |
| T07 | Escalate and close a case | Closure fails while any alert is active or a resolution is missing. Valid closure writes one audit entry. |
| T08 | Remove the model in a test environment | The rules still work. The interface explains the fallback and no model value is fabricated. |
| T09 | Inspect mobile and print views | Keyboard and touch actions work. The report excludes notes and identity fields. No private responses are cached. |
| T10 | Restore the demo database | Counts, alert-event links, owners and notes match the backup manifest. |

## Performance test conditions
Use a synthetic 10,000-row batch under 5 MiB and one worker. Target completion within 30 seconds and a 95th-percentile queue API response below 500 ms for five concurrent readers. Measure 100 reads after warm-up and at least five import runs with distinct bytes. Record hardware, run times and errors.

> If a target is missed  
> Inspect query plans and batch inserts first. Retest on the same hardware. If needed, publish a lower tested input limit and retain the original target in the evaluation.

# Weeks 1 to 12
Use the first three months to prove the complete path from an upload to an investigation. Keep a short weekly log of decisions, tests, screenshots and unanswered questions.

## Month 1 / Working demonstration
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 01 | Confirm the submission format, PWA acceptance and title. Review the supplied examples and sketch the queue. | One-page synopsis, signed-off scope if available and a hand-calculated example. |
| 02 | Create a local workspace and database. Seed two roles, payroll and portal. Define the Event schema. | Fresh setup loads the schema and rejects an invalid row. |
| 03 | Add session login, a CSV upload and R1 in a local worker. Save evidence links. | A fixture covering five failures produces one alert. |
| 04 | Show a basic queue and alert details. Trace a score back to a timestamp. | Record the first working demonstration in under two minutes. |

## Month 2 / Reliable processing
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 05 | Add JSON parity, strict validation, byte limits and duplicate detection. | CSV and JSON give the same results when run separately. |
| 06 | Implement the job lease, attempts and atomic publication. | Stop a job and prove recovery without duplicate writes. |
| 07 | Implement R2, R3, time-boundary cases and grouped evidence. | Match all nine groups in the example. |
| 08 | Freeze rule version 1 and scoring. Add ordered results and filters. | The four scores match expected.json. |

## Month 3 / Analyst workflow
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 09 | Add overview counts, trends and filter links. | Every displayed count reconciles with its queue. |
| 10 | Add claims, notes, version checks and dispositions. | A conflicting edit preserves the first analyst's change. |
| 11 | Add incident creation, linking, closure and redacted export. | A case with two alerts closes correctly. |
| 12 | Review role checks, audit history and navigation. Freeze the baseline. | Save an end-to-end recording and a tagged baseline. |

> Midpoint gate  
> If an upload cannot reliably reach case closure, spend the next week on that path. Trim optional visual polish before cutting the evaluation.

# Weeks 13 to 24
Use the second half to evaluate the project, finish the mobile experience and prepare a demonstration that can be repeated from a clean installation.

## Month 4 / ML experiment
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 13 | Define scenario labels and generate varied benign and suspicious batches. | A documented manifest with hidden labels and seed values. |
| 14 | Freeze the partitions and feature extraction pipeline. | Checks confirm that related scenarios cannot leak across splits. |
| 15 | Train logistic regression and Random Forest. Compare validation queues. | Paired ranking table, error examples and a provisional choice. |
| 16 | Check the release rule, freeze the design and run the final evaluation. | Test results, model card and rules-only fallback demonstration. |

## Month 5 / Product quality
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 17 | Finish responsive layouts, manifest and offline behavior. | Phone recording of a complete investigation. |
| 18 | Review permissions, sessions, upload limits and audit integrity. | A control-by-control security test record. |
| 19 | Run the capacity test and inspect slow queries. | Timing distribution, dataset size and test hardware recorded. |
| 20 | Rehearse deployment, backup, restore and rollback. | A second clean setup reproduces the example queue. |

## Month 6 / Submission and contingency
| Week | Build or decide | Evidence of completion |
| --- | --- | --- |
| 21 | Resolve defects from end-to-end and mobile testing. Freeze features. | All critical test cases pass or have an explicit limitation. |
| 22 | Finish the report, diagrams and traceability table. | Every requirement maps to a test and an exhibit. |
| 23 | Record the demo, prepare slides and practise viva questions. | A timed walkthrough with the network disconnected from the internet. |
| 24 | Reserve time for faculty corrections and final checks. | Versioned submission bundle verified on a clean machine. |

> Schedule assumption  
> This plan uses four working weeks per month. Use extra calendar days for exams, feedback and recovery. Set calendar deadlines when your department confirms the submission date.

# Effort, risks and trade-offs
Budget around ten hours each week, or 240 hours over the proposed schedule. Check the estimate after week 4 using your actual pace.

## Working budget
| Area | Hours | What that time buys |
| --- | --- | --- |
| Requirements and early design | 20 | Synopsis, data contract, interface sketch and example review. |
| Backend and detection | 60 | Imports, persistence, scoring, evidence and job recovery. |
| Web and mobile | 40 | Queue, overview, investigations, reports and phone layout. |
| ML and evaluation | 40 | Labels, datasets, comparison, error analysis and model card. |
| Security, reliability and QA | 40 | Authorization checks, restore rehearsal, timings and fixes. |
| Documentation and buffer | 40 | Weekly evidence, report, slides, demo and final corrections. |

The design assumes an existing laptop and phone. No paid model API, GPU, custom domain or public cloud service is required for the local version. A public deployment would need its own cost and privacy review.

## Risks to watch
| Warning sign | Decision |
| --- | --- |
| No end-to-end example by week 4 | Pause new screens. Complete one valid CSV, one rule, one evidence view and one saved result. |
| Model performs almost perfectly | Check for repeated scenarios, target-derived features and generator artifacts. Rebuild partitions before evaluating. |
| Most queue scores are tied | Report the tie rate. Keep the deterministic tie-break. Inspect whether the evidence supports finer prioritization. |
| Real activity is hard to label | Keep the research question limited to controlled simulations and document the external validity gap. |
| Mobile installation is restricted | Demonstrate the responsive HTTPS web app in the browser. Document the installation limitation separately. |
| Development time falls below plan | Keep the experiment offline. Defer extra charts, UI configuration and new log types. Preserve evidence and case closure. |

> Release decision  
> A working rules-based application and an honest, reproducible ML comparison meet the proposed research objective even if the model stays offline. Confirm this framing with your guide.

# Demonstration and viva
A five-minute walkthrough should make the design understandable to someone who has never worked in a security operations center.

## Live demonstration
| Time | Show | Point to explain |
| --- | --- | --- |
| 0:00-0:40 | Sign in and import demo.csv with ML disabled. | Show 43 valid rows grouped into nine windows. |
| 0:40-1:20 | Open the four-alert queue. | One source triggered all three rules, yet appears only once in the queue. |
| 1:20-2:15 | Inspect the 85-point payroll alert. | Reconstruct the score from five failures, a later success and the asset flag. |
| 2:15-3:15 | Claim the alert, add a note and open an incident. | Review evidence, record a disposition, then close the case with a reason. |
| 3:15-4:10 | Open the redacted print view and the phone layout. | Explain which data stays private and why case history matters. |
| 4:10-5:00 | Present the held-out ranking comparison. | State the measured gain or loss. Explain the missed boundary case and the synthetic-data limitation. |

## Questions worth rehearsing
**Why use a model if rules already work?** Rules select candidates. The experiment tests whether learning from varied scenarios improves the order in which an analyst sees them.

**Why keep the final decision with a person?** A shared device or expired password can look suspicious. The available events cannot verify intent. An analyst records the context and outcome.

**What would you improve first?** Add a rolling window across adjacent groups, then rerun the same missed-case and duplicate tests. A higher detection rate is useful only if the workload stays manageable.

## Submission checklist
Include the synopsis and requirements, architecture and entity diagrams, source code and setup steps, API definition, synthetic dataset manifest, test evidence, model card, results, limitations, report, slides and a recorded demonstration. Follow the department's required format when provided.

> First action  
> Open examples/demo.csv and locate the six rows for 192.0.2.10. Explain why this source produces one high-priority alert before writing any detection code.

# References and design files
The references support specific design decisions. Project thresholds, schedules and performance targets are proposals to test. No external organization has approved or certified the project.

## Technical references
[1] [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) covers incident response within cybersecurity risk management.

[2] [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/) describes brute force and associated authentication evidence.

[3] [PostgreSQL SELECT](https://www.postgresql.org/docs/current/sql-select.html) describes locking clauses and the use of SKIP LOCKED for queue-like tables.

[4] [Next.js Progressive Web Apps](https://nextjs.org/docs/app/guides/progressive-web-apps) explains the application manifest and installable web experience.

[5] [Scikit-learn common pitfalls](https://scikit-learn.org/stable/common_pitfalls.html) explains training and test separation and leakage prevention.

[6] [Scikit-learn average precision](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.average_precision_score.html) describes how a precision-recall curve is summarized.

[7] [Los Alamos National Laboratory event dataset](https://csr.lanl.gov/data/cyber1/) documents anonymization, time representation and coverage restrictions.

[8] [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) covers session identifiers and browser cookie attributes.

[9] [OWASP File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) covers file validation and size limits.

[10] [OWASP Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) describes sensitive data exclusions and event logging.

## Inside the companion design kit
| File | Purpose |
| --- | --- |
| SOCMind_AI_Design.md | Editable plan with Mermaid diagrams for reuse in project documentation. |
| database/schema.sql | PostgreSQL table definitions, indexes and integrity checks. |
| api/openapi.yaml | Importable HTTP contract with role and error conventions. |
| examples/ | Equivalent CSV and JSON examples, two invalid files and a rules-only expected result. |
| milestones.csv | A 24-week tracker with space for progress and evidence. |

> Project status  
> This is a design proposal with checked examples and interface definitions. Implementation, model training, performance measurement and faculty approval are future work.
