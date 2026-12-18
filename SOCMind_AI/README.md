# SOCMind AI design kit

Start with SOCMind_AI_Design.md. It includes the project scope, proposed detection rules, system diagrams, performance targets, experiment and 24-week schedule. The PDF is the typeset version. The milestone tracker can be opened in a spreadsheet application. Use the evidence column for test results or links to your own work.

## Reproduce the example on paper

1. Treat payroll as critical and portal as ordinary. Use rules v1 with the ML adjustment disabled.
2. Inspect examples/demo.csv or examples/demo.json. Each represents the same 43 synthetic events. For separate format comparisons, use a fresh lab for each or filter by import ID. A different byte representation creates another import.
3. Group by source, asset and five-minute UTC window within the import. Compare with examples/expected.json. On 192.0.2.40, all three rules yield a base of 75. Add 10 for breadth, 10 for payroll and 5 for volume. On 192.0.2.10, only R1 and R3 match. The base of 75 and payroll bonus of 10 give 85.
4. The address ending in .20 is the 120-second inclusive example. The one ending in .80 spans 121 seconds. The one ending in .60 crosses the 09:05 boundary. This last case is a recorded limitation.
5. examples/invalid.csv and examples/duplicate-id.csv must each fail validation without partial inserts. These fixtures test software behavior. Never use their expected rules as ground truth for machine learning.

## Design assets

- Project_Synopsis.md is a short draft for discussion with your guide. Adapt it to the university template if required.
- acceptance_matrix.csv connects the proposed features to scheduled checks and evidence. Result fields remain pending until implementation.

- api/openapi.yaml is an OpenAPI 3.0.3 proposal with a relative server URL. Inspect it locally in an OpenAPI viewer. The endpoints are not live. The x-role annotation documents required access. Implement and test enforcement separately.
- database/schema.sql is a PostgreSQL design for an empty database. It defines tables, integrity checks and indexes. Role grants, seed data, migrations, cross-row workflow validation, security policies and retention jobs are separate implementation steps. Never apply this draft to an existing production database.
- milestones.csv is an editable checklist. Week numbers are relative. No university deadline has been assumed.

## Verification scope

The schema was loaded into a temporary PostgreSQL 16.2 database. The 11 tables and a sample 93-point critical score were checked. The API document passed structural validation. The two demo formats were compared, the valid event records checked against the Event schema and the rule outcomes recalculated separately. No runtime, trained model, measured accuracy, deployment or institutional approval is included.
