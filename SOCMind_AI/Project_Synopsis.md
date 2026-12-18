# SOCMind AI

**Proposed title**  
SOCMind AI: An AI-Based Security Alert Detection, Risk Prioritization and Incident Investigation Platform

**Student**  
Arun Singh, BCA (CSBC), Parul University  
Individual final-year project over six months

## Problem statement

An analyst reviewing login records can spend time on repeated alerts caused by a single event sequence. A high count of failed logins may reflect either suspicious behavior or an ordinary mistake. The analyst needs a short, prioritized list of cases with enough supporting information to investigate each one.

## Aim

Build a web and mobile platform that groups authentication events, highlights suspicious patterns, ranks alerts and records the analyst's decisions. Evaluate whether a machine-learning adjustment helps an analyst identify more investigation-worthy cases in the first ten alerts.

## Proposed method

SOCMind AI will import synthetic CSV and JSON login records. It will group events into five-minute windows by source address and destination asset. Rules will identify repeated failures on one account, failures across several accounts and a successful login after repeated failures. Each matching group will produce one alert with a timeline and an explanation of its score.

The analyst will claim alerts, add notes, record a false positive or escalate related alerts into a case. A case report will omit personal identifiers and free-text notes. An administrator will manage staff access and review the audit history.

The proposed stack includes Next.js and TypeScript for an installable web application, FastAPI for the service, PostgreSQL for storage and scikit-learn for offline model development.

## Evaluation

Compare a fixed rules-only ranking with rankings adjusted by logistic regression and Random Forest. Define scenario labels independently of the rules, keep related examples in the same data partition and evaluate the selected method on unseen batches. Measure precision among the first ten alerts, detection coverage, classification errors and processing time. Report the effect of missed time-window boundaries and the limits of simulated data.

## Deliverables

The project will produce a web and mobile demonstration, a documented API and database design, repeatable synthetic test cases, a model evaluation report, security and functional test evidence, a final report and a viva presentation. The prototype will support human review within a private teaching lab. Live monitoring and automated response are outside this proposal.
