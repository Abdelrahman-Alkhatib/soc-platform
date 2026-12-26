# SOC platform with triage model (Watchpost)

A security operations platform that normalises Linux, web, Windows and network logs, applies 17 detection rules mapped to MITRE ATT&CK, correlates alerts into incidents and prioritises them with an explainable triage model.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-soc-platform.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-soc-platform.html)

![Watchpost overview with 2,548 events, 52 alerts, 7 incidents, a chart of events per hour and the incidents to look at first.](docs/soc-platform-1.webp)

![Triage model page. 119 of 119 attacks detected, ranking 0.804 by severity and 0.956 by the model, and nine weights shown as bars.](docs/soc-platform-2.webp)

*Ranking is the chance that a real incident stands above a false alarm. 0.5 is guessing and 1 is perfect.*

![Search page showing 104 failed sign-ins from outside addresses with the original log lines.](docs/soc-platform-3.webp)

*A search for failed sign-ins from outside. Every result keeps its original log line.*

## Problem statement

Security teams receive more logs and alerts than they can investigate. A severity rating describes the rule, not the situation, so an approved scan and a real intrusion can look identical.

## Objectives

- Normalise different log formats into one searchable event model.
- Detect single events, repeated activity and multi-stage sequences.
- Correlate related alerts into a single incident.
- Prioritise incidents by likelihood, with transparent reasoning.

## Key features

- Log parsers for Linux authentication, web access, Windows events and network traffic
- 17 detection rules mapped to MITRE ATT&CK techniques
- Search language with fields, wildcards and exact phrases
- Incident correlation across users, hosts and addresses
- Explainable triage model that learns from analyst verdicts
- Repeatable evaluation on 60 unseen simulated days

## Technical architecture

1. **Logs.** Four files in five formats become events with the same fields, stored in SQLite.
2. **Rules.** Each rule looks for one event, a count, a sequence, something never seen before or a large total.
3. **Incidents.** Alerts that share a user, host or external address are correlated into one incident.
4. **Triage model.** Logistic regression turns nine facts about an incident into a priority, and lists what pushed it up or down.
5. **Verdict.** The analyst marks an incident as real or false. The model learns from it.

**Built with:** Python, SQLite, MITRE ATT&CK, Logistic regression, JavaScript

## Installation and usage

Python 3.12 or newer. Nothing else has to be installed.

```
# Build the sample data and open the interface
python app.py

# Analyse your own folder of logs
python app.py ingest FOLDER

# Repeat the measurement on 60 unseen days
python app.py evaluate
```

On Windows, double-click `start.bat`. The interface opens at http://127.0.0.1:8101 and is not reachable from other machines. `demo/index.html` shows recorded results without running anything.

Run the tests with `python -m unittest discover -s tests`.

## Results and testing

Detected all 119 attacks across 60 previously unseen simulated days, with incident ranking that outperforms severity alone. 22 automated tests.

### An explainable triage model

Detection rules identify suspicious events but cannot recognise an approved scanner or a scheduled backup. The triage model learns that distinction from analyst verdicts.

It uses logistic regression with nine transparent weights, implemented without external libraries, so every priority can be explained and reviewed.

### Evaluation and results

Training and evaluation use separate simulated days. Across the 60 evaluation days, false alarms investigated before the last genuine incident fell from 0.63 to 0.33 per day.

All data is simulated. Deployment on a real network would require training on that environment’s own verdicts, and results would differ.

## Scope and limitations

- The logs are simulated.
- It analyses files. It does not collect logs from machines as they happen.
- There are no user accounts, so it should stay on one computer.

## What I learned

- Detection and prioritisation are separate problems. Good rules still need good ranking.
- Correlation needs limits. Shared infrastructure can merge unrelated attacks into one incident.
- Analysts can trust a model more easily when it shows its reasoning.

## Origin

A personal project. It was not made for a client, an employer or a course. All names, addresses and data in the examples are fictional.
