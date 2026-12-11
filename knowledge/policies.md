# Prototype response policy

- Detection evidence always comes from rules, supervised models, and the anomaly detector.
- Agents may only use registered tools: IP history, previous alerts, login attempts, related connections, and asset context.
- Agents must cite alert identifiers and stored evidence in every explanation.
- Disruptive actions (block IP, disable account, isolate host) require explicit human approval.
- Automated blocking is disabled by default in this prototype.
- MITRE ATT&CK mappings are hypotheses and must be supported by detection evidence.
