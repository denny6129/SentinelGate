# SentinelGate
**An Explainable Decision-Gate Architecture for AI-Assisted Web Penetration Testing**

SentinelGate decouples LLM offensive reasoning from target execution by introducing a deterministic **5-Stage Verification Gate**[cite: 1, 3]. Before any exploit payload can be executed against the sandbox target, the LLM must cite empirical reconnaissance evidence from a shared **Evidence Store** that strictly satisfies vulnerability-specific rules.

---

## Architecture & Module Layout

The system is engineered with strict decoupling between the pre-execution control plane and the execution runtime:

```text
sentinelgate/
├── contracts/              # [SHARED] Immutable data contracts (ActionProposal, EvidenceRecord, GateVerdict)
├── reasoning/              # [MEMBER 1] LLM Adapter, prompt template, circuit breaker, and proposal parser (Adapter + Command)
├── gate/                   # [MEMBER 1] 5-Stage Verification Gate (Chain of Responsibility + Strategy + Factory)
├── mediator/               # [MEMBER 2] Central pipeline coordinator (Mediator pattern)
├── execution/              # [MEMBER 2] Sandboxed HTTP probe, SSRF defense-in-depth, and tag extractor
├── evidence_store/         # [MEMBER 2] Shared evidence repository and telemetry observer (Repository + Observer)
├── tests/                  # Unit and end-to-end closed-loop integration tests (24 tests)
├── demo_gate_reasoning.py  # Deterministic 6-turn security benchmark script
├── Dockerfile              # Container build definition for the SentinelGate service
├── docker-compose.yml      # Spins up SentinelGate + OWASP Juice Shop (target-app) on an isolated network
└── main.py                 # FastAPI entrypoint running the Reason -> Gate -> Execute -> Store loop