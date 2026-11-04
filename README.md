# SentinelGate
**An Explainable Decision-Gate Architecture for AI-Assisted Web Penetration Testing**

SentinelGate decouples LLM offensive reasoning from target execution by introducing a deterministic **Verification Gate**. Before any exploit payload can be executed against the sandbox target, the LLM must cite empirical reconnaissance evidence from a shared **Evidence Store** that strictly satisfies vulnerability-specific rules.

---

## Architecture & Module Layout

The system is engineered with strict decoupling between the pre-execution control plane and the execution runtime:

```text
sentinelgate/
├── contracts/          # [SHARED] Immutable data contracts (ActionProposal, EvidenceRecord, GateVerdict)
├── reasoning/          # [MEMBER 1] LLM Adapter, prompt template, and proposal parser (Adapter + Command)
├── gate/               # [MEMBER 1] Verification Gate (Chain of Responsibility + Strategy + Factory pattern)
├── mediator/           # [MEMBER 2] Central pipeline coordinator (Mediator pattern)
├── execution/          # [MEMBER 2] Sandboxed HTTP probe and exploit runner
├── evidence_store/     # [MEMBER 2] Shared evidence repository and audit logger (Observer pattern)
├── tests/              # Isolated unit and integration tests
├── docker-compose.yml  # Spins up SentinelGate + OWASP Juice Shop on an isolated bridge network
└── main.py             # System entrypoint running the Reason -> Gate -> Execute -> Store loop