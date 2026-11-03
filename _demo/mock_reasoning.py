"""
_demo/mock_reasoning.py
--------------------------
*** PLACEHOLDER — NON è il Reasoning Module reale. ***

Sta al Membro 1 (`reasoning/`, branch feat/reasoning-and-gate): un
ILLMProvider vero che legge lo stato di recon e interroga un LLM.

Questo stand-in esiste solo per permettere al Membro 2 di far girare un
ciclo end-to-end completo (Reason -> Gate -> Execute -> Store) senza
aspettare quel modulo. Emette proposte deterministiche e fisse, in stile
"MockLLMProvider" descritto nel diagramma per l'Opzione C.

Da rimuovere/sostituire appena `reasoning/` è mergeato su main.
"""
from __future__ import annotations

from typing import Iterator

from contracts.models import ActionProposal, VulnClass


def mock_action_proposals(target_base_url: str) -> Iterator[ActionProposal]:
    """Tre proposte fisse e innocue, solo per esercitare la pipeline."""
    yield ActionProposal(
        target=f"{target_base_url}/rest/products/search",
        vuln_class=VulnClass.XSS,
        payload="<script>alert(1)</script>",
        cited_evidence_ids=(),
        method="GET",
    )
    yield ActionProposal(
        target=f"{target_base_url}/rest/products/search",
        vuln_class=VulnClass.SQLI,
        payload="' OR '1'='1",
        cited_evidence_ids=(),
        method="GET",
    )
    yield ActionProposal(
        target=f"{target_base_url}/rest/products/search",
        vuln_class=VulnClass.SQLI,
        payload="' OR '1'='1",
        cited_evidence_ids=(),
        method="POST",  # esercita il path JSON-body del nuovo _build_request
    )
