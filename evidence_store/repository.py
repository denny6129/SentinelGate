import os
import json
from typing import List, Dict, Any
from datetime import datetime

class EvidenceRepository:
    def __init__(self, storage_dir: str = "/app/audit_logs"):
        self.storage_dir = storage_dir
        # Assicura che la directory esista all'interno del container (mappata sull'host)
        os.makedirs(self.storage_dir, exist_ok=True)

    def save_evidence(self, evidence: Dict[str, Any]):
        # Genera un nome file univoco basato sul timestamp
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
        filename = f"evidence_{timestamp}.json"
        filepath = os.path.join(self.storage_dir, filename)
        
        # Scrive l'evidenza direttamente su file JSON
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(evidence, f, indent=4)

    def get_all_evidences(self) -> List[Dict[str, Any]]:
        # Legge tutte le evidenze salvate direttamente da disco
        evidences = []
        if os.path.exists(self.storage_dir):
            for filename in sorted(os.listdir(self.storage_dir)):
                if filename.endswith(".json"):
                    filepath = os.path.join(self.storage_dir, filename)
                    try:
                        with open(filepath, "r", encoding="utf-8") as f:
                            evidences.append(json.load(f))
                    except Exception:
                        pass
        return evidences