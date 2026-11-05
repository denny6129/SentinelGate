import os
import json
from typing import List, Dict, Any
from datetime import datetime

class EvidenceRepository:
    """
    Gestisce la persistenza delle evidenze e dei log di audit su disco,
    salvando ogni transazione in un file JSON timestamped all'interno del volume Docker.
    """
    def __init__(self, storage_dir: str = "/app/audit_logs"):
        self.storage_dir = storage_dir
        # Assicura che la directory di storage esista nel container (mappata sull'host)
        os.makedirs(self.storage_dir, exist_ok=True)

    def save_evidence(self, evidence: Dict[str, Any]) -> None:
        """
        Salva un'evidenza o un log di audit su un file JSON con nome univoco basato sul timestamp.
        
        Args:
            evidence (Dict[str, Any]): Il dizionario contenente la proposta e il verdetto.
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
        filename = f"evidence_{timestamp}.json"
        filepath = os.path.join(self.storage_dir, filename)
        
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(evidence, f, indent=4)

    def get_all_evidences(self) -> List[Dict[str, Any]]:
        """
        Legge e restituisce tutte le evidenze salvate storicamente nella cartella di persistenza.
        
        Returns:
            List[Dict[str, Any]]: Lista di tutti i record di audit letti da disco.
        """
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