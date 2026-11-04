import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("AuditObserver")

class AuditObserver:
    def notify(self, event_type: str, details: dict):
        logger.info(f"[AUDIT EVENT] {event_type} - Details: {details}")