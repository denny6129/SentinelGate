import requests

class HTTPClient:
    def __init__(self, target_base_url: str):
        self.target_base_url = target_base_url

    def send_request(self, endpoint: str, method: str, payload: dict) -> dict:
        url = f"{self.target_base_url}{endpoint}"
        try:
            if method.upper() == "POST":
                response = requests.post(url, json=payload, timeout=5)
            elif method.upper() == "GET":
                response = requests.get(url, params=payload, timeout=5)
            else:
                raise ValueError(f"Metodo HTTP non supportato: {method}")
            
            return {
                "status_code": response.status_code,
                "response_data": response.text
            }
        except requests.exceptions.RequestException as e:
            return {
                "status_code": 500,
                "error": str(e)
            }