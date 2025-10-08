import requests
import json
response = requests.get(
  url="https://openrouter.ai/api/v1/auth/key",
  headers={
    "Authorization": f"Bearer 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"
  }
)
print(json.dumps(response.json(), indent=2))