import os
import requests
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(dotenv_path=Path("cyberai.env"))
api_key = os.environ.get("GEMINI_API_KEY")

def list_models():
    print(f"Listing models with key: {api_key[:10]}...")
    url = f"https://generativelanguage.googleapis.com/v1beta/models?key={api_key}"
    res = requests.get(url)
    if res.status_code == 200:
        models = res.json().get("models", [])
        for m in models:
            if "gemini-3" in m["name"] or "gemini-1.5" in m["name"]:
                print(f"- {m['name']} ({m['description']})")
    else:
        print(f"Error {res.status_code}: {res.text}")

if __name__ == "__main__":
    list_models()
