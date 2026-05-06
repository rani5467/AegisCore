import os
import asyncio
import litellm
from pathlib import Path
from dotenv import load_dotenv

# Load env
load_dotenv(dotenv_path=Path("cyberai.env"))

async def test_gemini():
    print(f"Testing Gemini with key: {os.environ.get('GEMINI_API_KEY')[:10]}...")
    try:
        # LiteLLM often expects GOOGLE_API_KEY for gemini/ models
        if "GEMINI_API_KEY" in os.environ and "GOOGLE_API_KEY" not in os.environ:
            os.environ["GOOGLE_API_KEY"] = os.environ["GEMINI_API_KEY"]
            
        response = await litellm.acompletion(
            model="gemini/gemini-3.1-flash-lite-preview",
            messages=[{"role": "user", "content": "Hello, respond with 'SUCCESS' if you can read this."}]
        )
        print("Response:", response.choices[0].message.content)
    except Exception as e:
        print("Error:", str(e))

if __name__ == "__main__":
    asyncio.run(test_gemini())
