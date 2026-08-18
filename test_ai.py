import litellm
import asyncio
import os

# WARNING: Never hardcode API keys. Use environment variables only.
# Set these before running: export OPENROUTER_API_KEY=your_key_here
OPENROUTER_API_KEY = os.environ.get("OPENROUTER_API_KEY", "")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")

if not OPENROUTER_API_KEY:
    print("[!] Warning: OPENROUTER_API_KEY not set. Set it via environment variable.")

# Try a batch of models to find which ones are working
MODELS_TO_TEST = [
    "openrouter/cognitivecomputations/dolphin-mistral-24b-venice-edition:free",
    "openrouter/openai/gpt-4o-mini",
    "openrouter/mistralai/mistral-7b-instruct:free",
    "openrouter/google/gemini-2.5-flash-preview:free",
    "openrouter/google/gemma-3-12b-it:free",
    "openrouter/auto",
    "deepseek/deepseek-chat",
]

async def test():
    for model in MODELS_TO_TEST:
        try:
            print(f"\n[TESTING] {model}...")
            res = await litellm.acompletion(
                model=model,
                messages=[{"role": "user", "content": "Say 'OK' and nothing else."}],
                max_tokens=10,
                timeout=15
            )
            print(f"  [SUCCESS] Response: {res.choices[0].message.content}")
            break  # Stop at first working model
        except Exception as e:
            err = str(e)[:120]
            print(f"  [FAIL] {err}")

if __name__ == "__main__":
    asyncio.run(test())
