import litellm
import asyncio
import os

if not os.environ.get("OPENROUTER_API_KEY"):
    raise SystemExit("Set %s in the environment (hardcoded key removed for security)" % "OPENROUTER_API_KEY")

async def test():
    try:
        print("[*] Testing OpenRouter DeepSeek R1 Free...")
        response = await litellm.acompletion(
            model="openrouter/deepseek/deepseek-r1:free",
            messages=[{"role": "user", "content": "Return 'READY'"}],
            max_tokens=10
        )
        print(f"[+] SUCCESS: {response.choices[0].message.content}")
    except Exception as e:
        print(f"[-] FAILED: {str(e)}")

if __name__ == "__main__":
    asyncio.run(test())
