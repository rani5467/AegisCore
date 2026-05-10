import litellm
import asyncio
import os

os.environ["OPENROUTER_API_KEY"] = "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"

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
