import litellm
import asyncio
import os

os.environ["DEEPSEEK_API_KEY"] = "sk-33efd1cc16ce4657960513d629cc3726"

async def test():
    try:
        print("[*] Testing DeepSeek V3 API...")
        response = await litellm.acompletion(
            model="deepseek/deepseek-chat",
            messages=[{"role": "user", "content": "Return 'READY'"}],
            max_tokens=10
        )
        print(f"[+] SUCCESS: {response.choices[0].message.content}")
    except Exception as e:
        print(f"[-] FAILED: {str(e)}")

if __name__ == "__main__":
    asyncio.run(test())
