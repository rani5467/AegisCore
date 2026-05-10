import litellm
import asyncio
import os

os.environ["GEMINI_API_KEY"] = "AIzaSyCq43a4j3wA2FG6NFr_gVjN7uPAAu_yaDo"

async def test():
    try:
        print("[*] Testing Google Gemini API...")
        response = await litellm.acompletion(
            model="gemini/gemini-1.5-flash",
            messages=[{"role": "user", "content": "Return 'READY'"}],
            max_tokens=10
        )
        print(f"[+] SUCCESS: {response.choices[0].message.content}")
    except Exception as e:
        print(f"[-] FAILED: {str(e)}")

if __name__ == "__main__":
    asyncio.run(test())
