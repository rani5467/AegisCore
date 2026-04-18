import asyncio
import re
from typing import Tuple

def parse_gemma_thinking(text: str) -> Tuple[str, str]:
    """
    Extracts content inside <|think|> tags.
    """
    think_pattern = re.compile(r'<\|think\|>(.*?)<\|/think\|>', re.DOTALL)
    match = think_pattern.search(text)
    
    if match:
        thought = match.group(1).strip()
        response = think_pattern.sub('', text).strip()
        return thought, response
    return "", text.strip()

async def test_parsing():
    test_text = """<|think|>
I should check if the RADIUS port is vulnerable to a dictionary attack.
I'll use nmap with a specialized script.
<|/think|>
Use this command to audit the RADIUS server:
```bash
nmap -p 1812 --script radius-auth-attack 192.168.1.10
```"""
    
    thought, response = parse_gemma_thinking(test_text)
    print("--- THOUGHT ---")
    print(thought)
    print("\n--- RESPONSE ---")
    print(response)
    
    assert "RADIUS port" in thought
    assert "nmap -p 1812" in response
    assert "<|think|>" not in response
    print("\nVerification Successful!")

if __name__ == "__main__":
    asyncio.run(test_parsing())
