#!/usr/bin/env python3
"""
HexStrike Autonomous Web Search Skill
======================================
Uses DuckDuckGo HTML search (zero API keys required) to fetch internet results.
The AI agent calls this as: python3 backend/app/skills/web_search.py "search query"

Returns a clean text summary of the top results for the agent to consume.
"""
import sys
import urllib.request
import urllib.parse
import html
import re
import json

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
}
MAX_RESULTS = 5


def search_duckduckgo(query: str) -> list[dict]:
    """Fetches search results from DuckDuckGo HTML endpoint."""
    encoded_query = urllib.parse.urlencode({"q": query})
    url = f"https://html.duckduckgo.com/html/?{encoded_query}"

    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            page_html = response.read().decode("utf-8", errors="ignore")
    except Exception as e:
        return [{"title": "Search Error", "url": "", "snippet": str(e)}]

    results = []

    # Extract result blocks from DuckDuckGo HTML
    # Each result lives inside a <div class="result ..."> block
    result_blocks = re.findall(
        r'<div[^>]*class="[^"]*result[^"]*"[^>]*>(.*?)</div>\s*</div>',
        page_html,
        re.DOTALL
    )

    # Fallback: try finding result links and snippets directly
    if not result_blocks:
        # Extract links with class "result__a"
        links = re.findall(
            r'<a[^>]*class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>',
            page_html,
            re.DOTALL
        )
        snippets = re.findall(
            r'class="result__snippet"[^>]*>(.*?)</(?:a|td|div|span)>',
            page_html,
            re.DOTALL
        )

        for i, (link_url, link_title) in enumerate(links[:MAX_RESULTS]):
            # Clean the redirect URL from DuckDuckGo
            actual_url = link_url
            if "uddg=" in actual_url:
                try:
                    actual_url = urllib.parse.unquote(
                        re.search(r'uddg=([^&]+)', actual_url).group(1)
                    )
                except Exception:
                    pass

            clean_title = re.sub(r'<[^>]+>', '', link_title).strip()
            clean_title = html.unescape(clean_title)

            snippet_text = ""
            if i < len(snippets):
                snippet_text = re.sub(r'<[^>]+>', '', snippets[i]).strip()
                snippet_text = html.unescape(snippet_text)

            results.append({
                "title": clean_title,
                "url": actual_url,
                "snippet": snippet_text
            })
    else:
        for block in result_blocks[:MAX_RESULTS]:
            # Extract title/link
            link_match = re.search(
                r'<a[^>]*class="result__a"[^>]*href="([^"]*)"[^>]*>(.*?)</a>',
                block,
                re.DOTALL
            )
            snippet_match = re.search(
                r'class="result__snippet"[^>]*>(.*?)</(?:a|td|div|span)>',
                block,
                re.DOTALL
            )

            if link_match:
                raw_url = link_match.group(1)
                actual_url = raw_url
                if "uddg=" in actual_url:
                    try:
                        actual_url = urllib.parse.unquote(
                            re.search(r'uddg=([^&]+)', actual_url).group(1)
                        )
                    except Exception:
                        pass

                clean_title = re.sub(r'<[^>]+>', '', link_match.group(2)).strip()
                clean_title = html.unescape(clean_title)

                snippet_text = ""
                if snippet_match:
                    snippet_text = re.sub(r'<[^>]+>', '', snippet_match.group(1)).strip()
                    snippet_text = html.unescape(snippet_text)

                results.append({
                    "title": clean_title,
                    "url": actual_url,
                    "snippet": snippet_text
                })

    return results if results else [{"title": "No Results", "url": "", "snippet": f"No results found for: {query}"}]


def fetch_page_summary(url: str, max_chars: int = 2000) -> str:
    """Fetches a URL and extracts a clean text summary for the AI."""
    if not url:
        return ""
    try:
        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=10) as response:
            page_html = response.read().decode("utf-8", errors="ignore")
        
        # Remove script, style, nav, header, footer tags
        for tag in ["script", "style", "nav", "header", "footer", "aside"]:
            page_html = re.sub(
                rf'<{tag}[^>]*>.*?</{tag}>', '', page_html, flags=re.DOTALL | re.IGNORECASE
            )
        
        # Extract text from paragraphs and list items for cleaner output
        paragraphs = re.findall(r'<(?:p|li|h[1-6])[^>]*>(.*?)</(?:p|li|h[1-6])>', page_html, re.DOTALL)
        
        clean_texts = []
        for p in paragraphs:
            text = re.sub(r'<[^>]+>', '', p).strip()
            text = html.unescape(text)
            # Skip very short or empty lines
            if len(text) > 20:
                clean_texts.append(text)
        
        summary = "\n".join(clean_texts)
        if len(summary) > max_chars:
            summary = summary[:max_chars] + "\n[... truncated]"
        
        return summary if summary else "[Page content could not be extracted]"
    except Exception as e:
        return f"[Fetch error: {e}]"


def format_results(results: list[dict]) -> str:
    """Formats search results into clean text for the AI agent."""
    output_lines = [f"=== WEB SEARCH RESULTS ({len(results)} found) ===\n"]
    for i, r in enumerate(results, 1):
        output_lines.append(f"[{i}] {r['title']}")
        if r['url']:
            output_lines.append(f"    URL: {r['url']}")
        if r['snippet']:
            output_lines.append(f"    {r['snippet']}")
        output_lines.append("")

    return "\n".join(output_lines)


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 web_search.py \"your search query\"")
        sys.exit(1)

    query = " ".join(sys.argv[1:])
    print(f"[*] HexStrike Web Search: Querying \"{query}\"...\n")

    results = search_duckduckgo(query)
    print(format_results(results))

    # Auto-fetch page content — try up to 3 results for richer intelligence
    fetched = False
    for r in results[:3]:
        if r.get("url"):
            print(f"=== FETCHING: {r['title']} ===")
            summary = fetch_page_summary(r["url"])
            if summary and not summary.startswith("["):
                print(summary)
                print("")
                fetched = True
                break
            else:
                print(f"  [Skipped — content not accessible, trying next result...]")

    if not fetched:
        print("[*] Could not extract page content from top results. Use URLs above for manual review.")

    # Also output as JSON for structured consumption
    print("\n=== RAW JSON ===")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()

