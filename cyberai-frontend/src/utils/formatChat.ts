import DOMPurify from 'dompurify';

export function escapeHtml(t: string): string {
  return t
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const ALLOWED_CHAT_TAGS = [
  'div',
  'span',
  'pre',
  'code',
  'strong',
  'br',
  'h2',
  'h3',
  'h4',
  'svg',
  'path',
  'polyline',
  'circle',
  'line',
];

const ALLOWED_CHAT_ATTRS = [
  'class',
  'viewBox',
  'fill',
  'stroke',
  'stroke-width',
  'stroke-linecap',
  'stroke-linejoin',
  'points',
];

function createSafeSentinel(source: string): string {
  let token = '__AEGIS_TOK_';
  while (source.includes(token)) {
    token += 'X';
  }
  return token;
}

function formatEscapedProseAndCode(input: string, allowThink = true): string {
  if (!input) return '';

  const sentinel = createSafeSentinel(input);
  const tokens: string[] = [];
  const stash = (html: string): string => {
    const idx = tokens.length;
    tokens.push(html);
    return `${sentinel}${idx}__`;
  };

  let working = input;

  // 1. Extract think blocks first (format interior safely without nested think recursion)
  if (allowThink) {
    working = working.replace(/<\|think\|>([\s\S]*?)<\/\|think\|>/g, (_, inner: string) => {
      const innerHtml = formatEscapedProseAndCode(inner.trim(), false);
      return stash(
        `<div class="bg-nexus-blue/5 border-l-2 border-nexus-blue/40 pl-3 py-1.5 my-2 text-xs text-slate-400 italic font-mono">${innerHtml}</div>`,
      );
    });
    working = working.replace(/<\|think\|>([\s\S]*?)$/g, (_, inner: string) => {
      const innerHtml = formatEscapedProseAndCode(inner.trim(), false);
      return stash(
        `<div class="bg-nexus-blue/5 border-l-2 border-nexus-blue/40 pl-3 py-1.5 my-2 text-xs text-slate-400 italic font-mono">${innerHtml}</div>`,
      );
    });
  }

  // 2. Extract fenced code blocks and escape language + code content
  working = working.replace(/```([\w-]*)\n?([\s\S]*?)```/g, (_, lang: string, code: string) => {
    const safeLang = escapeHtml((lang || 'console').trim());
    const safeCode = escapeHtml(code.trim());
    return stash(
      `<div class="bg-black/90 border border-slate-700/80 rounded-lg my-3 overflow-hidden shadow-lg"><div class="bg-slate-900/90 px-3 py-1 text-[10px] font-mono text-slate-400 border-b border-slate-800 uppercase tracking-widest">${safeLang}</div><pre class="p-3 text-xs font-mono text-cyber-lime overflow-x-auto leading-relaxed"><code>${safeCode}</code></pre></div>`,
    );
  });

  // 3. Extract inline code spans and escape code payload (keeps literal `<script>` safe)
  working = working.replace(/`([^`]+)`/g, (_, code: string) => {
    const safeCode = escapeHtml(code);
    return stash(
      `<code class="bg-slate-800/80 px-1.5 py-0.5 rounded text-cyan-300 font-mono text-xs">${safeCode}</code>`,
    );
  });

  // 4. HTML-escape all remaining untrusted prose BEFORE inserting trusted formatting tags.
  // This prevents arbitrary HTML elements, event handlers, or Tailwind/CSS class injection.
  working = escapeHtml(working);

  // 5. Apply minimal Markdown formatting on escaped prose
  working = working
    .replace(/^### (.+)$/gm, '<h4 class="text-xs font-black text-cyan-300 uppercase tracking-wider mt-3 mb-1">$1</h4>')
    .replace(/^## (.+)$/gm, '<h3 class="text-sm font-black text-white tracking-wide mt-3 mb-1">$1</h3>')
    .replace(/^# (.+)$/gm, '<h2 class="text-base font-black text-white tracking-wide mt-3 mb-1.5">$1</h2>')
    .replace(/\*\*([^\n*]+)\*\*/g, '<strong class="text-white font-bold">$1</strong>')
    .replace(/\n/g, '<br>');

  // 6. Restore stashed trusted HTML tokens
  const tokenPattern = new RegExp(`${sentinel}(\\d+)__`, 'g');
  return working.replace(tokenPattern, (_, idxStr: string) => tokens[Number(idxStr)] ?? '');
}

export function formatText(t: string): string {
  if (!t) return '';

  if (t.includes('Mission completed with status:')) {
    const safeSummary = escapeHtml(t.split('\n\n')[0] || '');
    return `
      <div class="bg-gradient-to-br from-emerald-950/60 via-slate-900/90 to-slate-950 border border-emerald-500/40 rounded-xl p-5 my-3 shadow-2xl">
        <div class="flex items-center gap-3 mb-3">
          <div class="w-8 h-8 rounded-lg bg-emerald-500/20 flex items-center justify-center border border-emerald-500/40">
            <svg class="w-4 h-4 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5">
              <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
          </div>
          <div>
            <div class="text-xs font-black tracking-widest text-emerald-400 uppercase">Autonomous Operation Complete</div>
            <div class="text-[11px] text-slate-400 font-mono">Executive Summary &amp; Security Posture Ready</div>
          </div>
        </div>
        <div class="text-sm text-white font-medium mb-4 leading-relaxed">${safeSummary}</div>
      </div>
    `.trim();
  }

  return formatEscapedProseAndCode(t, true);
}

export function sanitizeHtml(raw: string): string {
  const formatted = formatText(raw);
  return DOMPurify.sanitize(formatted, {
    ALLOWED_TAGS: ALLOWED_CHAT_TAGS,
    ALLOWED_ATTR: ALLOWED_CHAT_ATTRS,
    ALLOW_DATA_ATTR: false,
    ALLOW_ARIA_ATTR: false,
  });
}
