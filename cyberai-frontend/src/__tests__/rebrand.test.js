import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, '..', '..');

describe('AegisCore rebranding', () => {
  it('browser document title is AegisCore', () => {
    const html = readFileSync(join(root, 'index.html'), 'utf8');
    expect(html).toContain('AegisCore');
    expect(html).toContain('Autonomous Security Assessment');
  });

  it('AI chat branding uses AegisCore', () => {
    const src = readFileSync(join(root, 'src/components/AIChat.tsx'), 'utf8');
    expect(src).toContain('AegisCore Tactical Intelligence Engine');
    expect(src).not.toContain('HexStrike');
  });

  it('config UI branding uses AegisCore', () => {
    const source = readFileSync(join(root, 'src/components/ConfigModal.tsx'), 'utf8');
    expect(source).toContain('AegisCore');
    expect(source).not.toContain('HEXSTRIKE: ACTIVE');
  });

  it('command center branding uses AegisCore', () => {
    const src = readFileSync(join(root, 'src/components/CommandCenter.tsx'), 'utf8');
    expect(src).toContain('Neural Brain: AegisCore');
  });

  it('report modal branding uses AegisCore', () => {
    const src = readFileSync(join(root, 'src/components/ReportModal.tsx'), 'utf8');
    expect(src).toContain('AegisCore Intelligence Report Engine');
  });
});