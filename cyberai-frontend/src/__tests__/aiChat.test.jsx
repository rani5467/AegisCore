import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import React from 'react';

import ChatInput from '../components/ChatInput';
import AIChat from '../components/AIChat';

describe('ChatInput', () => {
  it('renders the command textarea with no mode toggle', () => {
    render(<ChatInput value="" onChange={() => {}} onSend={() => {}} busy={false} />);
    expect(screen.getByPlaceholderText('Command input...')).toBeTruthy();
    expect(screen.queryByText('Mission')).toBeNull();
    expect(screen.queryByText('Chat')).toBeNull();
  });

  it('send button is disabled until there is text', () => {
    const Harness = () => {
      const [value, setValue] = React.useState('');
      return <ChatInput value={value} onChange={setValue} onSend={() => {}} busy={false} />;
    };
    render(<Harness />);
    const send = screen.getByRole('button');
    expect(send.hasAttribute('disabled')).toBe(true);

    const input = screen.getByPlaceholderText('Command input...');
    fireEvent.change(input, { target: { value: 'recon 127.0.0.1' } });
    expect(send.hasAttribute('disabled')).toBe(false);
  });

  it('Enter key triggers onSend with the current value', () => {
    const onSend = vi.fn();
    render(<ChatInput value="scan localhost" onChange={() => {}} onSend={onSend} busy={false} />);
    const input = screen.getByPlaceholderText('Command input...');
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    expect(onSend).toHaveBeenCalledTimes(1);
  });

  it('does not send when busy', () => {
    const onSend = vi.fn();
    render(<ChatInput value="scan localhost" onChange={() => {}} onSend={onSend} busy={true} />);
    fireEvent.click(screen.getByRole('button'));
    expect(onSend).not.toHaveBeenCalled();
  });
});

describe('AIChat mission lifecycle', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  const makeCall = (response) => vi.fn().mockResolvedValue(response);

  const sendViaTextarea = (text) => {
    const input = document.querySelector('textarea');
    fireEvent.change(input, { target: { value: text } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
  };

  it('sends mission-style prompt through the chat endpoint with config target', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1:8000' }} />);

    sendViaTextarea('Perform a black-box assessment of the local service');

    await waitFor(() => {
      expect(call).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        message: 'Perform a black-box assessment of the local service',
        target: '127.0.0.1:8000',
      }));
    });
    await waitFor(() => {
      expect(document.body.textContent).toContain('Mission Protocol Initiated');
    });
  });

  it('extracts target from a URL inside the message when present', async () => {
    const call = makeCall({ status: 'conversation', response: 'Enumerating...', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);

    sendViaTextarea('Probe http://127.0.0.1:3000 for exposed endpoints');

    await waitFor(() => {
      expect(call).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        target: '127.0.0.1:3000',
      }));
    });
    await waitFor(() => {
      expect(document.body.textContent).toContain('Enumerating...');
    });
  });

  it('mode=chat style response renders conversation text only', async () => {
    const call = makeCall({ status: 'conversation', response: 'Use nmap -sS -T3 -F 127.0.0.1', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);

    sendViaTextarea('scan localhost');

    await waitFor(() => {
      expect(document.body.textContent).toContain('Use nmap');
    });
  });

  it('mission_complete WS event clears active mission state and renders accomplished', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);

    sendViaTextarea('assess the local service');
    await waitFor(() => expect(document.body.textContent).toContain('Mission Protocol Initiated'));

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'mission_complete', data: { state: { status: 'complete', iteration: 3, evidence: ['a'] } } } },
      }));
    });
    await waitFor(() => expect(document.body.textContent).toContain('MISSION ACCOMPLISHED'));
    // MissionStatusBar should be gone → no 'Calculate' detail visible; mission state cleared
    expect(document.body.textContent).not.toContain('Calculating next steps');
  });

  it('mission_complete WS event renders the full mission report', async () => {
    render(<AIChat call={() => Promise.resolve({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' })} config={{ target: '127.0.0.1' }} />);
    await waitFor(() => expect(document.body.textContent).toContain('Sovereign AI Link'));

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'mission_complete', data: { state: { status: 'complete', iteration: 2, evidence: ['a'], report: '# Shop Security Report\n\n## Findings\n- Reflected XSS at /search' } } } },
      }));
    });
    await waitFor(() => expect(document.body.textContent).toContain('MISSION ACCOMPLISHED'));
    expect(document.body.textContent).toContain('Shop Security Report');
    expect(document.body.textContent).toContain('Reflected XSS at /search');
  });

  it('status failed event renders the failed status and keeps mission bar visible', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);

    sendViaTextarea('assess the local service');
    await waitFor(() => expect(document.body.textContent).toContain('Mission Protocol Initiated'));

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'status', data: { status: 'failed' } } },
      }));
    });
    await waitFor(() => expect(document.body.textContent).toContain('System Status: FAILED'));
  });

  it('Juice Shop benchmark button launches guided profile and renders live progress + final score', async () => {
    const call = makeCall({
      status: 'mission_started',
      response: 'Juice Shop 10-Minute Validated Benchmark Initiated.',
      model: 'coverage-first benchmark profile',
    });
    render(<AIChat call={call} config={{ target: '127.0.0.1:3000' }} />);

    fireEvent.click(screen.getByRole('button', { name: /Juice Shop · 10 min validated benchmark/i }));

    await waitFor(() => {
      expect(call).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        mode: 'mission',
        is_benchmark: true,
        benchmark_profile: 'juice_shop_10m',
        target: '127.0.0.1:3000',
      }));
    });

    const panel = await screen.findByTestId('benchmark-status-panel');
    expect(panel.textContent).toContain('10:00 remaining');
    expect(panel.textContent).toContain('Phase: RECON');

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: {
          type: 'nexus_update',
          data: {
            event: 'benchmark_progress',
            data: {
              phase: 'VALIDATION',
              completed_steps: 7,
              total_steps: 16,
              confirmed_findings: 4,
              rejected_false_positives: 2,
              elapsed_seconds: 32,
              remaining_seconds: 568,
              target_score: 6,
            },
          },
        },
      }));
    });

    await waitFor(() => {
      expect(panel.textContent).toContain('Phase: VALIDATION');
      expect(panel.textContent).toContain('7/16');
      expect(panel.textContent).toContain('Confirmed valid: 4');
      expect(panel.textContent).toContain('Rejected FP: 2');
      expect(panel.textContent).toContain('9:28 remaining');
    });

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: {
          type: 'nexus_update',
          data: {
            event: 'mission_complete',
            data: {
              state: {
                status: 'complete',
                stopped_reason: 'objective_achieved',
                iteration: 16,
                steps: Array.from({ length: 16 }, (_, idx) => ({ id: idx + 1, status: 'done' })),
                findings: Array.from({ length: 6 }, (_, idx) => ({ id: `f${idx}`, validation_status: 'confirmed' })),
                evidence: ['e1'],
                benchmark_score: {
                  found: 6,
                  total: 6,
                  confirmed_ground_truth_ids: ['GT-VULN-01', 'GT-VULN-02', 'GT-VULN-03', 'GT-VULN-04', 'GT-VULN-05', 'GT-VULN-06'],
                  confirmed_findings: 6,
                  rejected_false_positives: 3,
                  false_positives: 0,
                  precision: 1.0,
                  elapsed_seconds: 48,
                },
              },
            },
          },
        },
      }));
    });

    await waitFor(() => {
      expect(panel.textContent).toContain('Phase: COMPLETE');
      expect(panel.textContent).toContain('6 / 6');
      expect(panel.textContent).toContain('Precision: 100%');
      expect(panel.textContent).toContain('Rejected FP: 3');
      expect(panel.textContent).toContain('0:48 elapsed');
    });
  });
});