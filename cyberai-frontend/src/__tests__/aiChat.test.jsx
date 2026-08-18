import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import React from 'react';

import ChatInput from '../components/ChatInput';
import AIChat from '../components/AIChat';

describe('ChatInput mode selector', () => {
  it('renders CHAT and MISSION toggle', () => {
    render(<ChatInput value="" onChange={() => {}} onSend={() => {}} busy={false}
      mode="chat" onModeChange={() => {}} />);
    expect(screen.getByText('Chat')).toBeTruthy();
    expect(screen.getByText('Mission')).toBeTruthy();
  });

  it('emits mode change on click', () => {
    const onModeChange = vi.fn();
    render(<ChatInput value="" onChange={() => {}} onSend={() => {}} busy={false}
      mode="chat" onModeChange={onModeChange} />);
    fireEvent.click(screen.getByText('Mission'));
    expect(onModeChange).toHaveBeenCalledWith('mission');
  });
});

describe('AIChat mission lifecycle', () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  const makeCall = (response) => vi.fn().mockResolvedValue(response);

  it('mode=mission response shows MISSION STARTED banner with goal and target', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1:8000' }} />);

    // switch to mission mode
    fireEvent.click(screen.getAllByText('Mission')[0]);

    const input = document.querySelector('textarea');
    fireEvent.change(input, { target: { value: 'Enumerate the local HTTP service' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(call).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        mode: 'mission',
        target: '127.0.0.1:8000',
      }));
    });
    await waitFor(() => {
      expect(document.body.textContent).toContain('MISSION STARTED');
      expect(document.body.textContent).toContain('Enumerate the local HTTP service');
      expect(document.body.textContent).toContain('127.0.0.1:8000');
    });
  });

  it('mode=chat sends mode chat and renders conversation text only', async () => {
    const call = makeCall({ status: 'conversation', response: 'Use nmap -sS -T3 -F 127.0.0.1', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);

    const input = document.querySelector('textarea');
    fireEvent.change(input, { target: { value: 'scan localhost' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });

    await waitFor(() => {
      expect(call).toHaveBeenCalledWith('/api/v1/ai/chat', 'POST', expect.objectContaining({
        mode: 'chat',
      }));
    });
    await waitFor(() => {
      expect(document.body.textContent).toContain('Use nmap');
    });
    expect(document.body.textContent).not.toContain('MISSION STARTED');
  });

  it('mission_complete WS event clears active mission state and renders accomplished', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);
    fireEvent.click(screen.getAllByText('Mission')[0]);
    const input = document.querySelector('textarea');
    fireEvent.change(input, { target: { value: 'scan localhost' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    await waitFor(() => expect(document.body.textContent).toContain('MISSION STARTED'));

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'mission_complete', data: { state: { status: 'complete', iteration: 3, evidence: ['a'] } } } },
      }));
    });
    await waitFor(() => expect(document.body.textContent).toContain('MISSION ACCOMPLISHED'));
    // MissionStatusBar should be gone → no 'Calculate' detail visible; mission state cleared
    expect(document.body.textContent).not.toContain('Calculating next steps');
  });

  it('status failed event renders error and clears mission', async () => {
    const call = makeCall({ status: 'mission_started', response: 'Mission Protocol Initiated', model: 'm' });
    render(<AIChat call={call} config={{ target: '127.0.0.1' }} />);
    fireEvent.click(screen.getAllByText('Mission')[0]);
    const input = document.querySelector('textarea');
    fireEvent.change(input, { target: { value: 'scan localhost' } });
    fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    await waitFor(() => expect(document.body.textContent).toContain('MISSION STARTED'));

    act(() => {
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'status', data: { status: 'failed' } } },
      }));
    });
    await waitFor(() => expect(document.body.textContent).toContain('Mission Error'));
  });
});