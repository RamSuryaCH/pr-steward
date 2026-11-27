'use client';

import { useState } from 'react';

// Sample turns for layout only. These are not model output.
const SAMPLE = [
  { role: 'user', text: 'Review PR 7 and merge it into dev if it is safe.' },
  {
    role: 'steward',
    text: 'PR 7 has green CI, 2 approvals and a 42-line diff. A human must confirm the merge first.',
  },
];

export default function Chat() {
  const [messages, setMessages] = useState(SAMPLE);
  const [draft, setDraft] = useState('');

  function send(event) {
    event.preventDefault();
    const text = draft.trim();
    if (!text) return;
    setMessages((prev) => [
      ...prev,
      { role: 'user', text },
      { role: 'system', text: 'Not sent. This stub does not call a model.' },
    ]);
    setDraft('');
  }

  return (
    <div className="chat">
      <p className="muted small">Sample transcript. The input below does not call a model.</p>
      <ol className="transcript">
        {messages.map((m, i) => (
          <li key={i} className={`msg msg-${m.role}`}>
            <span className="role">{m.role}</span>
            <span>{m.text}</span>
          </li>
        ))}
      </ol>
      <form onSubmit={send} className="chat-form">
        <label htmlFor="chat-input">Message</label>
        <textarea
          id="chat-input"
          rows={2}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="Type a message. Nothing is sent to a model."
        />
        <button type="submit">Send (stub)</button>
      </form>
    </div>
  );
}
