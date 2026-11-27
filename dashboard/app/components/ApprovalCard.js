'use client';

import { useState } from 'react';

const FIELD_LABELS = {
  pr: 'PR',
  prTitle: 'Title',
  into: 'Into',
  base: 'Base',
  ci: 'CI',
  approvals: 'Approvals',
  diffLines: 'Diff lines',
  hasProtectedPath: 'Protected paths',
  headSha: 'Head SHA',
  injectionFlagged: 'Injection flag',
};

function display(key, value) {
  if (key === 'pr') return `#${value}`;
  if (key === 'hasProtectedPath' || key === 'injectionFlagged') return value ? 'yes' : 'no';
  return value === null || value === undefined ? '-' : String(value);
}

// Stub card. It shows the payload from the export. Buttons only record a note on this page.
export default function ApprovalCard({ card }) {
  const [note, setNote] = useState('');

  function stub(action) {
    setNote(`${action}: not sent. This stub does not apply decisions. Use apply_decision() on the Python side.`);
  }

  return (
    <article className="approval">
      <h3>{card.title}</h3>
      <p>{card.summary}</p>
      <dl className="fields">
        {Object.entries(FIELD_LABELS).map(([key, label]) => (
          <div key={key} className="field">
            <dt>{label}</dt>
            <dd>{display(key, card.fields[key])}</dd>
          </div>
        ))}
      </dl>
      <div className="actions">
        {card.actions.map((action) => (
          <button
            key={action.id}
            type="button"
            disabled={!action.enabled}
            onClick={() => stub(action.label)}
          >
            {action.label}
          </button>
        ))}
      </div>
      {card.actions
        .filter((a) => a.blockedBy && a.blockedBy.length > 0)
        .map((a) => (
          <p key={a.id} className="blocked">
            {a.label} blocked by: {a.blockedBy.join('; ')}
          </p>
        ))}
      {note ? <p className="note" role="status">{note}</p> : null}
    </article>
  );
}
