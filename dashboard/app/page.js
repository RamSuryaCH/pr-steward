import audit from '../public/audit.json';
import Chat from './components/Chat';
import ApprovalCard from './components/ApprovalCard';
import LiveTrace from './components/LiveTrace';
import DecisionLog from './components/DecisionLog';

// Read at build time. Regenerate the file with: python -m pr_steward.dashboard_export
export default function Page() {
  const rows = audit.auditRecords;
  return (
    <main className="page">
      <header className="masthead">
        <h1>PR Steward dashboard</h1>
        <p className="muted">
          AWS Student Builder Group community repo. Local stub: every number on this page comes from
          the local mocks in <code>dashboard/public/audit.json</code>. Nothing here calls AWS or GitHub.
        </p>
        <p className="muted small">Export mode: {audit.mode}. Sessions: {audit.sessions.join(', ')}.</p>
        <nav aria-label="Sections">
          <a href="#chat">Chat</a>
          <a href="#trace">Live trace</a>
          <a href="#log">Decision log</a>
          <a href="#approval">confirm_merge</a>
        </nav>
      </header>

      <section id="chat" className="panel">
        <h2>Chat</h2>
        <Chat />
      </section>

      <section id="trace" className="panel">
        <h2>Live trace</h2>
        <p className="muted small">Each layer decision, in order. Replayed from the export, not streamed.</p>
        <LiveTrace rows={rows} />
      </section>

      <section id="log" className="panel">
        <h2>Decision log</h2>
        <DecisionLog rows={rows} />
      </section>

      <section id="approval" className="panel">
        <h2>confirm_merge approval</h2>
        <p className="muted small">
          Pending cards from the export. Approve and Decline here are stubs. The Python side applies the
          real decision with <code>apply_decision()</code>, which writes the receipt.
        </p>
        {audit.pendingConfirmations.length === 0 ? (
          <p>No pending confirmations.</p>
        ) : (
          audit.pendingConfirmations.map((card) => <ApprovalCard key={card.fields.pr} card={card} />)
        )}
        <h3>Receipts recorded</h3>
        {audit.receipts.length === 0 ? (
          <p>No receipts.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Session</th>
                <th>PR</th>
                <th>Into</th>
                <th>Head SHA</th>
                <th>Approved</th>
              </tr>
            </thead>
            <tbody>
              {audit.receipts.map((r) => (
                <tr key={`${r.sessionId}-${r.pr}`}>
                  <td>{r.sessionId}</td>
                  <td>#{r.pr}</td>
                  <td>{r.into}</td>
                  <td><code>{r.headSha}</code></td>
                  <td>{r.approved ? 'yes' : 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
