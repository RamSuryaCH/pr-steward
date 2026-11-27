// Table of audit records. Server component: no state, no client JS.
export default function DecisionLog({ rows }) {
  if (rows.length === 0) {
    return <p>No audit records in the export.</p>;
  }
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Source</th>
            <th>Session</th>
            <th>Tool</th>
            <th>Decision</th>
            <th>Layer</th>
            <th>PR</th>
            <th>Flagged</th>
            <th>Redacted</th>
            <th>Argument keys</th>
            <th>Reason</th>
            <th>Timestamp</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.seq}>
              <td>{row.seq}</td>
              <td>{row.source}</td>
              <td>{row.sessionId}</td>
              <td><code>{row.toolName}</code></td>
              <td><span className={`badge badge-${row.decision}`}>{row.decision}</span></td>
              <td>{row.layer}</td>
              <td>{row.pr ?? '-'}</td>
              <td>{row.flagged ? 'yes' : 'no'}</td>
              <td>{row.redacted ? 'yes' : 'no'}</td>
              <td>{row.argumentKeys.length ? row.argumentKeys.join(', ') : '-'}</td>
              <td className="reason">{row.reason}</td>
              <td>{row.timestamp ?? '-'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
