// Timeline of layer decisions. Server component: no state, no client JS.
export default function LiveTrace({ rows }) {
  if (rows.length === 0) {
    return <p>No trace rows in the export.</p>;
  }
  return (
    <ol className="timeline">
      {rows.map((row) => (
        <li key={row.seq} className={`step decision-${row.decision}`}>
          <div className="step-head">
            <span className="seq">#{row.seq}</span>
            <span className="session">{row.sessionId}</span>
            <code>{row.toolName}</code>
            <span className={`badge badge-${row.decision}`}>{row.decision}</span>
            <span className="layer">{row.layer}</span>
            {row.pr !== null ? <span className="pr">PR #{row.pr}</span> : null}
          </div>
          <p className="reason">{row.reason}</p>
        </li>
      ))}
    </ol>
  );
}
