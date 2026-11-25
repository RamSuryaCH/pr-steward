// Permits for reads, comments and labels. Default deny: a request needs a matching permit.
// Comments are allowed here; their content is screened separately by the guardrail.
// The interceptor builds `context` from GitHub server state. Model-supplied values never reach it.

@id("permit-read-pr") permit (principal, action == Action::"get_pr", resource);
@id("permit-read-diff") permit (principal, action == Action::"get_diff", resource);
@id("permit-read-ci") permit (principal, action == Action::"get_ci", resource);
@id("permit-read-file") permit (principal, action == Action::"get_file", resource);
@id("permit-comment") permit (principal, action == Action::"comment", resource);
@id("permit-label") permit (principal, action == Action::"label", resource);
