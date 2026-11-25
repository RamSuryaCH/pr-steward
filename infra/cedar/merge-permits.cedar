// Permits for merges. Both only apply to dev. Forbids in merge-forbids.cedar still override them.

// Confirm only when the merge would be permitted otherwise.
@id("permit-confirm-merge-dev") permit (principal, action == Action::"confirm_merge", resource)
  when { context.base == "dev" && context.into == "dev" && context.ci == "success" && context.approvals >= 2 && context.diff_lines <= 1000 };

// The only permit that can merge: dev only, CI green, 2 approvals, human confirmed, small diff.
@id("permit-merge-dev") permit (principal, action == Action::"merge", resource)
  when { context.base == "dev" && context.into == "dev" && context.ci == "success" && context.approvals >= 2 && context.human_confirmed == true && context.diff_lines <= 1000 && context.injection_flagged == false };
