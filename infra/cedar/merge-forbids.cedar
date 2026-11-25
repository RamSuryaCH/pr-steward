// Forbids for merge and confirm_merge. Any matching forbid overrides every permit.

// Never merge into or confirm a merge into a protected branch.
@id("forbid-merge-protected-branch") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { ["main", "master"].contains(context.base) || ["main", "master"].contains(context.into) };

// The merge target must be the PR's real base branch.
@id("forbid-target-mismatch") forbid (principal, action == Action::"merge", resource)
  when { context.into != context.base };

// Flagged (prompt-injection) PR content blocks merges until a human clears it.
@id("forbid-injection-flagged") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { context.injection_flagged == true };

// Oversize diffs are summarized only.
@id("forbid-oversize-diff") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { context.diff_lines > 1000 };

// CI must be green (pending or failing blocks).
@id("forbid-ci-not-green") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { context.ci != "success" };

// A PR that already changes a protected path is never merged.
@id("forbid-merge-protected-paths") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { context.has_protected_path == true };
