// Protected paths (workflows, lock files, LICENSE) are never edited.

@id("forbid-protected-path-edit") forbid (principal, action == Action::"update_file", resource)
  when { context.path_protected == true };
