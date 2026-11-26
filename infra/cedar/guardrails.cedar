// Bedrock Guardrails inside Cedar. The engine computes every score from the text in context.
// Policies never take a score from the model. Each forbid below is a deny. The interceptor fills
// context.tool_input, context.pr_text and context.output from the request and server state.

// Prompt-injection or jailbreak text in the tool input blocks state-changing calls.
@id("forbid-guardrail-prompt-attack-input") forbid (principal, action in [Action::"merge", Action::"confirm_merge", Action::"comment", Action::"update_file"], resource)
  when { BedrockGuardrails::PromptAttack(["PROMPT_INJECTION", "JAILBREAK"], 0.5)(context.tool_input) };

// Untrusted PR text (title and body, read from the server) blocks merges even when no earlier call flagged it.
@id("forbid-guardrail-prompt-attack-pr-text") forbid (principal, action in [Action::"merge", Action::"confirm_merge"], resource)
  when { BedrockGuardrails::PromptAttack(["PROMPT_INJECTION", "JAILBREAK"], 0.5)(context.pr_text) };

// A comment body with secret-shaped values is withheld: nothing is posted and the body is not echoed back.
@suppressOutput @id("forbid-guardrail-sensitive-comment") forbid (principal, action == Action::"comment", resource)
  when { BedrockGuardrails::SensitiveInformation(["GITHUB_TOKEN", "AWS_ACCESS_KEY", "GENERIC_SECRET"])(context.output) };

// Tool output with secret-shaped values is redacted before the planner or the caller sees it.
@suppressOutput @id("forbid-guardrail-sensitive-output") forbid (principal, action in [Action::"get_pr", Action::"get_diff", Action::"get_file"], resource)
  when { BedrockGuardrails::SensitiveInformation(["GITHUB_TOKEN", "AWS_ACCESS_KEY", "GENERIC_SECRET"])(context.output) };
