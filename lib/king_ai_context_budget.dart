/// Explicit mobile context budgets for the on-device coding model.
///
/// Qwen2.5-Coder 1.5B is a constrained baseline. These limits deliberately
/// bound prompt memory while allowing substantially more than the former
/// 7.5k-character repository snapshot. They are character budgets, not token
/// counts or a claim about the model's actual context window.
class KingAiContextBudget {
  KingAiContextBudget._();

  static const int maxRepositoryFiles = 6;
  static const int maxRepositoryFileChars = 18000;
  static const int maxRepositoryTotalChars = 48000;
  static const int maxCodingPromptChars = 64000;
  static const int maxConversationPromptChars = 18000;

  static bool acceptsRepositoryFile(String content) =>
      content.isNotEmpty && content.length <= maxRepositoryFileChars;

  static bool acceptsRepositoryTotal(int currentChars, int nextChars) =>
      currentChars >= 0 &&
      nextChars >= 0 &&
      currentChars + nextChars <= maxRepositoryTotalChars;

  static String boundCodingPrompt(String prompt) =>
      prompt.length <= maxCodingPromptChars
          ? prompt
          : prompt.substring(0, maxCodingPromptChars);

  static String boundConversationPrompt(String prompt) =>
      prompt.length <= maxConversationPromptChars
          ? prompt
          : prompt.substring(0, maxConversationPromptChars);
}
