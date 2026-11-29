/// Explicit mobile context budgets for the on-device coding model.
///
/// Qwen2.5-Coder 1.5B is a constrained baseline. These limits deliberately
/// bound prompt memory within the 4,096-token default mobile context. They are
/// character budgets, not token
/// counts or a claim about the model's actual context window.
class KingAiContextBudget {
  KingAiContextBudget._();

  static const int maxRepositoryFiles = 6;
  static const int maxRepositoryFileChars = 4000;
  static const int maxRepositoryTotalChars = 4500;
  static const int maxCodingPromptChars = 18000;
  static const int maxConversationPromptChars = 18000;


  static const int contextSafetyMarginTokens = 96;

  /// Leaves room for the requested completion and runtime framing inside the
  /// model's actual loaded context. The caller must use the model tokenizer.
  static bool fitsTokenBudget({
    required int promptTokens,
    required int outputTokens,
    required int contextTokens,
  }) =>
      promptTokens >= 0 &&
      outputTokens > 0 &&
      contextTokens > 0 &&
      promptTokens + outputTokens + contextSafetyMarginTokens <= contextTokens;

  static bool acceptsRepositoryFile(String content) =>
      content.isNotEmpty && content.length <= maxRepositoryFileChars;

  static bool acceptsRepositoryTotal(int currentChars, int nextChars) =>
      currentChars >= 0 &&
      nextChars >= 0 &&
      currentChars + nextChars <= maxRepositoryTotalChars;

  static String boundCodingPrompt(String prompt) {
    if (prompt.length > maxCodingPromptChars) {
      throw ArgumentError(
        'Coding prompt exceeds the explicit character safety ceiling; '
        'split the task rather than silently truncating source context.',
      );
    }
    return prompt;
  }

  static String boundConversationPrompt(String prompt) =>
      prompt.length <= maxConversationPromptChars
          ? prompt
          : prompt.substring(0, maxConversationPromptChars);
}
