import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_context_budget.dart';

void main() {
  group('KING AI mobile coding context budget', () {
    test('supports six bounded source files and a 48k aggregate', () {
      expect(KingAiContextBudget.maxRepositoryFiles, 6);
      expect(KingAiContextBudget.maxRepositoryFileChars, 18000);
      expect(KingAiContextBudget.maxRepositoryTotalChars, 48000);
      expect(KingAiContextBudget.acceptsRepositoryFile('x' * 18000), isTrue);
      expect(KingAiContextBudget.acceptsRepositoryFile('x' * 18001), isFalse);
      expect(KingAiContextBudget.acceptsRepositoryTotal(30000, 18000), isTrue);
      expect(KingAiContextBudget.acceptsRepositoryTotal(30000, 18001), isFalse);
    });

    test('bounds coding and conversation prompts independently', () {
      final coding = 'c' * (KingAiContextBudget.maxCodingPromptChars + 1);
      final conversation =
          'v' * (KingAiContextBudget.maxConversationPromptChars + 1);

      expect(
        KingAiContextBudget.boundCodingPrompt(coding).length,
        KingAiContextBudget.maxCodingPromptChars,
      );
      expect(
        KingAiContextBudget.boundConversationPrompt(conversation).length,
        KingAiContextBudget.maxConversationPromptChars,
      );
    });

    test('rejects invalid aggregate accounting', () {
      expect(KingAiContextBudget.acceptsRepositoryTotal(-1, 1), isFalse);
      expect(KingAiContextBudget.acceptsRepositoryTotal(1, -1), isFalse);
    });
  });
}
