import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_context_budget.dart';

void main() {
  group('KING AI mobile coding context budget', () {
    test('supports six bounded source files and a 4.5k aggregate', () {
      expect(KingAiContextBudget.maxRepositoryFiles, 6);
      expect(KingAiContextBudget.maxRepositoryFileChars, 4000);
      expect(KingAiContextBudget.maxRepositoryTotalChars, 4500);
      expect(KingAiContextBudget.acceptsRepositoryFile('x' * 4000), isTrue);
      expect(KingAiContextBudget.acceptsRepositoryFile('x' * 4001), isFalse);
      expect(KingAiContextBudget.acceptsRepositoryTotal(3000, 1500), isTrue);
      expect(KingAiContextBudget.acceptsRepositoryTotal(3000, 1501), isFalse);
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

    test('reserves output and safety margin inside actual model context', () {
      expect(
        KingAiContextBudget.fitsTokenBudget(
          promptTokens: 2600,
          outputTokens: 1400,
          contextTokens: 4096,
        ),
        isTrue,
      );
      expect(
        KingAiContextBudget.fitsTokenBudget(
          promptTokens: 2601,
          outputTokens: 1400,
          contextTokens: 4096,
        ),
        isFalse,
      );
      expect(
        KingAiContextBudget.fitsTokenBudget(
          promptTokens: 4000,
          outputTokens: 900,
          contextTokens: 4096,
        ),
        isFalse,
      );
    });

    test('rejects invalid aggregate accounting', () {
      expect(KingAiContextBudget.acceptsRepositoryTotal(-1, 1), isFalse);
      expect(KingAiContextBudget.acceptsRepositoryTotal(1, -1), isFalse);
    });
  });
}
