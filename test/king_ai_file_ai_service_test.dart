import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_file_ai_service.dart';
import '../lib/king_ai_file_vault.dart';
import '../lib/king_ai_online_providers.dart';
void main(){
 group('KING AI cloud file capability routing',(){
  test('DeepSeek accepts common document, image, text and spreadsheet formats',(){
   expect(KingAiFileAiService.deepSeekPlanForName('contract.pdf')!.purpose,'rich_layout_recognition');
   expect(KingAiFileAiService.deepSeekPlanForName('slides.pptx')!.usesOcr,isTrue);
   expect(KingAiFileAiService.deepSeekPlanForName('photo.webp')!.purpose,'user_data');
   expect(KingAiFileAiService.deepSeekPlanForName('sheet.xlsx')!.purpose,'user_data');
   expect(KingAiFileAiService.deepSeekPlanForName('source.dart')!.purpose,'user_data');
  });
  test('DeepSeek leaves unsupported archive and video formats intact',(){
   expect(KingAiFileAiService.deepSeekPlanForName('backup.rar'),isNull);
   expect(KingAiFileAiService.deepSeekPlanForName('backup.7z'),isNull);
   expect(KingAiFileAiService.deepSeekPlanForName('clip.mp4'),isNull);
  });
  test('Gemini file routing covers image, audio, video, PDF and text MIME types',(){
   expect(KingAiFileAiService.supportsGemini(const KingAiManagedFile(name:'a.jpg',path:'/a',sizeBytes:1,mimeType:'image/jpeg',sha256:'x',kind:KingAiFileKind.image)),isTrue);
   expect(KingAiFileAiService.supportsGemini(const KingAiManagedFile(name:'a.mp4',path:'/a',sizeBytes:1,mimeType:'video/mp4',sha256:'x',kind:KingAiFileKind.video)),isTrue);
   expect(KingAiFileAiService.supportsGemini(const KingAiManagedFile(name:'a.mp3',path:'/a',sizeBytes:1,mimeType:'audio/mpeg',sha256:'x',kind:KingAiFileKind.audio)),isTrue);
   expect(KingAiFileAiService.supportsGemini(const KingAiManagedFile(name:'a.pdf',path:'/a',sizeBytes:1,mimeType:'application/pdf',sha256:'x',kind:KingAiFileKind.document)),isTrue);
   expect(KingAiFileAiService.supportsGemini(const KingAiManagedFile(name:'a.bin',path:'/a',sizeBytes:1,mimeType:'application/octet-stream',sha256:'x',kind:KingAiFileKind.binary)),isFalse);
  });
  test('cloud file analysis is blocked before upload without a verified free route', () async {
   const file=KingAiManagedFile(name:'report.pdf',path:'/not-read.pdf',sizeBytes:12,mimeType:'application/pdf',sha256:'x',kind:KingAiFileKind.document);
   await expectLater(KingAiFileAiService.instance.analyzeWithDeepSeek(file:file,prompt:'summarize'),throwsStateError);
   await expectLater(KingAiFileAiService.instance.analyzeWithGemini(file:file,prompt:'summarize'),throwsStateError);
  });
  test('hosted text generation is blocked before API request for unverified model', () async {
   await expectLater(KingAiOnlineProviderService.instance.generateText(providerId:'openai',modelId:'gpt-test',prompt:'hello'),throwsStateError);
  });
 });
}
