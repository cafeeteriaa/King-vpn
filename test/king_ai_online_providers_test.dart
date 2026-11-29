import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_online_providers.dart';
void main(){
 group('KING AI online provider catalog',(){
  test('provider IDs are unique and expected leaders are present',(){
   final ids=kingAiOnlineProviders.map((p)=>p.id).toList();
   expect(ids.toSet().length,ids.length);
   expect(ids,containsAll(['openai','anthropic','gemini','deepseek','xai','moonshot','groq','openrouter','elevenlabs']));
  });
  test('model discovery endpoints use HTTPS and never place credentials in URLs',(){
   for(final p in kingAiOnlineProviders){
    expect(p.modelsUri.scheme,'https');expect(p.modelsUri.userInfo,'');expect(p.modelsUri.query,'');
    expect(p.docsUrl.startsWith('https://'),isTrue);expect(p.webUrl.startsWith('https://'),isTrue);
   }
  });
 });
}
