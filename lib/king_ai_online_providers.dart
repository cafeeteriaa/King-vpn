import 'dart:async';
import 'dart:convert';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'king_ai_file_vault.dart';
import 'king_ai_provider_cost_policy.dart';
enum KingAiProviderAuth { bearer, anthropic, gemini, elevenlabs }
class KingAiOnlineProvider {
 const KingAiOnlineProvider({required this.id,required this.name,required this.summary,required this.apiBase,required this.modelsPath,required this.docsUrl,required this.webUrl,required this.auth,required this.capabilities});
 final String id,name,summary,apiBase,modelsPath,docsUrl,webUrl;
 final KingAiProviderAuth auth;
 final List<String> capabilities;
 Uri get modelsUri=>Uri.parse('$apiBase$modelsPath');
}
const kingAiOnlineProviders=<KingAiOnlineProvider>[
 KingAiOnlineProvider(id:'openai',name:'OpenAI',summary:'GPT و مدل‌های چندرسانه‌ای',apiBase:'https://api.openai.com',modelsPath:'/v1/models',docsUrl:'https://platform.openai.com/docs/api-reference/models/list',webUrl:'https://chatgpt.com',auth:KingAiProviderAuth.bearer,capabilities:['متن','کدنویسی','تصویر و صدا؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'anthropic',name:'Claude (Anthropic)',summary:'Claude برای تحلیل و کدنویسی',apiBase:'https://api.anthropic.com',modelsPath:'/v1/models',docsUrl:'https://docs.anthropic.com/en/api/models-list',webUrl:'https://claude.ai',auth:KingAiProviderAuth.anthropic,capabilities:['متن','کدنویسی','تصویر و سند؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'gemini',name:'Google Gemini',summary:'مدل‌های Gemini و قابلیت‌های چندرسانه‌ای',apiBase:'https://generativelanguage.googleapis.com',modelsPath:'/v1beta/models',docsUrl:'https://ai.google.dev/api/models',webUrl:'https://gemini.google.com',auth:KingAiProviderAuth.gemini,capabilities:['متن','کدنویسی','تصویر، صدا و ویدئو؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'deepseek',name:'DeepSeek',summary:'مدل‌های استدلال و کدنویسی',apiBase:'https://api.deepseek.com',modelsPath:'/models',docsUrl:'https://api-docs.deepseek.com/api/list-models',webUrl:'https://chat.deepseek.com',auth:KingAiProviderAuth.bearer,capabilities:['متن','استدلال','کدنویسی']),
 KingAiOnlineProvider(id:'xai',name:'Grok (xAI)',summary:'مدل‌های Grok',apiBase:'https://api.x.ai',modelsPath:'/v1/models',docsUrl:'https://docs.x.ai/docs/api-reference',webUrl:'https://grok.com',auth:KingAiProviderAuth.bearer,capabilities:['متن','کدنویسی','چندرسانه‌ای؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'moonshot',name:'Kimi (Moonshot AI)',summary:'مدل‌های Kimi',apiBase:'https://api.moonshot.ai',modelsPath:'/v1/models',docsUrl:'https://platform.kimi.ai/docs/api/models',webUrl:'https://www.kimi.com',auth:KingAiProviderAuth.bearer,capabilities:['متن','کدنویسی','فایل و تصویر؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'groq',name:'Groq',summary:'Inference سریع برای مدل‌های پشتیبانی‌شده',apiBase:'https://api.groq.com',modelsPath:'/openai/v1/models',docsUrl:'https://console.groq.com/docs/api-reference#models-list',webUrl:'https://groq.com',auth:KingAiProviderAuth.bearer,capabilities:['متن','کدنویسی','صدا؛ بسته به مدل/API']),
 KingAiOnlineProvider(id:'openrouter',name:'OpenRouter',summary:'دسترسی به مدل‌های متعدد از یک API',apiBase:'https://openrouter.ai',modelsPath:'/api/v1/models',docsUrl:'https://openrouter.ai/docs/api-reference/list-available-models',webUrl:'https://openrouter.ai',auth:KingAiProviderAuth.bearer,capabilities:['متن','کدنویسی','تصویر/صدا؛ بسته به مدل و مسیر']),
 KingAiOnlineProvider(id:'elevenlabs',name:'ElevenLabs',summary:'تولید موسیقی، گفتار و جلوه‌های صوتی',apiBase:'https://api.elevenlabs.io',modelsPath:'/v1/models',docsUrl:'https://elevenlabs.io/docs/api-reference/music/compose',webUrl:'https://elevenlabs.io/app/music',auth:KingAiProviderAuth.elevenlabs,capabilities:['موسیقی','گفتار','جلوه صوتی']),
];
class KingAiProviderProbe {
 const KingAiProviderProbe({required this.ok,required this.statusCode,required this.modelIds,required this.message});
 final bool ok; final int? statusCode; final List<String> modelIds; final String message;
}
class KingAiOnlineProviderService {
 KingAiOnlineProviderService._();
 static final instance=KingAiOnlineProviderService._();
 static const _storage=FlutterSecureStorage(aOptions:AndroidOptions(encryptedSharedPreferences:true));
 static const _prefix='king_ai_provider_key_v1_';
 final http.Client _client=http.Client();
 static KingAiOnlineProvider? provider(String id){for(final p in kingAiOnlineProviders){if(p.id==id)return p;}return null;}
 Future<bool> hasKey(String id) async=>(await _storage.read(key:'$_prefix$id'))?.isNotEmpty==true;
 Future<String?> readStoredApiKey(String id) async {if(provider(id)==null)return null;return _storage.read(key:'$_prefix$id');}
 Future<void> saveKey(String id,String value) async {
  if(provider(id)==null)throw ArgumentError.value(id,'providerId');
  final key=value.trim();
  if(key.length<8||key.length>4096||key.contains(RegExp(r'[\r\n]')))throw const FormatException('کلید API معتبر به نظر نمی‌رسد.');
  await _storage.write(key:'$_prefix$id',value:key);
 }
 Future<void> deleteKey(String id) async {if(provider(id)==null)throw ArgumentError.value(id,'providerId');await _storage.delete(key:'$_prefix$id');}
 Future<KingAiProviderProbe> testConnection(String id) async {
  final p=provider(id);if(p==null)throw ArgumentError.value(id,'providerId');
  final key=await _storage.read(key:'$_prefix$id');
  if(key==null||key.isEmpty)return const KingAiProviderProbe(ok:false,statusCode:null,modelIds:[],message:'ابتدا کلید API را ذخیره کنید.');
  final headers=<String,String>{'Accept':'application/json'};
  switch(p.auth){
   case KingAiProviderAuth.bearer: headers['Authorization']='Bearer $key'; break;
   case KingAiProviderAuth.anthropic: headers['x-api-key']=key;headers['anthropic-version']='2023-06-01';break;
   case KingAiProviderAuth.gemini: headers['x-goog-api-key']=key;break;
   case KingAiProviderAuth.elevenlabs: headers['xi-api-key']=key;break;
  }
  try{
   final r=await _client.get(p.modelsUri,headers:headers).timeout(const Duration(seconds:25));
   if(r.statusCode<200||r.statusCode>=300){
    final message=switch(r.statusCode){401||403=>'کلید یا مجوز حساب پذیرفته نشد (HTTP '+r.statusCode.toString()+').',429=>'سهمیه یا محدودیت درخواست فعال است (HTTP 429).',_=>'سرویس پاسخ خطا داد (HTTP '+r.statusCode.toString()+').'};
    return KingAiProviderProbe(ok:false,statusCode:r.statusCode,modelIds:[],message:message);
   }
   final ids=_extractModelIds(jsonDecode(r.body),id);
   return KingAiProviderProbe(ok:true,statusCode:r.statusCode,modelIds:ids.take(30).toList(growable:false),message:ids.isEmpty?'احراز هویت موفق بود؛ فهرست مدل در پاسخ پیدا نشد.':'اتصال موفق؛ '+ids.length.toString()+' مدل در پاسخ شناسایی شد.');
  } on FormatException {return const KingAiProviderProbe(ok:false,statusCode:null,modelIds:[],message:'پاسخ سرویس JSON معتبر نبود.');}
    on Exception {return const KingAiProviderProbe(ok:false,statusCode:null,modelIds:[],message:'اتصال برقرار نشد؛ اینترنت، آدرس سرویس یا دسترسی شبکه را بررسی کنید.');}
 }
 List<String> _extractModelIds(dynamic data,String providerId){
  final raw=data is List?data:(data is Map?(data['data']??data['models']):null);if(raw is! List)return const [];
  final ids=<String>[];
  for(final item in raw){if(item is Map){final methods=item['supportedGenerationMethods'];if(providerId=='gemini'&&methods is List&&!methods.contains('generateContent'))continue;final id=item['id']??item['name']??item['model_id'];if(id is String&&id.isNotEmpty)ids.add(id.startsWith('models/')?id.substring(7):id);}}
  if(providerId=='openrouter') ids.insert(0,'openrouter/free');
  return ids.toSet().toList(growable:false);
 }
 void close()=>_client.close();
}


extension KingAiOnlineTextGeneration on KingAiOnlineProviderService {
 Future<String> generateText({required String providerId,required String modelId,required String prompt}) async {
  final p=KingAiOnlineProviderService.provider(providerId);
  if(p==null)throw ArgumentError.value(providerId,'providerId');
  KingAiProviderCostPolicy.requireVerifiedFreeModel(providerId,modelId);
  final key=await KingAiOnlineProviderService._storage.read(key:'king_ai_provider_key_v1_'+providerId);
  if(key==null||key.isEmpty)throw StateError('ابتدا کلید API این ارائه‌دهنده را ذخیره کنید.');
  if(prompt.trim().isEmpty)throw const FormatException('متن درخواست خالی است.');
  final headers=<String,String>{'Accept':'application/json','Content-Type':'application/json'};
  switch(p.auth){
   case KingAiProviderAuth.bearer: headers['Authorization']='Bearer '+key;break;
   case KingAiProviderAuth.anthropic: headers['x-api-key']=key;headers['anthropic-version']='2023-06-01';break;
   case KingAiProviderAuth.gemini: headers['x-goog-api-key']=key;break;
   case KingAiProviderAuth.elevenlabs: headers['xi-api-key']=key;break;
  }
  late Uri uri;
  late Map<String,dynamic> body;
  if(providerId=='gemini'){
   final model=modelId.startsWith('models/')?modelId.substring(7):modelId;
   uri=Uri.parse(p.apiBase+'/v1beta/models/'+Uri.encodeComponent(model)+':generateContent');
   body={'contents':[{'parts':[{'text':prompt}]}],'generationConfig':{'maxOutputTokens':1024}};
  }else if(providerId=='anthropic'){
   uri=Uri.parse(p.apiBase+'/v1/messages');
   body={'model':modelId,'max_tokens':1024,'messages':[{'role':'user','content':prompt}]};
  }else{
   final path=switch(providerId){
    'openai'=>'/v1/chat/completions',
    'deepseek'=>'/chat/completions',
    'xai'=>'/v1/chat/completions',
    'moonshot'=>'/v1/chat/completions',
    'groq'=>'/openai/v1/chat/completions',
    'openrouter'=>'/api/v1/chat/completions',
    _=>throw UnsupportedError('برای این ارائه‌دهنده adapter تولید متن تعریف نشده است.'),
   };
   uri=Uri.parse(p.apiBase+path);
   body={'model':modelId,'messages':[{'role':'user','content':prompt}],'max_tokens':1024};
  }
  if(providerId=='openrouter'&&modelId=='openrouter/free'){
   await KingAiProviderCostPolicy.reserveOpenRouterFreeRequest();
  }
  final response=await KingAiOnlineProviderService.instance._client.post(uri,headers:headers,body:jsonEncode(body)).timeout(const Duration(seconds:90));
  if(response.statusCode<200||response.statusCode>=300){
   if(response.statusCode==402||response.statusCode==429)throw StateError('حساب ارائه‌دهنده درخواست را به‌دلیل اعتبار یا سهمیه نپذیرفت (HTTP '+response.statusCode.toString()+').');
   if(response.statusCode==401||response.statusCode==403)throw StateError('کلید یا مجوز دسترسی به مدل پذیرفته نشد (HTTP '+response.statusCode.toString()+').');
   throw StateError('درخواست مدل ناموفق بود (HTTP '+response.statusCode.toString()+').');
  }
  final decoded=jsonDecode(response.body);
  final text=_extractGeneratedText(providerId,decoded);
  if(text.trim().isEmpty)throw StateError('پاسخ مدل شامل متن قابل‌نمایش نبود.');
  return text;
 }
 String _extractGeneratedText(String providerId,dynamic data){
  if(data is! Map)return '';
  if(providerId=='anthropic'){
   final blocks=data['content'];
   if(blocks is List)return blocks.whereType<Map>().where((x)=>x['type']=='text').map((x)=>(x['text']??'').toString()).join('\n');
  }
  if(providerId=='gemini'){
   final candidates=data['candidates'];
   if(candidates is List&&candidates.isNotEmpty&&candidates.first is Map){
    final content=(candidates.first as Map)['content'];
    if(content is Map&&content['parts'] is List)return (content['parts'] as List).whereType<Map>().map((x)=>(x['text']??'').toString()).where((x)=>x.isNotEmpty).join('\n');
   }
  }
  final choices=data['choices'];
  if(choices is List&&choices.isNotEmpty&&choices.first is Map){
   final message=(choices.first as Map)['message'];
   if(message is Map){
    final content=message['content'];
    if(content is String)return content;
    if(content is List)return content.whereType<Map>().map((x)=>(x['text']??'').toString()).where((x)=>x.isNotEmpty).join('\n');
   }
  }
  return '';
 }
}


extension KingAiOnlineMediaGeneration on KingAiOnlineProviderService {
 Future<String> _providerKey(String providerId) async {
  final key=await KingAiOnlineProviderService._storage.read(key:'king_ai_provider_key_v1_'+providerId);
  if(key==null||key.isEmpty)throw StateError('ابتدا کلید API این ارائه‌دهنده را ذخیره کنید.');
  return key;
 }

 Future<KingAiManagedFile> generateXaiImage({required String prompt, String modelId='grok-imagine-image-2.0'}) async {
  KingAiProviderCostPolicy.requireVerifiedFreeModel('xai',modelId);
  final key=await _providerKey('xai');
  if(prompt.trim().isEmpty)throw const FormatException('متن درخواست تصویر خالی است.');
  final uri=Uri.parse('https://api.x.ai/v1/images/generations');
  final request=http.Request('POST',uri)
   ..headers.addAll({'Authorization':'Bearer '+key,'Content-Type':'application/json','Accept':'application/json'})
   ..body=jsonEncode({'model':modelId,'prompt':prompt,'response_format':'b64_json'});
  final response=await KingAiOnlineProviderService.instance._client.send(request).timeout(const Duration(minutes:2));
  if(response.statusCode<200||response.statusCode>=300)throw StateError('تولید تصویر Grok ناموفق بود (HTTP '+response.statusCode.toString()+').');
  final decoded=jsonDecode(await response.stream.bytesToString());
  if(decoded is! Map||decoded['data'] is! List||(decoded['data'] as List).isEmpty)throw StateError('پاسخ تصویر ساختار مورد انتظار را نداشت.');
  final first=(decoded['data'] as List).first;
  if(first is! Map)throw StateError('داده تصویر نامعتبر است.');
  final encoded=first['b64_json'];
  if(encoded is String&&encoded.isNotEmpty){
   return KingAiFileVault.instance.saveGeneratedBytes(fileName:'king-ai-grok-image.jpg',bytes:base64Decode(encoded),mimeType:'image/jpeg');
  }
  final url=first['url'];
  if(url is String)return _downloadGenerated(url,'king-ai-grok-image.jpg','image/jpeg');
  throw StateError('خروجی تصویر فاقد داده یا نشانی دانلود بود.');
 }

 Future<KingAiManagedFile> generateXaiVideo({required String prompt,String modelId='grok-imagine-video-1.5',int durationSeconds=8,String aspectRatio='16:9',String resolution='720p'}) async {
  KingAiProviderCostPolicy.requireVerifiedFreeModel('xai',modelId);
  final key=await _providerKey('xai');
  if(prompt.trim().isEmpty)throw const FormatException('متن درخواست ویدئو خالی است.');
  if(durationSeconds<1||durationSeconds>15)throw RangeError.range(durationSeconds,1,15,'durationSeconds');
  final start=http.Request('POST',Uri.parse('https://api.x.ai/v1/videos/generations'))
   ..headers.addAll({'Authorization':'Bearer '+key,'Content-Type':'application/json','Accept':'application/json'})
   ..body=jsonEncode({'model':modelId,'prompt':prompt,'duration':durationSeconds,'aspect_ratio':aspectRatio,'resolution':resolution});
  final started=await KingAiOnlineProviderService.instance._client.send(start).timeout(const Duration(minutes:2));
  if(started.statusCode<200||started.statusCode>=300)throw StateError('شروع ساخت ویدئو ناموفق بود (HTTP '+started.statusCode.toString()+').');
  final startData=jsonDecode(await started.stream.bytesToString());
  if(startData is! Map||startData['request_id'] is! String)throw StateError('پاسخ شروع ویدئو شناسه درخواست نداشت.');
  final requestId=startData['request_id'] as String;
  for(var attempt=0;attempt<96;attempt++){
   await Future<void>.delayed(const Duration(seconds:5));
   final poll=await KingAiOnlineProviderService.instance._client.get(
    Uri.parse('https://api.x.ai/v1/videos/'+Uri.encodeComponent(requestId)),
    headers:{'Authorization':'Bearer '+key,'Accept':'application/json'},
   ).timeout(const Duration(seconds:30));
   if(poll.statusCode<200||poll.statusCode>=300)throw StateError('بررسی وضعیت ویدئو ناموفق بود (HTTP '+poll.statusCode.toString()+').');
   final data=jsonDecode(poll.body);
   if(data is! Map)throw StateError('پاسخ وضعیت ویدئو نامعتبر است.');
   final status=data['status'];
   if(status=='failed')throw StateError('ساخت ویدئو توسط سرویس ناموفق اعلام شد.');
   if(status=='done'){
    final video=data['video'];
    if(video is! Map||video['url'] is! String)throw StateError('ویدئوی تکمیل‌شده نشانی دانلود ندارد.');
    return _downloadGenerated(video['url'] as String,'king-ai-grok-video.mp4','video/mp4');
   }
  }
  throw TimeoutException('ساخت ویدئو پس از ۸ دقیقه هنوز تکمیل نشده است؛ شناسه درخواست: '+requestId);
 }

 Future<KingAiManagedFile> generateElevenLabsMusic({required String prompt,int musicLengthMs=180000,String modelId='music_v2_5',bool instrumental=false}) async {
  KingAiProviderCostPolicy.requireVerifiedFreeModel('elevenlabs',modelId);
  final key=await _providerKey('elevenlabs');
  if(prompt.trim().isEmpty||prompt.length>4100)throw const FormatException('توضیح موسیقی خالی یا بیش از ۴۱۰۰ نویسه است.');
  if(musicLengthMs<3000||musicLengthMs>600000)throw RangeError.range(musicLengthMs,3000,600000,'musicLengthMs');
  final uri=Uri.https('api.elevenlabs.io','/v1/music',{'output_format':'mp3_48000_192'});
  final request=http.Request('POST',uri)
   ..headers.addAll({'xi-api-key':key,'Content-Type':'application/json','Accept':'audio/mpeg'})
   ..body=jsonEncode({'prompt':prompt,'model_id':modelId,'music_length_ms':musicLengthMs,'force_instrumental':instrumental});
  final response=await KingAiOnlineProviderService.instance._client.send(request).timeout(const Duration(minutes:3));
  if(response.statusCode<200||response.statusCode>=300)throw StateError('تولید موسیقی ناموفق بود (HTTP '+response.statusCode.toString()+').');
  return KingAiFileVault.instance.saveGeneratedStream(fileName:'king-ai-elevenlabs-music.mp3',stream:response.stream,mimeType:'audio/mpeg');
 }

 Future<KingAiManagedFile> _downloadGenerated(String rawUrl,String fileName,String mimeType) async {
  final uri=Uri.tryParse(rawUrl);
  if(uri==null||uri.scheme!='https'||uri.host.isEmpty)throw StateError('نشانی خروجی امن HTTPS نیست.');
  final request=http.Request('GET',uri);
  final response=await KingAiOnlineProviderService.instance._client.send(request).timeout(const Duration(minutes:3));
  if(response.statusCode<200||response.statusCode>=300)throw StateError('دانلود خروجی تولیدشده ناموفق بود (HTTP '+response.statusCode.toString()+').');
  return KingAiFileVault.instance.saveGeneratedStream(fileName:fileName,stream:response.stream,mimeType:mimeType);
 }
}
