import 'dart:async';
import 'dart:convert';
import 'package:http/http.dart' as http;
import 'king_ai_file_vault.dart';
import 'king_ai_online_providers.dart';
import 'king_ai_provider_cost_policy.dart';

class KingAiDeepSeekFilePlan {
 const KingAiDeepSeekFilePlan({required this.purpose,required this.maxBytes,required this.usesOcr});
 final String purpose;
 final int maxBytes;
 final bool usesOcr;
}

class KingAiFileAiService {
 KingAiFileAiService._();
 static final instance=KingAiFileAiService._();
 final http.Client _client=http.Client();
 static const _mib=1024*1024;
 static KingAiDeepSeekFilePlan? deepSeekPlanForName(String name){
  final ext=name.toLowerCase().split('.').last;
  const images={'jpg','jpeg','png','gif','webp'};
  const richImages={'bmp','tif','tiff'};
  const documents={'pdf','doc','docx','ppt','pptx'};
  const tabular={'xls','xlsx','epub','mobi'};
  const text={'txt','md','csv','json','xml','yaml','yml','dart','kt','kts','java','py','js','jsx','ts','tsx','rs','go','c','h','cpp','hpp','cs','swift','rb','php','sh','html','css','sql','log','ini','toml'};
  if(images.contains(ext))return const KingAiDeepSeekFilePlan(purpose:'user_data',maxBytes:64*_mib,usesOcr:false);
  if(richImages.contains(ext)||documents.contains(ext))return const KingAiDeepSeekFilePlan(purpose:'rich_layout_recognition',maxBytes:100*_mib,usesOcr:true);
  if(tabular.contains(ext)||text.contains(ext))return const KingAiDeepSeekFilePlan(purpose:'user_data',maxBytes:32*_mib,usesOcr:false);
  return null;
 }
 static bool supportsDeepSeek(KingAiManagedFile file)=>deepSeekPlanForName(file.name)!=null;
 static bool supportsGemini(KingAiManagedFile file){
  final mime=file.mimeType.toLowerCase();
  if(mime.startsWith('image/')||mime.startsWith('audio/')||mime.startsWith('video/')||mime.startsWith('text/'))return true;
  return mime=='application/pdf'||mime=='application/json';
 }

 Future<String> analyzeWithDeepSeek({required KingAiManagedFile file,required String prompt}) async {
  KingAiProviderCostPolicy.requireProviderHasVerifiedFreeModel('deepseek');
  final plan=deepSeekPlanForName(file.name);
  if(plan==null)throw UnsupportedError('این قالب در فهرست رسمی فایل‌های DeepSeek نیست؛ نسخه اصلی حفظ شده است.');
  if(file.sizeBytes>plan.maxBytes)throw StateError('اندازه فایل از حد رسمی DeepSeek برای این نوع فایل بیشتر است.');
  final key=await KingAiOnlineProviderService.instance.readStoredApiKey('deepseek');
  if(key==null||key.isEmpty)throw StateError('ابتدا کلید DeepSeek را در بخش هوش‌های اینترنتی ذخیره کنید.');
  final upload=http.MultipartRequest('POST',Uri.parse('https://api.deepseek.com/files'));
  upload.headers['Authorization']='Bearer '+key;
  // DeepSeek requires purpose to precede file in multipart form data.
  upload.fields['purpose']=plan.purpose;
  upload.fields['expires_after[anchor]']='created_at';
  upload.fields['expires_after[seconds]']='86400';
  upload.files.add(await http.MultipartFile.fromPath('file',file.path,filename:file.name));
  final uploaded=await _client.send(upload).timeout(const Duration(minutes:4));
  final uploadBody=await uploaded.stream.bytesToString();
  if(uploaded.statusCode<200||uploaded.statusCode>=300)throw StateError('بارگذاری فایل در DeepSeek ناموفق بود (HTTP '+uploaded.statusCode.toString()+').');
  final uploadData=jsonDecode(uploadBody);
  if(uploadData is! Map||uploadData['id'] is! String)throw StateError('پاسخ بارگذاری DeepSeek شناسه فایل نداشت.');
  final fileId=uploadData['id'] as String;
  try{
   final response=await _client.post(
    Uri.parse('https://api.deepseek.com/chat/completions'),
    headers:{'Authorization':'Bearer '+key,'Content-Type':'application/json','Accept':'application/json'},
    body:jsonEncode({'model':'deepseek-flash','messages':[{'role':'user','content':[{'type':'file','file_id':fileId},{'type':'text','text':prompt}]}],'max_tokens':2048}),
   ).timeout(const Duration(minutes:3));
   if(response.statusCode<200||response.statusCode>=300)throw StateError('تحلیل فایل توسط DeepSeek ناموفق بود (HTTP '+response.statusCode.toString()+').');
   return _openAiStyleText(jsonDecode(response.body));
  }finally{
   try{await _client.delete(Uri.parse('https://api.deepseek.com/files/'+Uri.encodeComponent(fileId)),headers:{'Authorization':'Bearer '+key}).timeout(const Duration(seconds:20));}catch(_){}
  }
 }

 Future<String> analyzeWithGemini({required KingAiManagedFile file,required String prompt}) async {
  KingAiProviderCostPolicy.requireProviderHasVerifiedFreeModel('gemini');
  if(!supportsGemini(file))throw UnsupportedError('قالب یا MIME این فایل در مسیر فعلی Gemini پشتیبانی نشده است.');
  final key=await KingAiOnlineProviderService.instance.readStoredApiKey('gemini');
  if(key==null||key.isEmpty)throw StateError('ابتدا کلید Gemini را در بخش هوش‌های اینترنتی ذخیره کنید.');
  if(file.sizeBytes>2*1024*1024*1024)throw StateError('اندازه فایل از سقف ۲ گیگابایتی Files API بیشتر است.');
  if(file.mimeType.toLowerCase()=='application/pdf'&&file.sizeBytes>50*_mib)throw StateError('سقف رسمی PDF در Gemini Files API برابر ۵۰ مگابایت است.');
  final start=http.Request('POST',Uri.parse('https://generativelanguage.googleapis.com/upload/v1beta/files'))
   ..headers.addAll({
    'x-goog-api-key':key,
    'X-Goog-Upload-Protocol':'resumable',
    'X-Goog-Upload-Command':'start',
    'X-Goog-Upload-Header-Content-Length':file.sizeBytes.toString(),
    'X-Goog-Upload-Header-Content-Type':file.mimeType,
    'Content-Type':'application/json',
   })
   ..body=jsonEncode({'file':{'display_name':file.name}});
  final startResponse=await _client.send(start).timeout(const Duration(minutes:1));
  if(startResponse.statusCode<200||startResponse.statusCode>=300)throw StateError('شروع بارگذاری Gemini ناموفق بود (HTTP '+startResponse.statusCode.toString()+').');
  await startResponse.stream.drain();
  final uploadUrl=startResponse.headers['x-goog-upload-url'];
  if(uploadUrl==null||!uploadUrl.startsWith('https://'))throw StateError('نشانی موقت بارگذاری Gemini معتبر نبود.');
  final upload=http.StreamedRequest('POST',Uri.parse(uploadUrl));
  upload.headers.addAll({
   'Content-Length':file.sizeBytes.toString(),
   'X-Goog-Upload-Offset':'0',
   'X-Goog-Upload-Command':'upload, finalize',
   'Content-Type':file.mimeType,
  });
  final uploadFuture=_client.send(upload).timeout(const Duration(minutes:8));
  await upload.sink.addStream(file.file.openRead());
  await upload.sink.close();
  final uploadResponse=await uploadFuture;
  final uploadBody=await uploadResponse.stream.bytesToString();
  if(uploadResponse.statusCode<200||uploadResponse.statusCode>=300)throw StateError('بارگذاری فایل در Gemini ناموفق بود (HTTP '+uploadResponse.statusCode.toString()+').');
  final decoded=jsonDecode(uploadBody);
  if(decoded is! Map||decoded['file'] is! Map)throw StateError('پاسخ بارگذاری Gemini ساختار فایل نداشت.');
  final metadata=decoded['file'] as Map;
  final fileName=metadata['name'];
  final fileUri=metadata['uri'];
  if(fileName is! String||fileUri is! String)throw StateError('شناسه یا URI فایل Gemini موجود نیست.');
  try{
   var state=(metadata['state']??'').toString();
   for(var i=0;i<90&&state=='PROCESSING';i++){
    await Future<void>.delayed(const Duration(seconds:2));
    final status=await _client.get(Uri.parse('https://generativelanguage.googleapis.com/v1beta/'+fileName),headers:{'x-goog-api-key':key}).timeout(const Duration(seconds:25));
    if(status.statusCode<200||status.statusCode>=300)throw StateError('بررسی وضعیت فایل Gemini ناموفق بود (HTTP '+status.statusCode.toString()+').');
    final statusData=jsonDecode(status.body);
    if(statusData is Map)state=(statusData['state']??'').toString();
   }
   if(state=='FAILED')throw StateError('Gemini نتوانست فایل را پردازش کند.');
   if(state=='PROCESSING')throw TimeoutException('پردازش فایل در Gemini بیش از سه دقیقه طول کشید.');
   final probe=await KingAiOnlineProviderService.instance.testConnection('gemini');
   if(!probe.ok||probe.modelIds.isEmpty)throw StateError('فهرست مدل‌های Gemini در دسترس نیست؛ اتصال کلید را دوباره بررسی کنید.');
   final model=probe.modelIds.first;
   final response=await _client.post(
    Uri.parse('https://generativelanguage.googleapis.com/v1beta/models/'+Uri.encodeComponent(model)+':generateContent'),
    headers:{'x-goog-api-key':key,'Content-Type':'application/json','Accept':'application/json'},
    body:jsonEncode({'contents':[{'parts':[{'text':prompt},{'file_data':{'mime_type':file.mimeType,'file_uri':fileUri}}]}],'generationConfig':{'maxOutputTokens':2048}}),
   ).timeout(const Duration(minutes:4));
   if(response.statusCode<200||response.statusCode>=300)throw StateError('تحلیل فایل توسط Gemini ناموفق بود (HTTP '+response.statusCode.toString()+').');
   return _geminiText(jsonDecode(response.body));
  }finally{
   try{await _client.delete(Uri.parse('https://generativelanguage.googleapis.com/v1beta/'+fileName),headers:{'x-goog-api-key':key}).timeout(const Duration(seconds:20));}catch(_){}
  }
 }

 String _openAiStyleText(dynamic data){
  if(data is! Map)return '';
  final choices=data['choices'];
  if(choices is List&&choices.isNotEmpty&&choices.first is Map){
   final message=(choices.first as Map)['message'];
   if(message is Map&&message['content'] is String)return message['content'] as String;
  }
  throw StateError('پاسخ DeepSeek متن قابل‌نمایش نداشت.');
 }
 String _geminiText(dynamic data){
  if(data is Map&&data['candidates'] is List){
   final candidates=data['candidates'] as List;
   if(candidates.isNotEmpty&&candidates.first is Map){
    final content=(candidates.first as Map)['content'];
    if(content is Map&&content['parts'] is List){
     return (content['parts'] as List).whereType<Map>().map((p)=>(p['text']??'').toString()).where((t)=>t.isNotEmpty).join('\n');
    }
   }
  }
  throw StateError('پاسخ Gemini متن قابل‌نمایش نداشت.');
 }
 void close()=>_client.close();
}
