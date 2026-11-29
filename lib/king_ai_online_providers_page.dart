import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';
import 'king_ai_online_providers.dart';
import 'king_ai_file_vault.dart';
import 'king_ai_provider_cost_policy.dart';
class KingAiOnlineProvidersPage extends StatefulWidget {
 const KingAiOnlineProvidersPage({super.key});
 @override State<KingAiOnlineProvidersPage> createState()=>_KingAiOnlineProvidersPageState();
}
class _KingAiOnlineProvidersPageState extends State<KingAiOnlineProvidersPage>{
 final Map<String,TextEditingController> _controllers={},_prompts={};
 final Map<String,bool> _hasKeys={},_busy={};
 final Map<String,String> _status={};
 final Map<String,List<String>> _models={};
 final Map<String,String> _selectedModel={},_replies={};
 final Map<String,KingAiManagedFile> _mediaFiles={};
 @override void initState(){super.initState();for(final p in kingAiOnlineProviders){_controllers[p.id]=TextEditingController();_prompts[p.id]=TextEditingController();_loadKeyState(p.id);}}
 Future<void> _loadKeyState(String id) async {final exists=await KingAiOnlineProviderService.instance.hasKey(id);if(mounted)setState(()=>_hasKeys[id]=exists);}
 @override void dispose(){for(final c in _controllers.values){c.dispose();}for(final c in _prompts.values){c.dispose();}super.dispose();}
 Future<void> _open(String url) async {await launchUrl(Uri.parse(url),mode:LaunchMode.externalApplication);}
 Future<void> _saveAndTest(KingAiOnlineProvider p) async {
  final value=_controllers[p.id]?.text??'';
  if(value.trim().isEmpty){setState(()=>_status[p.id]='کلید API را وارد کنید.');return;}
  setState(()=>_busy[p.id]=true);
  try{
   await KingAiOnlineProviderService.instance.saveKey(p.id,value);
   if(mounted)setState(()=>_hasKeys[p.id]=true);
   final r=await KingAiOnlineProviderService.instance.testConnection(p.id);
   if(mounted)setState((){_status[p.id]=r.message;_models[p.id]=r.modelIds;if(r.modelIds.isNotEmpty)_selectedModel[p.id]??=r.modelIds.first;});
  }catch(e){if(mounted)setState(()=>_status[p.id]='ذخیره یا آزمایش انجام نشد: '+e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }
 Future<void> _test(KingAiOnlineProvider p) async {
  setState(()=>_busy[p.id]=true);
  try{final r=await KingAiOnlineProviderService.instance.testConnection(p.id);if(mounted)setState((){_status[p.id]=r.message;_models[p.id]=r.modelIds;if(r.modelIds.isNotEmpty&& !_models[p.id]!.contains(_selectedModel[p.id]))_selectedModel[p.id]=r.modelIds.first;});}
  catch(e){if(mounted)setState(()=>_status[p.id]='آزمایش انجام نشد: '+e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }

 Future<void> _send(KingAiOnlineProvider p) async {
  final model=_selectedModel[p.id];
  final prompt=_prompts[p.id]?.text??'';
  if(model==null){setState(()=>_status[p.id]='ابتدا اتصال را آزمایش کنید تا مدل‌های حساب دریافت شوند.');return;}
  if(prompt.trim().isEmpty){setState(()=>_status[p.id]='متن درخواست را وارد کنید.');return;}
  setState(()=>_busy[p.id]=true);
  try{
   final reply=await KingAiOnlineProviderService.instance.generateText(providerId:p.id,modelId:model,prompt:prompt);
   if(mounted)setState(()=>_replies[p.id]=reply);
  }catch(e){if(mounted)setState(()=>_status[p.id]=e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }


 Future<void> _makeImage(KingAiOnlineProvider p) async {
  setState(()=>_busy[p.id]=true);
  try{final f=await KingAiOnlineProviderService.instance.generateXaiImage(prompt:_prompts[p.id]?.text??'');if(mounted)setState(()=>_mediaFiles[p.id]=f);}
  catch(e){if(mounted)setState(()=>_status[p.id]=e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }
 Future<void> _makeVideo(KingAiOnlineProvider p) async {
  setState(()=>_busy[p.id]=true);
  try{final f=await KingAiOnlineProviderService.instance.generateXaiVideo(prompt:_prompts[p.id]?.text??'');if(mounted)setState(()=>_mediaFiles[p.id]=f);}
  catch(e){if(mounted)setState(()=>_status[p.id]=e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }
 Future<void> _makeMusic(KingAiOnlineProvider p) async {
  setState(()=>_busy[p.id]=true);
  try{final f=await KingAiOnlineProviderService.instance.generateElevenLabsMusic(prompt:_prompts[p.id]?.text??'');if(mounted)setState(()=>_mediaFiles[p.id]=f);}
  catch(e){if(mounted)setState(()=>_status[p.id]=e.toString());}
  finally{if(mounted)setState(()=>_busy[p.id]=false);}
 }
 Future<void> _exportMedia(String providerId,KingAiManagedFile file) async {
  try{final r=await KingAiFileVault.instance.exportFile(file);if(mounted)setState(()=>_status[providerId]='فایل آماده تحویل است: '+r.status.name);}
  catch(e){if(mounted)setState(()=>_status[providerId]='تحویل فایل انجام نشد: '+e.toString());}
 }

 Future<void> _remove(KingAiOnlineProvider p) async {
  await KingAiOnlineProviderService.instance.deleteKey(p.id);
  if(mounted)setState((){_hasKeys[p.id]=false;_status.remove(p.id);_models.remove(p.id);_controllers[p.id]?.clear();});
 }
 @override Widget build(BuildContext context)=>Directionality(textDirection:TextDirection.rtl,child:Scaffold(
  appBar:AppBar(title:const Text('هوش‌های مصنوعی اینترنتی')),
  body:ListView(padding:const EdgeInsets.all(12),children:[
   Card(child:Padding(padding:const EdgeInsets.all(14),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
    const Text('اتصال مستقیم به ارائه‌دهندگان',style:TextStyle(fontWeight:FontWeight.bold)),
    const SizedBox(height:8),
    const Text('کلیدها در حافظه امن اندروید ذخیره می‌شوند و برای آزمایش، اتصال HTTPS واقعی جهت دریافت فهرست مدل‌ها انجام می‌شود. کلیدها به KING VPN، GitHub یا گزارش خطا ارسال نمی‌شوند.'),
    const SizedBox(height:8),
    const Text('کلید API به‌تنهایی مجوز هزینه‌کرد نیست. تولید متن/رسانه و ارسال فایل فقط برای مدل‌هایی فعال می‌شود که سهمیه رایگانِ دائمی و قیمت صفر آن‌ها از منبع رسمی تأیید شده باشد. مدل‌های تأییدنشده پیش از ارسال درخواست مسدود می‌شوند.'),
    const SizedBox(height:8),
    Text('در حال حاضر فقط مسیر openrouter/free به‌عنوان مسیر رایگانِ تأییدشده برای تولید متن فعال است. سایر مدل‌ها، تولید تصویر/ویدئو/موسیقی و ارسال ابری فایل تا تأیید رایگان‌بودن دقیق غیرفعال‌اند. نسخه وب رسمی هر سرویس جداگانه قابل بازکردن است.',style:Theme.of(context).textTheme.bodySmall),
   ]))),
   for(final p in kingAiOnlineProviders) Card(child:Padding(padding:const EdgeInsets.all(12),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
    Row(children:[Expanded(child:Text(p.name,style:const TextStyle(fontWeight:FontWeight.bold,fontSize:16))),if(_hasKeys[p.id]==true)const Chip(label:Text('کلید ذخیره است'))]),
    Text(p.summary),
    const SizedBox(height:6),
    Text('قابلیت‌ها: '+p.capabilities.join('، '),style:Theme.of(context).textTheme.bodySmall),
    const SizedBox(height:8),
    TextField(controller:_controllers[p.id],obscureText:true,autocorrect:false,enableSuggestions:false,decoration:InputDecoration(labelText:'کلید API '+p.name,hintText:_hasKeys[p.id]==true?'برای جایگزینی، کلید جدید وارد کنید':'کلید را از وب‌سایت رسمی دریافت کنید')),
    const SizedBox(height:8),
    Wrap(spacing:6,runSpacing:4,children:[
     FilledButton.tonal(onPressed:_busy[p.id]==true?null:()=>_saveAndTest(p),child:Text(_busy[p.id]==true?'در حال بررسی...':'ذخیره امن و آزمایش API')),
     if(_hasKeys[p.id]==true)OutlinedButton(onPressed:_busy[p.id]==true?null:()=>_test(p),child:const Text('آزمایش دوباره')),
     if(_hasKeys[p.id]==true)TextButton(onPressed:_busy[p.id]==true?null:()=>_remove(p),child:const Text('حذف کلید')),
     TextButton(onPressed:()=>_open(p.docsUrl),child:const Text('راهنمای رسمی API')),
     TextButton(onPressed:()=>_open(p.webUrl),child:const Text('نسخه وب بدون کلید API')),
    ]),

    if(_hasKeys[p.id]==true)...[
     const SizedBox(height:8),
     TextField(controller:_prompts[p.id],minLines:2,maxLines:5,decoration:const InputDecoration(labelText:'درخواست متن، کد یا شرح محتوای رسانه‌ای',border:OutlineInputBorder())),
    ],
    if(_hasKeys[p.id]==true&&(p.id=='xai'||p.id=='elevenlabs'))...[
     const SizedBox(height:8),
     const SizedBox(height:6),
     if(p.id=='xai')Wrap(spacing:6,children:[
      FilledButton.tonal(onPressed:_busy[p.id]==true||_hasKeys[p.id]!=true||!KingAiProviderCostPolicy.isModelVerifiedFree('xai','grok-imagine-image-2.0')?null:()=>_makeImage(p),child:const Text('ساخت تصویر با Grok')),
      FilledButton.tonal(onPressed:_busy[p.id]==true||_hasKeys[p.id]!=true||!KingAiProviderCostPolicy.isModelVerifiedFree('xai','grok-imagine-video-1.5')?null:()=>_makeVideo(p),child:const Text('ساخت کلیپ با Grok')),
     ]),
     if(p.id=='elevenlabs')FilledButton.tonal(onPressed:_busy[p.id]==true||_hasKeys[p.id]!=true||!KingAiProviderCostPolicy.isModelVerifiedFree('elevenlabs','music_v2_5')?null:()=>_makeMusic(p),child:const Text('ساخت موسیقی با ElevenLabs')),
     if(_mediaFiles[p.id]!=null)...[
      const SizedBox(height:8),
      Text('خروجی ذخیره‌شده: '+_mediaFiles[p.id]!.name,style:const TextStyle(fontWeight:FontWeight.bold)),
      Text((_mediaFiles[p.id]!.sizeBytes/1048576).toStringAsFixed(2)+' MB'),
      OutlinedButton.icon(onPressed:()=>_exportMedia(p.id,_mediaFiles[p.id]!),icon:const Icon(Icons.download),label:const Text('دریافت فایل تولیدشده')),
     ],
    ],
    if(p.id!='elevenlabs'&&(_models[p.id]??const []).isNotEmpty)...[
     DropdownButtonFormField<String>(
      value:_selectedModel[p.id],isExpanded:true,
      decoration:const InputDecoration(labelText:'مدل برای آزمایش متن'),
      items:_models[p.id]!.map((m)=>DropdownMenuItem<String>(value:m,child:Text(m,overflow:TextOverflow.ellipsis))).toList(),
      onChanged:(v)=>setState(()=>_selectedModel[p.id]=v??_models[p.id]!.first),
     ),
     const SizedBox(height:8),
     FilledButton.icon(onPressed:_busy[p.id]==true||!KingAiProviderCostPolicy.isModelVerifiedFree(p.id,_selectedModel[p.id]??'')?null:()=>_send(p),icon:const Icon(Icons.send),label:const Text('ارسال درخواست به مدل')),
    ],
    if(_replies[p.id]!=null)...[
     const SizedBox(height:8),
     const Text('پاسخ مدل',style:TextStyle(fontWeight:FontWeight.bold)),
     SelectableText(_replies[p.id]!),
    ],
    if(_status[p.id]!=null)...[const SizedBox(height:6),Text(_status[p.id]!,style:Theme.of(context).textTheme.bodySmall)],
    if((_models[p.id]??const []).isNotEmpty)...[const SizedBox(height:6),Text('مدل‌های برگشتی از API ('+_models[p.id]!.length.toString()+')',style:const TextStyle(fontWeight:FontWeight.w600)),Text(_models[p.id]!.join(' · '),style:Theme.of(context).textTheme.bodySmall)],
   ]))),
  ]),
 ));
}
