import 'dart:convert';
import 'package:flutter/material.dart';
import 'king_ai_file_vault.dart';
import 'king_ai_office_document_reader.dart';
import 'king_ai_file_ai_service.dart';
import 'king_ai_provider_cost_policy.dart';
import 'king_ai_local_file_analysis.dart';

class KingAiFileCenterPage extends StatefulWidget {
  const KingAiFileCenterPage({super.key});
  @override
  State<KingAiFileCenterPage> createState()=>_KingAiFileCenterPageState();
}
class _KingAiFileCenterPageState extends State<KingAiFileCenterPage> {
  List<KingAiManagedFile> files=const [];
  bool busy=false;
  String status='انتخاب فایل بدون محدودیت پسوند؛ فایل اصلی در فضای خصوصی برنامه حفظ می‌شود.';
  @override
  void initState(){super.initState();refresh();}
  Future<void> refresh() async {final f=await KingAiFileVault.instance.listFiles();if(mounted)setState(()=>files=f);}
  Future<void> pick() async {
    if(busy)return;setState(()=>busy=true);
    try {
      final added=await KingAiFileVault.instance.pickAndImport();
      await refresh();
      final failures=KingAiFileVault.instance.lastImportFailures;
      final listingFailures=KingAiFileVault.instance.lastListingFailures;
      if(mounted)setState(()=>status=added.isEmpty && failures.isEmpty && listingFailures.isEmpty
        ? 'انتخاب لغو شد.'
        : '${added.length} فایل دریافت شد؛ ${failures.length} خطای دریافت و '
          + '${listingFailures.length} خطای فهرست‌خوانی. '
          + (failures+listingFailures).take(5).join(' | '));
    } catch(e){if(mounted)setState(()=>status='دریافت فایل کامل نشد: '+e.toString());}
    finally{if(mounted)setState(()=>busy=false);}
  }
  Future<void> read(KingAiManagedFile f) async {
    try {final s=await KingAiFileVault.instance.readTextFile(f);if(!mounted)return;await showDialog<void>(context:context,builder:(c)=>AlertDialog(title:Text(f.name),content:SizedBox(width:double.maxFinite,child:SingleChildScrollView(child:SelectableText(s))),actions:[TextButton(onPressed:()=>Navigator.pop(c),child:const Text('بستن'))]));}
    catch(e){if(mounted)setState(()=>status='این قالب به reader تخصصی یا API فایل نیاز دارد: '+e.toString());}
  }
  Future<void> _showReaderPreview({
    required String title,
    required String format,
    required String content,
    required List<String> warnings,
  }) async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: double.maxFinite,
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxHeight: MediaQuery.of(dialogContext).size.height * 0.68,
            ),
            child: SingleChildScrollView(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('قالب: $format',
                      style: const TextStyle(fontWeight: FontWeight.bold)),
                  if (warnings.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    const Text('ملاحظات پردازش',
                        style: TextStyle(fontWeight: FontWeight.bold)),
                    for (final warning in warnings)
                      Padding(
                        padding: const EdgeInsets.only(top: 4),
                        child: Text('• $warning'),
                      ),
                  ],
                  const SizedBox(height: 12),
                  if (content.isEmpty)
                    const Text('متن قابل‌استخراجی در این فایل پیدا نشد.')
                  else
                    SelectableText(content),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('بستن'),
          ),
        ],
      ),
    );
  }

  Future<void> readDocument(KingAiManagedFile file) async {
    if (busy) return;
    setState(() => busy = true);
    try {
      if (file.name.toLowerCase().endsWith('.pdf')) {
        final document = await KingAiFileVault.instance.readPdfFile(file);
        final metadata = <String>[
          'صفحه‌ها: ${document.pageCount}',
          if (document.title != null && document.title!.isNotEmpty)
            'عنوان: ${document.title}',
          if (document.author != null && document.author!.isNotEmpty)
            'نویسنده: ${document.author}',
        ].join('\n');
        await _showReaderPreview(
          title: file.name,
          format: 'PDF',
          content: metadata.isEmpty
              ? document.text
              : '$metadata\n\n${document.text}',
          warnings: document.warnings,
        );
      } else {
        final document =
            await KingAiFileVault.instance.readOfficeDocumentFile(file);
        final content = document.sections
            .map((section) => '[${section.path}]\n${section.text}')
            .join('\n\n');
        await _showReaderPreview(
          title: file.name,
          format: document.format,
          content: content,
          warnings: document.warnings,
        );
      }
    } catch (error) {
      if (mounted) {
        setState(() => status = 'خواندن سند انجام نشد: $error');
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }


  Future<String?> _askLocalAnalysisTask(KingAiManagedFile file) async {
    final controller = TextEditingController(
      text: 'این فایل را تحلیل کن، خلاصهٔ دقیق بده و نکات مهم، ساختار، خطاهای احتمالی و پیشنهادهای عملی را مشخص کن.',
    );
    final task = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text('تحلیل محلی ' + file.name),
        content: TextField(
          controller: controller,
          minLines: 3,
          maxLines: 6,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'درخواست تحلیل',
            border: OutlineInputBorder(),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('لغو'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, controller.text.trim()),
            child: const Text('تحلیل با مدل داخلی'),
          ),
        ],
      ),
    );
    controller.dispose();
    return task;
  }

  Future<void> analyzeLocally(KingAiManagedFile file) async {
    if (busy) return;
    final task = await _askLocalAnalysisTask(file);
    if (task == null || task.trim().isEmpty || !mounted) return;

    setState(() => busy = true);
    try {
      KingAiLocalFileAnalysisResult result;
      try {
        result = await KingAiLocalFileAnalysis.instance.analyze(
          file,
          task: task,
        );
      } on KingAiLocalFilePasswordRequired {
        final password = await _askArchivePassword();
        if (password == null || password.isEmpty || !mounted) return;
        result = await KingAiLocalFileAnalysis.instance.analyze(
          file,
          task: task,
          password: password,
        );
      }

      final saved = await KingAiFileVault.instance.saveGeneratedBytes(
        fileName: file.name + '.king-ai-analysis.md',
        bytes: utf8.encode(result.toMarkdown()),
        mimeType: 'text/markdown',
      );
      await refresh();
      if (!mounted) return;
      setState(() => status = 'تحلیل کاملاً محلی ذخیره شد: ' + saved.name);
      await _showReaderPreview(
        title: 'تحلیل محلی KING AI: ' + file.name,
        format: 'LOCAL AI',
        content: result.analysis,
        warnings: result.warnings,
      );
    } catch (error) {
      if (mounted) {
        setState(() => status = 'تحلیل محلی انجام نشد: ' + error.toString());
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<String?> _askArchivePassword() async {
    final controller = TextEditingController();
    final password = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('گذرواژه آرشیو'),
        content: TextField(
          controller: controller,
          obscureText: true,
          autofocus: true,
          decoration: const InputDecoration(
            labelText: 'گذرواژه',
            border: OutlineInputBorder(),
          ),
          onSubmitted: (value) => Navigator.pop(dialogContext, value),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: const Text('لغو'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, controller.text),
            child: const Text('ادامه'),
          ),
        ],
      ),
    );
    controller.dispose();
    return password;
  }

  Future<void> archive(KingAiManagedFile f) async {
    setState(() => busy = true);
    try {
      var limits = const KingAiArchiveLimits();
      var report = await KingAiFileVault.instance.inspectArchive(
        f,
        limits: limits,
      );
      if (!mounted) return;
      if (report.passwordRequired) {
        final password = await _askArchivePassword();
        if (password == null || password.isEmpty) return;
        limits = KingAiArchiveLimits(password: password);
        report = await KingAiFileVault.instance.inspectArchive(
          f,
          limits: limits,
        );
      }
      if (!mounted) return;
      if (report.localExtractionSupported) {
        final yes = await showDialog<bool>(
          context: context,
          builder: (dialogContext) => AlertDialog(
            title: const Text('استخراج آرشیو'),
            content: Text(
              'تعداد ورودی‌ها: ${report.entries}\nفایل اصلی حفظ می‌شود.',
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(dialogContext, false),
                child: const Text('لغو'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(dialogContext, true),
                child: const Text('استخراج'),
              ),
            ],
          ),
        );
        if (yes == true) {
          final directory = await KingAiFileVault.instance.extractArchive(
            f,
            limits: limits,
          );
          if (mounted) {
            setState(() => status = 'استخراج انجام شد: ' + directory.path);
          }
        }
      } else {
        setState(() => status = report.kind + ': ' + report.note);
      }
      await refresh();
    } catch (e) {
      if (mounted) {
        setState(() => status = 'بررسی آرشیو متوقف شد: ' + e.toString());
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<String?> _askCloudPermission(KingAiManagedFile file,String provider,String details) async {
    final controller=TextEditingController(text:'این فایل را کامل بررسی کن، نکات مهم را استخراج کن و اگر مناسب است خلاصه و پیشنهادهای عملی بده.');
    final answer=await showDialog<String>(
      context:context,
      builder:(c)=>AlertDialog(
        title:Text('ارسال '+file.name+' به '+provider),
        content:SingleChildScrollView(child:Column(mainAxisSize:MainAxisSize.min,children:[
          Text(details),
          const SizedBox(height:10),
          TextField(controller:controller,minLines:3,maxLines:6,decoration:const InputDecoration(labelText:'دستور تحلیل فایل',border:OutlineInputBorder())),
        ])),
        actions:[
          TextButton(onPressed:()=>Navigator.pop(c),child:const Text('لغو')),
          FilledButton(onPressed:()=>Navigator.pop(c,controller.text.trim()),child:const Text('ارسال فایل به سرویس')),
        ],
      ),
    );
    controller.dispose();
    return answer;
  }

  Future<void> _analyzeDeepSeek(KingAiManagedFile file) async {
    final plan=KingAiFileAiService.deepSeekPlanForName(file.name);
    if(plan==null)return;
    final details=plan.usesOcr
      ? 'فایل برای تحلیل به فضای ابری DeepSeek بارگذاری می‌شود. پردازش PDF/Word/PowerPoint با OCR انجام می‌شود و ممکن است براساس تعداد صفحات هزینه داشته باشد. فایل اصلی در KING AI باقی می‌ماند؛ برنامه پس از تحلیل درخواست حذف نسخه ابری را می‌دهد.'
      : 'فایل برای تحلیل به فضای ابری DeepSeek فرستاده می‌شود. مصرف سهمیه یا هزینه طبق حساب API خودت است. فایل اصلی در دستگاه حفظ می‌شود و برنامه پس از تحلیل درخواست حذف نسخه ابری را می‌دهد.';
    final prompt=await _askCloudPermission(file,'DeepSeek',details);
    if(prompt==null||prompt.isEmpty)return;
    setState(()=>busy=true);
    try{
      final answer=await KingAiFileAiService.instance.analyzeWithDeepSeek(file:file,prompt:prompt);
      final output=await KingAiFileVault.instance.saveGeneratedBytes(
        fileName:file.name+'.deepseek-analysis.md',
        bytes:utf8.encode(answer),
        mimeType:'text/markdown',
      );
      await refresh();
      if(mounted)setState(()=>status='تحلیل DeepSeek ذخیره شد: '+output.name);
    }catch(e){if(mounted)setState(()=>status='تحلیل DeepSeek انجام نشد: '+e.toString());}
    finally{if(mounted)setState(()=>busy=false);}
  }

  Future<void> _analyzeGemini(KingAiManagedFile file) async {
    if(!KingAiFileAiService.supportsGemini(file))return;
    final prompt=await _askCloudPermission(file,'Gemini','فایل به Files API گوگل بارگذاری می‌شود؛ حداکثر زمان نگهداری سرویس ۴۸ ساعت است و KING AI پس از تحلیل درخواست حذف آن را می‌دهد. مصرف API طبق حساب تو محاسبه می‌شود.');
    if(prompt==null||prompt.isEmpty)return;
    setState(()=>busy=true);
    try{
      final answer=await KingAiFileAiService.instance.analyzeWithGemini(file:file,prompt:prompt);
      final output=await KingAiFileVault.instance.saveGeneratedBytes(
        fileName:file.name+'.gemini-analysis.md',
        bytes:utf8.encode(answer),
        mimeType:'text/markdown',
      );
      await refresh();
      if(mounted)setState(()=>status='تحلیل Gemini ذخیره شد: '+output.name);
    }catch(e){if(mounted)setState(()=>status='تحلیل Gemini انجام نشد: '+e.toString());}
    finally{if(mounted)setState(()=>busy=false);}
  }

  Future<void> export(KingAiManagedFile f) async {try{final r=await KingAiFileVault.instance.exportFile(f);if(mounted)setState(()=>status='وضعیت تحویل فایل: '+r.status.name);}catch(e){if(mounted)setState(()=>status='تحویل فایل ناموفق: '+e.toString());}}
  Future<void> remove(KingAiManagedFile f) async {
    final yes=await showDialog<bool>(context:context,builder:(c)=>AlertDialog(title:const Text('حذف فایل؟'),content:Text('فقط نسخه داخلی '+f.name+' حذف شود؟'),actions:[TextButton(onPressed:()=>Navigator.pop(c,false),child:const Text('لغو')),FilledButton(onPressed:()=>Navigator.pop(c,true),child:const Text('حذف'))]));
    if(yes==true){await KingAiFileVault.instance.deleteFile(f);await refresh();}
  }
  String size(int n){if(n<1024)return n.toString()+' B';if(n<1048576)return (n/1024).toStringAsFixed(1)+' KB';if(n<1073741824)return (n/1048576).toStringAsFixed(1)+' MB';return (n/1073741824).toStringAsFixed(2)+' GB';}
  IconData icon(KingAiFileKind k)=>switch(k){KingAiFileKind.image=>Icons.image_outlined,KingAiFileKind.audio=>Icons.audio_file_outlined,KingAiFileKind.video=>Icons.video_file_outlined,KingAiFileKind.document=>Icons.description_outlined,KingAiFileKind.archive=>Icons.folder_zip_outlined,KingAiFileKind.code=>Icons.code,KingAiFileKind.text=>Icons.text_snippet_outlined,KingAiFileKind.binary=>Icons.insert_drive_file_outlined};
  @override
  Widget build(BuildContext context)=>Directionality(textDirection:TextDirection.rtl,child:Scaffold(
    appBar:AppBar(title:const Text('مرکز فایل KING AI')),
    floatingActionButton:FloatingActionButton.extended(onPressed:busy?null:pick,icon:const Icon(Icons.attach_file),label:const Text('افزودن هر نوع فایل')),
    body:ListView(padding:const EdgeInsets.fromLTRB(12,12,12,88),children:[
      Card(child:Padding(padding:const EdgeInsets.all(12),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
        const Text('دریافت و تحویل همه قالب‌ها',style:TextStyle(fontWeight:FontWeight.bold)),
        const SizedBox(height:6),
        const Text('ZIP، RAR، 7Z، PDF، اسناد Office، عکس، صدا، موسیقی، ویدئو، GIF، فایل پروژه و قالب‌های ناشناخته بدون فیلتر پسوند دریافت و نگهداری می‌شوند.'),
        const SizedBox(height:6),
        Text('خواندن متنی PDF، DOCX، XLSX، PPTX، OpenDocument و EPUB با reader محلی و سقف منابع انجام می‌شود. فایل‌های متنی و کد نیز قابل‌خواندن‌اند. ZIP، 7Z، TAR و GZIP با استخراج جریانی پشتیبانی می‌شوند. RAR فعلاً بررسی و نگهداری می‌شود؛ استخراج آن تا تکمیل محافظت آرشیوهای Solid فعال نمی‌شود. فایل اصلی همیشه حفظ می‌شود.',style:Theme.of(context).textTheme.bodySmall),
      ]))),
      Card(child:Padding(padding:const EdgeInsets.all(12),child:SelectableText(status))),
      Text('فایل‌های نگهداری‌شده ('+files.length.toString()+')',style:const TextStyle(fontWeight:FontWeight.bold)),
      if(files.isEmpty) const Card(child:Padding(padding:EdgeInsets.all(20),child:Text('هنوز فایلی وارد نشده است.'))),
      for(final f in files) Card(child:Padding(padding:const EdgeInsets.all(10),child:Column(crossAxisAlignment:CrossAxisAlignment.start,children:[
        Row(children:[Icon(icon(f.kind)),const SizedBox(width:8),Expanded(child:Text(f.name,maxLines:2,overflow:TextOverflow.ellipsis,style:const TextStyle(fontWeight:FontWeight.bold)))]),
        Text(size(f.sizeBytes)+' · '+f.mimeType),
        Text('SHA-256: '+f.sha256,maxLines:1,overflow:TextOverflow.ellipsis,style:Theme.of(context).textTheme.bodySmall),
        Wrap(spacing:4,children:[
          if(f.kind==KingAiFileKind.text||f.kind==KingAiFileKind.code) TextButton.icon(onPressed:()=>read(f),icon:const Icon(Icons.visibility_outlined),label:const Text('خواندن')),
          if(f.kind==KingAiFileKind.document && (f.name.toLowerCase().endsWith('.pdf') || KingAiOfficeDocumentReader.supportsName(f.name))) TextButton.icon(onPressed:busy?null:()=>readDocument(f),icon:const Icon(Icons.menu_book_outlined),label:const Text('خواندن سند')),
          if(f.kind==KingAiFileKind.archive) TextButton.icon(onPressed:busy?null:()=>archive(f),icon:const Icon(Icons.folder_open),label:const Text('بررسی / استخراج')),
          if(KingAiLocalFileAnalysis.supports(f)) TextButton.icon(onPressed:busy?null:()=>analyzeLocally(f),icon:const Icon(Icons.psychology_alt_outlined),label:const Text('تحلیل محلی با KING AI')),
          if(KingAiFileAiService.supportsDeepSeek(f)) TextButton.icon(onPressed:busy||!KingAiProviderCostPolicy.isProviderEnabled('deepseek')?null:()=>_analyzeDeepSeek(f),icon:const Icon(Icons.psychology_outlined),label:const Text('تحلیل با DeepSeek')),
          if(KingAiFileAiService.supportsGemini(f)) TextButton.icon(onPressed:busy||!KingAiProviderCostPolicy.isProviderEnabled('gemini')?null:()=>_analyzeGemini(f),icon:const Icon(Icons.auto_awesome),label:const Text('تحلیل با Gemini')),
          TextButton.icon(onPressed:()=>export(f),icon:const Icon(Icons.download),label:const Text('دریافت / اشتراک')),
          TextButton.icon(onPressed:()=>remove(f),icon:const Icon(Icons.delete_outline),label:const Text('حذف')),
        ]),
      ]))),
    ]),
  ));
}
