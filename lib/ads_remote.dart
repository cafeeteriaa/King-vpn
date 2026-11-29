part of 'main.dart';

// ADS REMOTE ================================================================
// تبلیغ‌ها بدون ساخت دوباره‌ی اپ، از یک فایل JSON آنلاین (Gist) خوانده می‌شوند.
// نمونه‌ی محتوای فایل:
// {
//   "enabled": true,
//   "seconds": 10,
//   "urls": ["https://example.com/ad1"],
//   "ads": [
//     {"title": "عنوان", "text": "متن تبلیغ", "image": "https://.../a.jpg",
//      "video": "https://.../a.mp4", "link": "https://t.me/xxx"}
//   ]
// }
// enabled=false => تبلیغ کلاً خاموش
// urls          => صفحه‌ی وب آماده (اختیاری)
// ads           => تبلیغ خودت: هر کدام از title/text/image/video/link را که
//                  خواستی بگذار (همه اختیاری‌اند). link با لمس تبلیغ باز می‌شود.
// اگر هم urls و هم ads بگذاری، هر بار یکی به‌صورت تصادفی نشان داده می‌شود.
// seconds       => حداقل زمان دیدن تبلیغ (۳ تا ۶۰)
const String adsConfigUrl =
    'https://gist.githubusercontent.com/cafeeteriaa/f403c732c9cd963deca653054c998bf4/raw/ads.json';

String _adEsc(String s) => const HtmlEscape().convert(s);

String? _adStr(
  dynamic value, {
  bool https = false,
  int maxLength = 2048,
}) {
  if (value is! String) return null;
  final text = value.trim();
  if (text.isEmpty || text.length > maxLength) return null;
  if (https) {
    final uri = Uri.tryParse(text);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty) {
      return null;
    }
  }
  return text;
}

// یک تبلیغ (متن/عکس/فیلم) را به صفحه‌ی HTML تبدیل می‌کند.
// خروجی با «<» شروع می‌شود تا AdPage بداند HTML است.
String? _adBuildHtml(Map m) {
  final title = _adStr(m['title'], maxLength: 160);
  final text = _adStr(m['text'], maxLength: 4000);
  final image = _adStr(m['image'], https: true, maxLength: 2048);
  final video = _adStr(m['video'], https: true, maxLength: 2048);
  final link = _adStr(m['link'], https: true, maxLength: 2048);
  if (title == null && text == null && image == null && video == null) {
    return null;
  }
  final b = StringBuffer();
  b.write('<!DOCTYPE html><html dir="rtl"><head>'
      '<meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<style>'
      'body{margin:0;padding:20px;background:#1A1710;color:#fff;'
      'font-family:sans-serif;text-align:center;line-height:1.9}'
      'h1{color:#E0B656;font-size:22px;margin:12px 0}'
      'p{font-size:17px;white-space:pre-wrap;margin:12px 0}'
      'img,video{max-width:100%;border-radius:12px;margin:12px 0}'
      'a.b{display:inline-block;margin-top:16px;padding:12px 28px;'
      'background:#E0B656;color:#000;border-radius:10px;'
      'text-decoration:none;font-weight:bold}'
      '</style></head><body>');
  if (title != null) b.write('<h1>${_adEsc(title)}</h1>');
  if (image != null) {
    final img = '<img src="${_adEsc(image)}">';
    b.write(link != null ? '<a href="${_adEsc(link)}">$img</a>' : img);
  }
  if (video != null) {
    b.write('<video src="${_adEsc(video)}" controls autoplay muted '
        'playsinline loop></video>');
  }
  if (text != null) b.write('<p>${_adEsc(text)}</p>');
  if (link != null) {
    b.write('<a class="b" href="${_adEsc(link)}">مشاهده بیشتر</a>');
  }
  b.write('</body></html>');
  return b.toString();
}

bool _adsApply(String body) {
  try {
    final j = jsonDecode(body);
    if (j is! Map) return false;
    // remote config may not turn the ad gate back on (gate is off in this build)
    // if (j['enabled'] is bool) requireRewardedAd = j['enabled'] as bool;
    final all = <String>[];
    String? firstLink;
    final u = j['urls'];
    if (u is List) {
      for (final e in u.take(30)) {
        final url = _adStr(e, https: true, maxLength: 2048);
        if (url != null) {
          all.add(url);
          firstLink ??= url;
        }
      }
    }
    final a = j['ads'];
    if (a is List) {
      for (final e in a.take(30)) {
        if (e is! Map) continue;
        final h = _adBuildHtml(e);
        if (h != null) {
          all.add(h);
          firstLink ??= _adStr(e['link'], https: true, maxLength: 2048);
        }
      }
    }
    if (all.isNotEmpty) {
      all.shuffle();
      _adUrls = all;
      if (firstLink != null) _adFallbackUrl = firstLink;
    }
    final s = j['seconds'];
    if (s is int && s >= 3 && s <= 60) _adSeconds = s;
    return true;
  } catch (e, stk) {
    logError(e, stk);
    return false;
  }
}

// اول آخرین تنظیم ذخیره‌شده اعمال می‌شود (سریع)، بعد از اینترنت به‌روز می‌شود.
const int _adsMaxResponseBytes = 256 * 1024;
const Set<String> _adsRemoteHosts = {
  'gist.githubusercontent.com',
  'raw.githubusercontent.com',
};

Future<void> adsRemoteLoad() async {
  SharedPreferences? preferences;
  try {
    preferences = await SharedPreferences.getInstance();
    final cached = preferences.getString('ads_cfg');
    if (cached != null) _adsApply(cached);
  } catch (error, stackTrace) {
    logError(error, stackTrace);
  }

  final configuredUri = Uri.tryParse(adsConfigUrl);
  if (configuredUri == null ||
      configuredUri.scheme != 'https' ||
      configuredUri.host != 'gist.githubusercontent.com' ||
      configuredUri.userInfo.isNotEmpty) {
    return;
  }

  final client = http.Client();
  try {
    final request = http.Request('GET', configuredUri)
      ..followRedirects = true
      ..maxRedirects = 3
      ..headers['Accept'] = 'application/json';
    final response = await client
        .send(request)
        .timeout(const Duration(seconds: 8));
    final finalUri = response.request?.url ?? configuredUri;
    if (response.statusCode != 200 ||
        finalUri.scheme != 'https' ||
        !_adsRemoteHosts.contains(finalUri.host) ||
        finalUri.userInfo.isNotEmpty) {
      return;
    }
    final declaredLength = response.contentLength;
    if (declaredLength != null && declaredLength > _adsMaxResponseBytes) {
      return;
    }

    final bytes = BytesBuilder(copy: false);
    var oversized = false;
    await for (final chunk in response.stream.timeout(
      const Duration(seconds: 8),
    )) {
      if (bytes.length + chunk.length > _adsMaxResponseBytes) {
        oversized = true;
        break;
      }
      bytes.add(chunk);
    }
    if (oversized) return;

    final body = utf8.decode(bytes.takeBytes());
    if (_adsApply(body)) {
      await preferences?.setString('ads_cfg', body);
    }
  } catch (error, stackTrace) {
    logError(error, stackTrace);
  } finally {
    client.close();
  }
}
