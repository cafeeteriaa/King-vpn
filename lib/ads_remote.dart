part of 'main.dart';

// ADS REMOTE ================================================================
// تنظیمات تبلیغ از Gist خوانده می‌شود؛ محتوای remote فقط داده است، نه کد اجرایی.
// enabled=false تبلیغ را از gate محلی کنار می‌گذارد؛ remote نمی‌تواند gate
// محلی requireRewardedAd را از false به true تغییر دهد.
// urls          => صفحه HTTPS آماده (اختیاری)
// ads           => عنوان/متن/تصویر/ویدئو/لینک؛ همه اختیاری
// seconds       => حداقل زمان دیدن تبلیغ (۳ تا ۶۰)
const String adsConfigUrl =
    'https://gist.githubusercontent.com/cafeeteriaa/f403c732c9cd963deca653054c998bf4/raw/ads.json';

const int _adsMaxConfigBytes = 256 * 1024;
const int _adsMaxItems = 20;
const int _adsMaxTextChars = 4096;
const int _adsMaxUrlChars = 2048;

bool _adsRemoteEnabled = true;
bool get adsRemoteEnabled => _adsRemoteEnabled;

String _adEsc(String value) => const HtmlEscape().convert(value);

bool _adPublicHost(String hostValue) {
  final host = hostValue.toLowerCase().replaceFirst(RegExp(r'\.$'), '');
  if (host.isEmpty ||
      host == 'localhost' ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal')) {
    return false;
  }

  final address = InternetAddress.tryParse(host);
  if (address == null) return true;
  if (address.isLoopback ||
      address.isLinkLocal ||
      address.isMulticast) {
    return false;
  }

  final bytes = address.rawAddress;
  if (bytes.every((byte) => byte == 0)) return false;
  if (address.type == InternetAddressType.IPv4) {
    final a = bytes[0];
    final b = bytes[1];
    final c = bytes[2];
    if (a == 0 ||
        a == 10 ||
        a == 127 ||
        a >= 224 ||
        (a == 169 && b == 254) ||
        (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && b == 168) ||
        (a == 100 && b >= 64 && b <= 127) ||
        (a == 192 && b == 0 && c == 0) ||
        (a == 192 && b == 0 && c == 2) ||
        (a == 192 && b == 88 && c == 99) ||
        (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) ||
        (a == 203 && b == 0 && c == 113)) {
      return false;
    }
    return true;
  }

  // Accept only global-unicast IPv6 literals; reject ULA, mapped and special-use.
  if (address.type == InternetAddressType.IPv6) {
    if ((bytes[0] & 0xe0) != 0x20) return false; // outside 2000::/3
    if ((bytes[0] & 0xfe) == 0xfc) return false; // fc00::/7
    if (bytes[0] == 0x20 &&
        bytes[1] == 0x01 &&
        bytes[2] == 0x0d &&
        bytes[3] == 0xb8) {
      return false; // 2001:db8::/32 documentation
    }
    if (bytes.take(10).every((b) => b == 0) &&
        bytes[10] == 0xff &&
        bytes[11] == 0xff) {
      return false; // IPv4-mapped IPv6
    }
    return true;
  }
  return false;
}

String? _adStr(
  dynamic value, {
  bool https = false,
  int maxLength = _adsMaxTextChars,
}) {
  if (value is! String) return null;
  final text = value.trim();
  if (text.isEmpty || text.length > maxLength) return null;
  if (!https) return text;

  final uri = Uri.tryParse(text);
  if (uri == null ||
      !uri.isAbsolute ||
      uri.scheme.toLowerCase() != 'https' ||
      uri.host.isEmpty ||
      uri.userInfo.isNotEmpty ||
      !_adPublicHost(uri.host)) {
    return null;
  }
  return uri.toString();
}

// یک تبلیغ متنی/تصویری/ویدئویی را به HTML امن تبدیل می‌کند.
// همهٔ متن‌ها و attributeها escape می‌شوند؛ URLها نیز قبل از ورود اعتبارسنجی می‌شوند.
String? _adBuildHtml(Map<dynamic, dynamic> map) {
  final title = _adStr(map['title'], maxLength: 160);
  final text = _adStr(map['text'], maxLength: _adsMaxTextChars);
  final image = _adStr(map['image'], https: true, maxLength: _adsMaxUrlChars);
  final video = _adStr(map['video'], https: true, maxLength: _adsMaxUrlChars);
  final link = _adStr(map['link'], https: true, maxLength: _adsMaxUrlChars);
  if (title == null && text == null && image == null && video == null) {
    return null;
  }

  final buffer = StringBuffer()
    ..write('<!DOCTYPE html><html dir="rtl"><head>')
    ..write('<meta charset="utf-8">')
    ..write('<meta name="viewport" content="width=device-width,initial-scale=1">')
    ..write('<meta name="referrer" content="no-referrer">')
    ..write('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src https:; media-src https:; style-src \'unsafe-inline\'; base-uri \'none\'; object-src \'none\'; frame-src \'none\'; form-action \'none\'">')
    ..write('<style>')
    ..write('body{margin:0;padding:20px;background:#1A1710;color:#fff;')
    ..write('font-family:sans-serif;text-align:center;line-height:1.9}')
    ..write('h1{color:#E0B656;font-size:22px;margin:12px 0}')
    ..write('p{font-size:17px;white-space:pre-wrap;margin:12px 0}')
    ..write('img,video{max-width:100%;border-radius:12px;margin:12px 0}')
    ..write('a.b{display:inline-block;margin-top:16px;padding:12px 28px;')
    ..write('background:#E0B656;color:#000;border-radius:10px;')
    ..write('text-decoration:none;font-weight:bold}')
    ..write('</style></head><body>');

  if (title != null) buffer.write('<h1>${_adEsc(title)}</h1>');
  if (image != null) {
    final imageTag = '<img loading="lazy" referrerpolicy="no-referrer" '
        'src="${_adEsc(image)}" alt="">';
    buffer.write(link != null ? '<a href="${_adEsc(link)}" rel="noopener">$imageTag</a>' : imageTag);
  }
  if (video != null) {
    buffer.write('<video src="${_adEsc(video)}" controls autoplay muted '
        'playsinline loop></video>');
  }
  if (text != null) buffer.write('<p>${_adEsc(text)}</p>');
  if (link != null) {
    buffer.write('<a class="b" href="${_adEsc(link)}" rel="noopener">مشاهده بیشتر</a>');
  }
  buffer.write('</body></html>');

  final html = buffer.toString();
  return html.length <= 24 * 1024 ? html : null;
}

bool _adsApply(String body) {
  if (body.length > _adsMaxConfigBytes) return false;
  try {
    final decoded = jsonDecode(body);
    if (decoded is! Map) return false;

    final enabled = decoded['enabled'];
    if (enabled is bool) _adsRemoteEnabled = enabled;

    final all = <String>[];
    String? firstLink;

    final urls = decoded['urls'];
    if (urls is List) {
      for (final item in urls.take(_adsMaxItems)) {
        final url = _adStr(item, https: true, maxLength: _adsMaxUrlChars);
        if (url == null) continue;
        all.add(url);
        firstLink ??= url;
      }
    }

    final ads = decoded['ads'];
    if (ads is List) {
      for (final item in ads.take(_adsMaxItems)) {
        if (item is! Map) continue;
        final html = _adBuildHtml(item);
        if (html == null) continue;
        all.add(html);
        firstLink ??= _adStr(
          item['link'],
          https: true,
          maxLength: _adsMaxUrlChars,
        );
      }
    }

    if (all.isNotEmpty) {
      _adUrls = all.toSet().toList()..shuffle();
      if (firstLink != null) _adFallbackUrl = firstLink;
    }

    final seconds = decoded['seconds'];
    if (seconds is int && seconds >= 3 && seconds <= 60) {
      _adSeconds = seconds;
    }
    return true;
  } catch (error, stackTrace) {
    logError(error, stackTrace);
    return false;
  }
}

// ابتدا آخرین تنظیم معتبر ذخیره‌شده اعمال می‌شود؛ سپس پیکربندی HTTPS به‌روزرسانی می‌شود.
Future<void> adsRemoteLoad() async {
  SharedPreferences? preferences;
  try {
    preferences = await SharedPreferences.getInstance();
    final cached = preferences.getString('ads_cfg');
    if (cached != null && cached.length <= _adsMaxConfigBytes) {
      _adsApply(cached);
    }
  } catch (error, stackTrace) {
    logError(error, stackTrace);
  }

  final configUri = Uri.tryParse(adsConfigUrl);
  if (configUri == null ||
      configUri.scheme != 'https' ||
      configUri.host.isEmpty ||
      configUri.userInfo.isNotEmpty ||
      !_adPublicHost(configUri.host)) {
    return;
  }

  final client = http.Client();
  try {
    final request = http.Request('GET', configUri)
      ..headers['Accept'] = 'application/json';
    final response = await client
        .send(request)
        .timeout(const Duration(seconds: 8));
    if (response.statusCode != 200 ||
        (response.contentLength != null &&
            response.contentLength! > _adsMaxConfigBytes)) {
      return;
    }

    final bytes = <int>[];
    await for (final chunk
        in response.stream.timeout(const Duration(seconds: 8))) {
      if (bytes.length + chunk.length > _adsMaxConfigBytes) {
        throw const FormatException('Ad configuration exceeds size limit');
      }
      bytes.addAll(chunk);
    }

    final body = utf8.decode(bytes, allowMalformed: false);
    if (_adsApply(body)) {
      await preferences?.setString('ads_cfg', body);
    }
  } catch (error, stackTrace) {
    logError(error, stackTrace);
  } finally {
    client.close();
  }
}
