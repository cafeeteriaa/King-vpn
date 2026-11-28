# ممیزی یکپارچه‌سازی موتورهای KING VPN

تاریخ ممیزی: 2026-11-26  
شاخه: `feature/king-multi-network-engines`

## معماری موتور واحد

- فقط یک runtime مرکزی به نام `KingUnifiedEngine` مسئول چرخه اتصال، تعویض و بازیابی است.
- ۱۲ مورد فهرست‌شده، پروتکل یا transport قابل‌استفاده توسط runtime هستند؛ نه ۱۲ یا ۱۵ موتور اجرایی مستقل.
- رجیستری موازی و قرارداد lifecycle تکراری حذف شده‌اند؛ metadata پروتکل در یک registry نگهداری می‌شود.

## اصل معماری

- Xray موتور فعال فعلی است و مسیر موجود آن نباید برای آزمایش موتورهای دیگر تغییر کند.
- هر موتور full-device باید مالکیت انحصاری Android `VpnService`/TUN را بگیرد. سوئیچ فقط پس از تأیید توقف و آزادشدن TUN موتور قبلی مجاز است.
- ابزارهای local transport/DPI نباید به‌اشتباه به‌عنوان VPN server engine وارد چرخه failover شوند. آن‌ها فقط در حالت standalone سازگار یا به‌صورت proxy-chain کنار موتور تونل قابل اجرا هستند.
- `CONNECTED` یا شروع پردازه، موفقیت اتصال نیست؛ باید عبور واقعی TCP و UDP/DNS از تونل بررسی شود.
- کاتالوگ، parser و feed به‌تنهایی adapter اجرایی محسوب نمی‌شوند.

## وضعیت ۱۲ گزینه

| موتور | نقش در KING VPN | مسیر فنی قابل اتکا | مانع/کار باقیمانده |
|---|---|---|---|
| Xray | full-device، موتور اصلی | پلاگین فعلی `flutter_v2ray_client` | حفظ مسیر و regression tests |
| Hysteria 2 | full-device | هسته Go رسمی؛ Bedlam نمونه Android با TUN و gVisor | استخراج/بسته‌بندی core بدون کپی کل اپ، ABIها، lifecycle و مجوز اجزای همراه |
| sing-box | full-device و چندپروتکلی | هسته sing-box و SFA؛ SFA خودش TUN اندروید را پیاده می‌کند | ساخت integration بومی با نسخه pin‌شده؛ GPL-3.0 و الزامات نام/نشان و انتشار مشتقات باید بررسی شوند |
| nthLink / Leaf | full-device | SDKهای Leaf و Outline در قالب اپ Android | template رسمی نیازمند backend و پیاده‌سازی توابع Core و VPN client است؛ بدون backend معتبر قابل فعال‌سازی نیست |
| Shroudly | local transport یا standalone VPN | سورس Android شامل VpnService و hev-socks5-tunnel | باید حالت proxy-only و API قابل‌استفاده برای chaining جدا شود؛ نباید VPNService دوم هم‌زمان بالا بیاید |
| ByeDPI | local DPI transport | اپ Android از ByeDPI و SOCKS5 استفاده می‌کند | سرویس فعلی آن VPN محلی خودش را می‌سازد؛ برای chaining باید هسته محلی بدون مالکیت دوم TUN استخراج شود |
| PowerTunnel | local proxy/DPI | Core و SDK افزونه دارد | نسخه Android قدیمی‌تر است؛ سازگاری SDK، وابستگی MITM و مجوز GPL-3.0 باید بررسی شود |
| AmneziaWG | full-device | fork مبتنی بر WireGuard-Go و Android tunnel app | استفاده از tunnel core مستقل از UI، پارامترهای AWG و نسخه دقیق protocol؛ مجوز تمام اجزای bundled |
| OpenVPN | full-device | OpenVPN 3 یک C++ class library با API دارد | ساخت NDK/JNI، مدیریت credentials/certificates و TUN lifecycle؛ از ics-openvpn به‌عنوان کتابخانه استفاده نشود چون نگهدارنده صریحاً هدف library بودن را رد کرده و GPL دارد |
| Shadowsocks | full-device با TUN adapter | هسته Shadowsocks و پیاده‌سازی Android | پروژه shadowsocks-android اعلام کرده core برای استفاده مجدد عمومی طراحی نشده؛ باید core مستقل قابل‌استفاده و مجوز آن انتخاب شود |
| OpenConnect | full-device | libopenconnect و کلاینت Android متن‌باز | JNI/NDK، گواهی و MFA، و بازبینی نگهداری پروژه Android؛ نیازمند gateway سازگار |
| WireGuard | full-device | کتابخانه رسمی `com.wireguard.android:tunnel:1.0.20260102` و `GoBackend`؛ مجوز Apache-2.0 | مسیر embedding رسمی تأیید شده، اما GoBackend سرویس `GoBackend.VpnService` مستقل خود را با `startService` راه می‌اندازد؛ اتصال آن به KING نیازمند handoff سریالی، تأیید پایان سرویس و آزادشدن TUN، import/parse امن `.conf` و آزمون واقعی است؛ adapter هنوز فعال نیست |

## منابع فنی upstream

- Hysteria: https://github.com/apernet/hysteria
- Bedlam Android reference: https://github.com/0xSVV/Bedlam
- sing-box core: https://github.com/SagerNet/sing-box
- SFA Android: https://github.com/SagerNet/sing-box-for-android
- nthLink Android template: https://github.com/nthlink/nthlink-os-android
- Shroudly: https://github.com/umutxyp/Shroudly
- ByeDPI Android: https://github.com/dovecoteescapee/ByeDPIAndroid
- PowerTunnel Android: https://github.com/krlvm/PowerTunnel-Android
- AmneziaWG Android: https://github.com/amnezia-vpn/amneziawg-android
- OpenVPN 3 core: https://github.com/OpenVPN/openvpn3
- Shadowsocks Android: https://github.com/shadowsocks/shadowsocks-android
- OpenConnect Android: https://github.com/cernekee/ics-openconnect
- WireGuard Android/tunnel: https://git.zx2c4.com/wireguard-android/
- WireGuard embedding documentation: https://www.wireguard.com/embedding/
- WireGuard Tunnel Maven Central artifact: https://central.sonatype.com/artifact/com.wireguard.android/tunnel/1.0.20260102

## وضعیت پیاده‌سازی مخزن

- `king_network_engines.dart`: تنها رجیستری پروتکل‌ها و نقش آن‌ها (`KingProtocolRegistry`).
- `king_engine_sources.dart`: فهرست منابع و parserهای شناخته‌شده؛ این لایه موتور اجرا نمی‌کند.
- `king_auto_switch.dart`: تنها runtime مرکزی (`KingUnifiedEngine`)؛ adapterهای full-device را سریالی اجرا می‌کند و local transportها را از مالکیت مستقل TUN جدا نگه می‌دارد.
- سوئیچ failover اکنون در صورت شکست teardown موتور قبلی متوقف می‌شود؛ تا وقتی آزادشدن TUN تأیید نشده موتور بعدی شروع نمی‌شود.
- ابزارهای local DPI از چرخه VPN مستقل جدا شده‌اند.
- فقط Xray در وضعیت integrated است. WireGuard اکنون از نظر مسیر رسمی embedding به `integrationPathVerified` ارتقا یافته، اما adapter اجرایی KING هنوز تکمیل نشده و نباید آماده اتصال نمایش داده شود. سایر گزینه‌ها هنوز adapter عملیاتی کامل ندارند.
- اجرای CI و تست دستگاه برای هر موتور باید قبل از ارتقای وضعیت آن به integrated انجام شود.

## مراحل پذیرش هر موتور

1. تثبیت upstream commit/tag و دریافت license و notices همه اجزا.
2. ساخت core برای ABIهای مورد پشتیبانی و بررسی اندازه، crash و مصرف حافظه.
3. پیاده‌سازی adapter بومی Android؛ بدون مالکیت هم‌زمان TUN.
4. اتصال parser/import و منبع سرور معتبر مختص پروتکل.
5. آزمون start/stop، network handover، process death، battery restrictions و عدم نشت DNS.
6. بررسی عبور واقعی TCP، UDP، IPv4، IPv6 و DNS.
7. آزمون failover و rollback به Xray.
8. سه بازبینی مستقل: معماری/regression، Android/security/licensing، و CI/device.

هیچ موتور با صرف ثبت در catalog یا اضافه‌شدن URL به‌عنوان «اضافه‌شده و آماده اتصال» معرفی نمی‌شود.
