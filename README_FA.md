<p align="center">
  <img src="assets/banner.png" alt="کرم‌چاله. میان‌بُری از دل فضا و زمان، برای ترافیک تو." width="100%">
</p>

<p align="center">
  <a href="https://github.com/ByeCoder/Wormhole/actions/workflows/ci.yml"><img src="https://github.com/ByeCoder/Wormhole/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/ByeCoder/Wormhole/releases"><img src="https://img.shields.io/github/v/release/ByeCoder/Wormhole?label=version&color=22f3ff" alt="آخرین نسخه"></a>
  <img src="https://img.shields.io/badge/rust-1.80%2B-8b5cff?logo=rust" alt="Rust 1.80+">
  <img src="https://img.shields.io/badge/platform-linux-ff3fd8?logo=linux&logoColor=white" alt="Linux">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3dffb4" alt="MIT"></a>
</p>

<p align="center">
  <a href="README.md">English</a> · <b>فارسی</b> ·
  <a href="https://byecoder.github.io/Wormhole/fa/">وب‌سایت</a> ·
  <a href="https://byecoder.github.io/Wormhole/fa/try/">دموی زنده</a> ·
  <a href="https://byecoder.github.io/Wormhole/fa/docs/">مستندات</a> ·
  <a href="docs/fa/CHANGELOG.md">تغییرات</a>
</p>

---

<div dir="rtl">

## کرم‌چاله چیه؟ 🌌

کرم‌چاله تو فیزیک یه میون‌بُره: دو تا نقطهٔ دور از هم که فضا-زمان رو تا می‌کنه و به هم می‌چسبونه، که هر چی از یه سرش بره تو، درجا از اون سرش بیاد بیرون.

این برنامه هم دقیقاً همین کارو با ترافیکت می‌کنه. دو تا سرور رو با یه تانل سریع و رمزنگاری‌شده به هم وصل می‌کنه:

- کاربرها به سرور **ورودی** (entry) وصل می‌شن،
- کرم‌چاله ترافیک TCP و UDPشونو می‌بره اون‌ور،
- و سرور **خروجی** (exit) می‌رسونتش به مقصد واقعی.

همه‌ش یه برنامهٔ کوچیک Rust‌ه (هر سمت حدود ۸ مگابایت رم، بدون garbage collector) با یه پنل وب خوشگل که همه‌چی رو از تو مرورگر مدیریت می‌کنی.

</div>

```mermaid
flowchart LR
    U([Users]) -->|TCP / UDP| E[Entry]
    E <==>|"Wormhole tunnel<br/>tcp · tcpmux · ws · wss · httpupgrade · tls · quic · kcp · paqet · spoof · icmp · dns · grpc · xhttp · shadowtls"| X[Exit]
    X --> T([Targets])
```

<p align="center">
  <img src="assets/screens/map-night-fa.png" alt="نقشهٔ پنل: یه سیارهٔ نئونی که سرورها تو شهرشون روش وایسادن و تانل‌ها کمان‌های نورن" width="92%">
</p>

<table align="center">
  <tr>
    <td align="center" width="62%"><img src="assets/screens/tunnels-dawn-fa.png" alt="صفحهٔ یه تانل: کرم‌چاله‌ای بین دو تا سیاره، تو تم روشن" width="100%"></td>
    <td align="center" width="26%"><img src="assets/screens/servers-phone-fa.png" alt="صفحهٔ سرورها روی گوشی" width="100%"></td>
  </tr>
</table>

<div dir="rtl">

## نصب ⚡

رو سروری که می‌خوای پنل روش باشه، با کاربر root اینو بزن:

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ByeCoder/Wormhole/main/scripts/wormhole.sh)
```

<div dir="rtl">

اسکریپت خودش CPUتو تشخیص می‌ده (x86_64، aarch64 یا armv7)، آخرین نسخه رو می‌گیره، امضاشو چک می‌کنه و یه منو باز می‌کنه. **Install the web panel here** رو بزن؛ آدرس پنل و یه لینک ورود یه‌بارمصرف بهت می‌ده.

از این به بعد همه‌چی تو مرورگره:

1. سرورهای دیگه‌تو اضافه کن (رو هر کدوم یه دستور با کدی که پنل بهت می‌ده اجرا می‌کنی)،
2. با ویزارد بین هر دو تاشون یه تانل بساز،
3. و تمام! 🎉


## تو نسخهٔ ۱٫۵٫۰ چی اضافه شد؟ ✨

- **ترنسپورت [`multi`](docs/fa/transports.md#multi) فازی بدون قطعی و تجمیع پهنای‌باند همهٔ مسیرها:** امتیازدهی فازی چندمعیاره (RTT، نوسان تأخیر، پینگ‌های در راه، جریمهٔ مسیرهای ناپایدار، پاداش گذردهی و لرزش `±۱۵٪`)، بازپخش خودکار تا `64 KiB` از درخواست آغازین در صورت قطعی یا قفل `۳` ثانیه‌ای (برای پخش بدون ایست اینستاگرام، ریلز و ویدیو)، حذف قطعی‌های کاذب keepalive، و نگه داشتن دست‌کم ۲ نشست روی هر عضو برای جمع شدن سرعت همهٔ مسیرهای سالم.
- **[سرور پشتیبان ورودی](docs/fa/panel.md#سرور-پشتیبان)، انتخاب دلخواه پروتکل‌های [`smart`](docs/fa/transports.md#smart-auto) و [نشانی‌های پشتیبان](docs/fa/transports.md#بیش-از-یک-نشانی) برای همهٔ ترنسپورت‌های mux:** یک سرور ورودی دومِ همیشه وصل به همان خروجی جفت کن (با همگام‌سازی خودکار پورت‌ها، جابه‌جایی با یک کلیک و گزارش در تلگرام)، فهرست و ترتیب `tcpmux`، `kcp`، `ws`، ‏`quic` مهروموم‌شده و `wss` بی‌نیاز از گواهی رو تو `smart` بچین (`auto_transports`)، و به *هر* ترنسپورت mux تا چهار نشانی `fallback_remotes` بده.
- **تنظیمات هستهٔ سوکت TCP ([`[tunnel.sockopt]`](docs/fa/configuration.md#tunnelsockopt))، [تست سرعت](docs/fa/speedtest.md) ۶۴ جریانی و تب [نیم‌تانل](docs/fa/direct-download.md):** تنظیم `mss`، ‏`congestion`، ‏`user_timeout_secs`، ‏`interface`، ‏`mark` و گزینه‌های خام `setsockopt` از داخل پنل؛ سنجش ظرفیت واقعی ۵ ثانیهٔ پایدار با ۶۴ جریان موازی ۱۵ ثانیه‌ای؛ و تبدیل و تست زندهٔ مسیر دانلود مستقیم XHTTP (`3x-ui` / Xray) در تب تازهٔ **نیم‌تانل**.
- **بازطراحی کامل ترنسپورت [`spoof`](docs/fa/transports.md#spoof) (هم‌تراز با `ParsaKSH/spoof-tunnel`) و اسکنر `wormhole spoof-scan`:** پروتکل‌های حامل چندگانه و نامتقارن (`tcp` SYN، ‏`udp`، ‏`icmp`، ‏`icmpv6` پروتکل ۵۸ روی IPv4 و `tcp-ack`) با `DF = 0` و قطعه‌بندی IPv4، پشتیبانی فشرده از بازهٔ `A-B` و CIDR و فایل، اشتراک سوکت `SpoofDialMux`، پورت دریافت جدا (`recv_port` / `peer_port`)، سرکوب `RST` / `SYN,ACK` / `ICMP echo-reply` هسته و تنظیم خودکار `rp_filter`، به‌همراه `wormhole spoof-scan recv` / `send`.

### اضافه‌شده در ۱٫۴٫۰

- **[استفاده از دانلود مجزا](docs/fa/transports.md#دانلود-مجزا) (*Use separate download*) — هم داخل تانل‌های کرم‌چاله و هم مستقیم از خروجی (`3x-ui` / Xray XHTTP):**
  - **جداسازی مسیر آپلود و دانلود بین دو سرور:** تیک **استفاده از دانلود مجزا** رو روی هر ترنسپورت تک‌اتصالی (`tcp`، `tcpmux`، `ws`، `wss`، `kcp`، `paqet`، `spoof`، `icmp`، `dns`، `grpc`، `xhttp`، `shadowtls`) بزن تا آپلود (`ورودی ← خروجی`) و دانلود (`خروجی ← ورودی`) از دو اتصال جفت‌شده برن — روی همون پورت، یا با آی‌پی، پورت و ترنسپورت جدا برای دانلود (مثلاً آپلود از راه CDN با `xhttp`/`wss` و دانلود مستقیم با `tcpmux`/`kcp`).
  - **دانلود مستقیم کاربر از سرور خروجی (`3x-ui` / Xray XHTTP):** تیک **دانلود مجزا مستقیم از سرور خروجی** رو روی پورت‌های XHTTP بزن تا کاربر آپلودش از تانل کرم‌چاله (با هر ترنسپورتی) رد شه و دانلودش مستقیم از سرور خروجی بیاد؛ صفحهٔ تانل هم یه مبدل فوری برای لینک‌های `vless://`، `trojan://`، `ss://` و سابسکریپشن base64 داره که `extra.downloadSettings` رو آماده تزریق می‌کنه.

### اضافه‌شده در ۱٫۳٫۰

- **جابه‌جایی خودکار `smart` (`auto`) بین چند نشانی و برگشت به راه بهتر:** تا چهار نشانی به ترتیب اولویت (IPv6، IPv4 و لینک‌های شبکهٔ خصوصی) به تانل `smart` بدهید؛ با گام‌های ۲ ثانیه‌ای موازی امتحان می‌کند، مسیر ناپایدار را موقت کنار می‌گذارد (۱۰ دقیقه تا ۲ ساعت)، بی‌قطع کردن اتصال‌های باز به راه بهتر برمی‌گردد و تو [تلگرام](docs/fa/telegram.md) خبر می‌ده.
- **سرعت بیشتر از همون اول:** پورت‌های فوروارد روی `0.0.0.0` خودکار هم IPv4 و هم IPv6 رو جواب می‌دن، UDP و KCP روی لینوکس با `recvmmsg` / `sendmmsg` دسته‌ای کار می‌کنن، و `wormhole-manager` تنظیمات هسته (BBR و بافر ۳۲ مگابایتی، قابل برگشت با `wormhole-manager tune`) رو اعمال می‌کنه.
- **[کار بدون GitHub](docs/fa/offline.md):** نصب و آپدیت از فایل محلی (`--file ARCHIVE`)؛ پنل نسخهٔ امضاشده رو نگه می‌داره تا بقیهٔ سرورها رو همچنان از روی لینک خودشون با یه کلیک آپدیت کنه.
- **پورت‌های آمادهٔ [VPN](docs/fa/vpn.md)، اپ PWA و [دموی زندهٔ پنل](https://byecoder.github.io/Wormhole/fa/try/):** دکمه‌های آماده برای WireGuard، AmneziaWG، OpenVPN، L2TP/IPsec، IKEv2 و VLESS / Xray، بارگذاری فوری بدون پرش نور، نصب روی صفحهٔ اصلی گوشی (PWA) و برگهٔ *بیشتر*، نقشهٔ خواناتر برای ۱۰+ تانل، و دموی تعاملی و [تور راهنما](https://byecoder.github.io/Wormhole/fa/docs/tour/) از روی خود پنل واقعی.
- **[سخت‌سازی با فازینگ](docs/fa/fuzzing.md):** ۸ هدف `cargo-fuzz` روی همهٔ پارسرهای پروتکل و پنجرهٔ تکرار، همراه با راهنمای [پروفایلینگ](docs/fa/profiling.md) و `scripts/bench-compare.sh`.

### اضافه‌شده در ۱٫۲٫x

- **پنج ترنسپورت تازه** برای سخت‌ترین مسیرها: [`icmp`](docs/fa/transports.md#icmp)، [`dns`](docs/fa/transports.md#dns) (شامل عبور از resolverهای بازگشتی DNS در ۱٫۲٫۵)، [`grpc`](docs/fa/transports.md#grpc)، [`xhttp`](docs/fa/transports.md#xhttp)، [`shadowtls`](docs/fa/transports.md#shadowtls) و [`multi`](docs/fa/transports.md#multi).
- **سه نوع شبکهٔ خصوصی تازه** کنار GRE و VXLAN: **IPIP**، **Geneve** و **[WireGuard](docs/fa/networks.md#wireguard)** رمزنگاری‌شده با ساخت و پخش خودکار کلیدها، به‌علاوهٔ پشتیبانی از چند پنل روی یک سرور (`wormhole-agent@NAME`).

## چی بهت می‌ده؟ 🚀

- **کلی راه برای رد شدن.** `tcp`، `tcpmux`، `ws` و `wss` (برای CDN و وقتی باید شبیه HTTPS باشی؛ حالا با [`httpupgrade`](docs/fa/transports.md) و `tls` خالی هم)، `quic` و `kcp` روی UDP برای مسیرهای دور و پراتلاف، و [`paqet`](docs/fa/paqet.md): KCP تو دل بسته‌های خام TCP، برای جاهایی که UDP بسته‌ست ولی TCP رد می‌شه. `quic` رو هم می‌شه جوری مهر و موم کرد که دیگه شبیه QUIC نباشه. [`spoof`](docs/fa/transports.md) یه قدم جلوتر می‌ره و آدرس مبدأ رو جعل می‌کنه، برای فایروال‌های لیست‌سفید. و برای سخت‌ترین مسیرها هم [`icmp` و `dns` و `grpc` و `xhttp` و `shadowtls`](docs/fa/transports.md) هست. حوصلهٔ انتخاب نداری؟ `auto` خودش یکی رو پیدا می‌کنه که کار کنه.
- **از هر دو طرف.** خروجی می‌تونه به ورودی وصل شه (`reverse`) یا برعکس (`direct`)، و اگه قطع شد خودش دوباره وصل می‌شه.
- **هم TCP هم UDP.** WireGuard و DNS و بازی همه ازش رد می‌شن. رو `kcp`، `paqet` و `quic` یه بستهٔ گم‌شده بقیه رو معطل نمی‌کنه، و برای بازی FEC و تکثیر بسته هم داره.
- **پنلی که اشتباهاتشو جمع می‌کنه.** ویزارد قبل از ساختن تانل هر دو سرور رو چک می‌کنه و اگه وسط کار چیزی خراب شد، هر دو رو برمی‌گردونه سر جای اولشون. نقشه، نمودار، لاگ، تست سرعت، بکاپ، شبکهٔ خصوصی GRE و VXLAN و IPIP و Geneve و WireGuard و آپدیت هم همه‌شون یه جان.
- **مصرف واقعی.** هر تانل و سرور نشون می‌ده امروز، این هفته، این ماه و کلاً چقدر مصرف کرده (با تقویم شمسی یا میلادی)، از روی شمارنده‌های خود کرنل و با سربار و ارسال‌های دوباره. برای هر سرور سهمیهٔ ماهانه هم می‌تونی بذاری که قبل از تموم شدن خبرت کنه.
- **خبر تو تلگرام.** ربات خودت بهت می‌گه کِی یه سرور آفلاین شد یا یه تانل قطع شد (و کِی برگشت)، و به `/status` با وضعیت همه‌چی جواب می‌ده. اگه تلگرام بسته باشه، از پروکسی یا یه تانل رد می‌شه. [راه‌اندازی](https://byecoder.github.io/Wormhole/fa/docs/telegram/).
- **نسخه‌های امضاشده.** اسکریپت نصب، پنل و agentها قبل از اجرای هر نسخه امضاشو چک می‌کنن.

## مستندات 📚

بقیهٔ چیزا رو سایت هست، فارسی و انگلیسی:

| | |
|---|---|
| [شروع کار](https://byecoder.github.io/Wormhole/fa/docs/getting-started/) | نصب، اولین تانل، systemd |
| [کار با پنل](https://byecoder.github.io/Wormhole/fa/docs/using-the-panel/) | پنل، صفحه به صفحه |
| [اسکریپت مدیر](https://byecoder.github.io/Wormhole/fa/docs/manager/) | نصب، آپدیت، منو |
| [ترنسپورت‌ها](https://byecoder.github.io/Wormhole/fa/docs/transports/) · [کدوم یکی؟](https://byecoder.github.io/Wormhole/fa/docs/how-it-works/) · [Paqet](https://byecoder.github.io/Wormhole/fa/docs/paqet/) | انتخاب و تنظیم |
| [مرجع تنظیمات](https://byecoder.github.io/Wormhole/fa/docs/configuration/) | همهٔ تنظیم‌ها با پیش‌فرض و محدوده |
| [UDP و بازی](https://byecoder.github.io/Wormhole/fa/docs/udp-and-games/) · [نیم‌تانل](https://byecoder.github.io/Wormhole/fa/docs/direct-download/) · [VPNها](https://byecoder.github.io/Wormhole/fa/docs/vpn/) · [CDN](https://byecoder.github.io/Wormhole/fa/docs/cdn/) | راه‌اندازی‌های خاص |
| [بدون GitHub](https://byecoder.github.io/Wormhole/fa/docs/offline/) · [عیب‌یابی](https://byecoder.github.io/Wormhole/fa/docs/troubleshooting/) · [امنیت](https://byecoder.github.io/Wormhole/fa/docs/security/) | کار آفلاین و عیب‌یابی |
| [تغییرات](docs/fa/CHANGELOG.md) | هر نسخه چی عوض شد |

همین صفحه‌ها به صورت Markdown تو پوشهٔ [`docs/fa/`](docs/fa/README.md) هم هستن (انگلیسی: [`docs/`](docs/README.md)).

## ساختن از روی سورس 🛠️

</div>

```bash
cargo build --release                         # target/release/wormhole
cargo test                                    # اگه nginx نصب باشه، تست‌های nginx هم اجرا می‌شن
cargo build --release --no-default-features   # بدون quic و kcp
```

<div dir="rtl">

پنل وب تو `panel/web` هست (`npm ci && npm run build`) و سایت تو `site/`. طراحی و پروتکل هم تو [docs/ROADMAP.md](docs/ROADMAP.md) توضیح داده شده.

## حمایت 💜

کرم‌چاله رو یه نفر می‌سازه و اجراش رو سرورهای خودت کاملاً رایگانه. اگه به دردت خورده و دوست داری ادامه پیدا کنه، می‌تونی کمک مالی کنی؛ ولی هیچ‌وقت اجباری نیست.

فقط حواست باشه هر ارز رو **فقط رو همون شبکه‌ای** بفرستی که کنارش نوشته؛ چیزی که رو شبکهٔ اشتباه بره دیگه برنمی‌گرده. (همین مطلب رو سایت هم هست: [فارسی](docs/fa/support.md) و [English](docs/support.md).)

</div>

| Coin | Network | Address |
|---|---|---|
| USDT / TRX | TRON (TRC20) | `TC9mneBoe71LCeUukWVCctgnP5FLGzQjY4` |
| Bitcoin (BTC) | Bitcoin | `bc1qah4d07e57xr53n5n9vuxf55rx5p4423tw22frm` |

<div dir="rtl">

یه ⭐ به ریپو، گزارش یه مشکل همراه با لاگش، یا معرفی کرم‌چاله به رفقای سرورداری که داری، دقیقاً به همون اندازه کمک می‌کنه.

## لایسنس

کرم‌چاله تحت لایسنس [MIT](LICENSE) منتشر شده؛ آزادی ازش استفاده کنی، تغییرش بدی و پخشش کنی، فقط اسم و متن لایسنس رو نگه دار.

<p align="center"><sub>ساخته‌شده با 💜 توسط <a href="https://github.com/ByeCoder">ByeCoder</a></sub></p>

</div>
