# پروفایل‌گیری

[English](../profiling.md) · **فارسی**

[کارایی](performance.md) عددهای اندازه‌گیری‌شده را دارد. این صفحه نشان می‌دهد CPU یک سرور واقعی کجا خرج می‌شود، تا کار روی سرعت از پرهزینه‌ترین بخش شروع شود.

## روی سرور

`perf` از فرایند در حال اجرا نمونه‌برداری می‌کند و نیازی به ساخت دوباره نیست. در نسخه‌های انتشار جدول نمادها حذف شده، پس توابع با آدرس دیده می‌شوند؛ برای خواندن نامشان با نماد بسازید (پایین‌تر).

```bash
apt install linux-tools-common linux-tools-$(uname -r)          # Debian / Ubuntu
perf top -p "$(pidof -s wormhole)"                              # live: the hottest functions now
perf record -F 499 -g -p "$(pidof -s wormhole)" -- sleep 30     # 30 s while the tunnel is busy
perf report --no-children                                       # read it
```

وقتی اجرا کنید که تانل واقعاً ترافیک می‌برد: تانل بیکار فقط تایمرها را نشان می‌دهد. اگر برای هر تانل یک سرویس دارید (`wormhole@NAME`)، دستور `systemctl show -p MainPID wormhole@NAME` شمارهٔ فرایندش را می‌دهد.

## نمودار شعله‌ای (Flame graph)

```bash
cargo install inferno
perf script | inferno-collapse-perf | inferno-flamegraph > wormhole.svg
```

جعبه‌های پهن جاهایی‌اند که زمان صرفشان می‌شود. در یک تانل دنبال چه بگردید:

| جعبهٔ پهن | یعنی چه | کجا را ببینید |
|---|---|---|
| `aes_gcm` / `chacha20_poly1305` ‏(ring) | رمزنگاری | `encryption = "auto"` روی CPUهای دارای دستور AES خودش AES-GCM را برمی‌گزیند |
| `sendto`، `recvfrom`، `sendmsg`، `writev` | یک فراخوانی سیستمی برای هر بسته یا نوشتن | دسته‌بندی بسته‌ها (`recvmmsg` / `sendmmsg`)، `tunnel.mux.coalesce` |
| `memcpy`، `__memmove` | کپی کردن حافظه | دست‌به‌دست کردن بافرها به‌جای کپی |
| `mi_malloc`، `mi_free` | تخصیص حافظه به ازای هر بسته | استفادهٔ دوباره از بافرها |
| `quinn_proto` | خود QUIC (کل QUIC در فضای کاربر اجرا می‌شود) | GSO / GRO، کنترل‌کنندهٔ ازدحام |
| `kcp::` | به‌روزرسانی KCP و پنجره‌اش | `kcp.interval_ms`، `kcp.window` ([راه‌اندازی Paqet](paqet.md)) |

## ساخت با نمادها (Symbols)

نسخهٔ انتشار را با حفظ نمادها بسازید، جایگزین فایل نصب‌شده کنید، تانل را ری‌استارت کنید و دوباره ضبط کنید:

```bash
CARGO_PROFILE_RELEASE_STRIP=false CARGO_PROFILE_RELEASE_DEBUG=1 \
  cargo build --release --target x86_64-unknown-linux-musl
```

`wormhole-manager update` دوباره نسخهٔ رسمی را برمی‌گرداند.

## حافظه

`scripts/rss.sh` حافظهٔ مقیم (RSS) یک تانل با اتصال‌های بیکار یا flowهای UDP زیاد را اندازه می‌گیرد ([کارایی](performance.md#اجرای-بنچمارکها)). روی سرور، دستور `grep -E 'VmRSS|VmHWM' /proc/$(pidof -s wormhole)/status` حافظهٔ همین لحظه و بیشترین مقدار مصرف‌شده را نشان می‌دهد.
