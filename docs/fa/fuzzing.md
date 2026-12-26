# Fuzzing

[English](../fuzzing.md) · **فارسی**

هرچه کرم‌چاله از شبکه می‌خواند را هر کسی می‌تواند بفرستد: یک اسکنر، پروب فعال سانسور، یا یک peer باگ‌دار. این بایت‌ها هرچه باشند، parserها و نشست mux نباید از کار بیفتند یا گیر کنند. دو چیز این را روی یک کد مشترک (`fuzz/harness.rs`) بررسی می‌کنند:

- **`tests/robustness.rs`**، یک تست معمولی: برای هر هدف چند هزار ورودی شبه‌تصادفی ثابت، روی همهٔ پلتفرم‌ها و در هر اجرای CI (`cargo test --test robustness`).
- **`fuzz/`**، fuzzing هدایت‌شده با پوشش کد با [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer): ورودی‌هایی را که به کد تازه می‌رسند نگه می‌دارد و رشدشان می‌دهد، پس چیزی را پیدا می‌کند که بایت‌های تصادفی به‌ندرت به آن می‌رسند. کار `fuzz` در CI هر هدف را یک دقیقه اجرا می‌کند.

| هدف | چه می‌خواند |
|---|---|
| `mux_session` | نشست mux که peer به آن بایت خام می‌دهد |
| `mux_frames` | نشست mux که فریم‌های خوش‌فرم با هر ترتیبی می‌گیرد (stream، پنجره، reset) |
| `ws_upgrade` | درخواست HTTP که listener‌ِ `ws` / `wss` پیش از upgrade می‌خواند |
| `ws_frames` | سرآیند فریم‌های WebSocket |
| `open_request` | درخواستی که یک stream را باز می‌کند (مقصد، گزینه‌های UDP)؛ باید رفت‌وبرگشت درست داشته باشد |
| `paqet_packet` | یک بستهٔ IPv4 از سوکت خام Paqet |
| `fec_shards` | قطعه‌های داده و parity در FEC‌ِ KCP، با هر ترتیب و شکلی |
| `sealed_packets` | بسته‌های KCP و datagramهای mux که با کلید اشتباه باز می‌شوند |

## اجرا

روی لینوکس یا macOS، با toolchain شبانه (nightly):

```bash
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run mux_frames -- -max_total_time=600    # ten minutes
```

ورودی‌ای که باعث crash شود در `fuzz/artifacts/<target>/` می‌ماند. ‏`cargo +nightly fuzz run <target> <file>` آن را بازتولید می‌کند. باگ را رفع کنید و بعد آن ورودی را به `tests/robustness.rs` اضافه کنید تا روی همهٔ پلتفرم‌ها رفع‌شده بماند.
