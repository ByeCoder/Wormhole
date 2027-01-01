# Speed test

`wormhole speedtest` finds the most a tunnel carries between its two servers: download and upload
speed, latency (idle and under load), and UDP loss and jitter. It sends its test traffic **through
the running tunnel**, over the same transport, encryption, mux and profile as your
users' traffic, so the numbers are the tunnel's, not the raw network's.

```bash
wormhole speedtest -c /etc/wormhole/main.toml
```

There is one test, the fastest one; nothing has to be set. In the web panel it is a button on
the **Tools** tab of the tunnel's page ([Using the panel](using-the-panel.md)).

```text
  ▸ tcpmux · ultraspeed   entry · direct mode
  ▸ 64 streams × 15 s each way

  ↓ download        612.3 Mbit/s   best second 655.0 Mbit/s
  ↑ upload          587.1 Mbit/s   best second 640.2 Mbit/s

  ◆ latency          median        p99     jitter
    idle            61.2 ms    64.0 ms     1.1 ms
    during download 79.0 ms   121.0 ms     6.2 ms
    during upload   72.4 ms   108.7 ms     5.0 ms

  ✦ UDP   0.4 % lost (2 of 320)   median 62.1 ms · p99 70.3 ms · jitter 1.8 ms
```

## Run it on the entry side

The entry is the server users connect to. It works in **both modes**, reverse and direct,
because the test runs inside the entry's own daemon: `wormhole speedtest` connects to the
running daemon over a local socket and asks it to run the test through its live sessions.
So the tunnel has to be up (`wormhole run`, or its service), and the command needs the same
config file as the daemon.

On the exit side the command explains this and stops.

## What it measures

| Part | How |
|---|---|
| **Latency, idle** | a small message every 100 ms for 2 s, each echoed by the exit |
| **Download** | 64 streams at once, on which the exit sends data as fast as it can, for 15 s. The time starts when all of them are open |
| **Upload** | the same, the other way. The exit says how much has arrived, and that is what counts, not what the buffers on the way took in |
| **The speed** | the best 5 seconds in a row of each direction, after the first second. Slow start and a passing dip do not pull it down, and a short burst does not push it up. `best second` is the peak |
| **Latency under load** | one more stream pings during the download and during the upload. A large rise is bufferbloat: queues in the path that make interactive traffic wait |
| **UDP** | game-like packets (128 bytes, 64 per second, 5 s) through the datagram path that UDP forwarding uses, echoed by the exit: loss, median, p99 and jitter. Needs mux; without it the report says so |

Loss is coloured: green under 1 %, yellow up to 5 %, red above.

## Options

| Option | Meaning |
|---|---|
| `-c, --config FILE` | the tunnel's config (default `/etc/wormhole/config.toml`) |
| `--seconds N` | length of the download and upload phases, 1-60 (default 15) |
| `--streams N` | parallel streams in those phases, 1-64 (default 64, the most) |
| `--no-udp` | skip the UDP test |

A whole test takes about 40 seconds: `2 + 2 x seconds + 7`, and a pause of up to 3 seconds
before the upload and before UDP, in which the path empties.

## Reading the numbers

- **One test is one sample.** On a shared path the result depends on the load of that
  moment; run it a few times and look at the middle.
- **It is the tunnel's limit, not one user's.** One stream is limited to one window per round
  trip (see [Profiles](profiles.md)), so one connection of a user can be slower. `--streams 1`
  shows it; if it is much slower, raise `tunnel.mux.stream_window` or use
  `profile = "ultraspeed"`.
- **What your users use meanwhile is not in the number.** For the server's full speed, test
  when it is quiet.
- **Lower than the servers' own speed?** Then the limit is the tunnel or the path: try more
  `tunnel.mux.connections`, or another transport with the benchmark.
- **Latency under load close to idle is good.** A jump of 100 ms or more means a queue
  fills up. The gaming profile keeps its windows small for this reason.
- **UDP loss is not a bug.** UDP over `quic` and `kcp` is lost when the path loses it
  (over `kcp` with FEC, most losses are rebuilt). Over TCP-based transports nothing is
  lost, but a loss shows as latency.

## Good to know

- **It uses real bandwidth**, in both directions, for the length of the test. It only
  produces and reads data on the exit: nothing is dialed and nothing is stored.
- **One test at a time** per daemon; a second request is refused until the first ends.
- **The exit must be v0.6 or newer.** An older exit cannot answer the test streams, and
  the command says so. `tunnel.speedtest = false` on the exit turns the answering off.
  The exit serves at most 136 test streams at once and ends each one after two minutes.
- **An exit older than 1.5** does not say what has arrived: the upload then counts what was
  sent, which can be a little more. It also serves fewer streams (32).
- **The control socket** is a Unix socket next to the config file
  (`/etc/wormhole/main.toml` gives `/etc/wormhole/main.sock`), readable only by its owner. Both
  sides have one since v0.7, for `wormhole status`; the exit's answers no speed tests.
  `[control] socket = "..."` puts it elsewhere. If it cannot be made, the tunnel runs on
  without it and logs a warning. It exists on Linux only.
