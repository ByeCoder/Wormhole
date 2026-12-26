#!/usr/bin/env bash
# Compares the throughput of two builds of the tunnel tests on this machine, in alternating
# rounds (a machine's speed drifts; alternating spreads the drift over both), and prints a
# Markdown table of the medians. CI runs it on every pull request against main; it reports,
# it does not fail: shared runners vary by 10 % or more from run to run.
#
#   scripts/bench-compare.sh BASE_TEST_BINARY NEW_TEST_BINARY [ROUNDS]
#
# The binaries are tests/tunnel.rs built in release mode (cargo test --release --test
# tunnel --no-run prints where). WORMHOLE_BENCH_MIB and WORMHOLE_BENCH_SETUPS narrow the TCP
# benchmark (see `throughput` in tests/tunnel.rs).
set -euo pipefail

base=$1 new=$2 rounds=${3:-3}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

run() { # run BINARY LABEL ROUND
    "$1" --ignored --nocapture --test-threads=1 --exact throughput udp_throughput 2>/dev/null |
        grep -E 'Mbit/s each way|packets/s each way' | sed -E 's/^test [a-z_]+ [.]{3} //' >"$out/$2.$3" || true
}

# A warm-up round of each, thrown away: the first run after a build is slower.
run "$base" warmup 0
run "$new" warmup 0
for ((r = 1; r <= rounds; r++)); do
    if ((r % 2)); then
        run "$base" base "$r"
        run "$new" new "$r"
    else
        run "$new" new "$r"
        run "$base" base "$r"
    fi
done

# Each line as "label<TAB>build<TAB>value<TAB>unit".
for f in "$out"/base.* "$out"/new.*; do
    build=$(basename "$f" | cut -d. -f1)
    awk -v build="$build" '
        / echoed in / { split($0, a, ": "); v = $0; sub(/.*= /, "", v); sub(/ Mbit.*/, "", v); print a[1] "\t" build "\t" v "\tMbit/s" }
        /packets\/s each way/ { split($0, a, ": "); v = a[2]; sub(/ packets.*/, "", v); print a[1] "\t" build "\t" v "\tpackets/s" }
    ' "$f"
done >"$out/all.tsv"

echo "| Setup | main | this change | Change |"
echo "|---|---:|---:|---:|"
cut -f1 "$out/all.tsv" | awk '!seen[$0]++' | while IFS= read -r label; do
    median() {
        awk -F'\t' -v l="$label" -v b="$1" '$1 == l && $2 == b { print $3 }' "$out/all.tsv" |
            sort -n | awk '{ v[NR] = $1 } END { if (NR) print (NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2) }'
    }
    unit=$(awk -F'\t' -v l="$label" '$1 == l { print $4; exit }' "$out/all.tsv")
    b=$(median base) n=$(median new)
    [[ -n "$b" && -n "$n" ]] || continue
    change=$(awk -v b="$b" -v n="$n" 'BEGIN { if (b > 0) printf "%+.0f %%", (n - b) * 100 / b; else print "-" }')
    printf '| %s | %.0f %s | %.0f %s | %s |\n' "$label" "$b" "$unit" "$n" "$unit" "$change"
done
