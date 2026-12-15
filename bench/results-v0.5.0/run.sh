#!/bin/bash
# v0.5.0 benchmark on roberta: v0.4.5 vs HEAD perf (sections 1,2), HEAD datasets PL1.
set -uo pipefail
export CARGO_HOME=/data/denali/.cargo RUSTUP_HOME=/data/denali/.rustup CARGO_TARGET_DIR=/data/denali/soc-console-target PATH=/data/denali/.cargo/bin:$PATH
B=/data/denali/bench-v050
cd /data/denali/soc-console && cargo build --release --locked --bin denali --example bench_upstream 2>&1 | tail -1
rm -rf $B/src && rsync -a --exclude target /data/denali/soc-console/ $B/src/ && ln -sfn /data/denali/soc-console-target $B/src/target
cp /data/denali/soc-console-target/release/examples/bench_upstream $B/v045/examples/
mkdir -p $B/head/examples && cp /data/denali/soc-console-target/release/denali $B/head/ && cp /data/denali/soc-console-target/release/examples/bench_upstream $B/head/examples/
$B/head/denali --version; $B/v045/denali --version
for v in v045 head v045b headb; do
  bin=${v%b}
  echo "######## perf $v"
  OUT=$B/out/perf-$v BIN=$B/$bin SECTIONS=12 $B/src/bench/v3/perf.sh 2>&1 | grep -E "rps=|==|req/s"
done
echo "######## datasets head PL1"
OUT=$B/out/datasets PLS=1 $B/src/bench/v3/datasets.sh denali 2>&1 | tail -8
echo BENCH_DONE
