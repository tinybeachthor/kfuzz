#!/usr/bin/env bash
# Compare fuzzing engines on bench/: for each harness and engine, run SEEDS runs from an
# empty corpus with a TIME-second budget and report how many found the bug and how
# fast. Engines:
#   libfuzzer          cargo-fuzz's libFuzzer, -use_value_profile=1
#   libafl             kfuzz-libafl without the gradient stage (cmplog + I2S + havoc)
#   libafl+gradient    kfuzz-libafl as shipped
# Usage: scripts/bench-engines.sh [harness...]     (TIME=30 SEEDS=5 to change the budget)
set -u
cd "$(dirname "$0")/.."
TIME=${TIME:-30}
SEEDS=${SEEDS:-5}
ROOT=$PWD
KFUZZ=$ROOT/target/release/cargo-kfuzz
OUT=$ROOT/bench/.kfuzz/bench
HARNESSES=("$@")
[ ${#HARNESSES[@]} -eq 0 ] && HARNESSES=(check_affine check_scaled check_assembled check_xored check_checksum)

now() { perl -MTime::HiRes=time -e 'printf "%.2f", time'; }

echo "building..." >&2
cargo build --release -p cargo-kfuzz >&2 || exit 1
mkdir -p bench/.kfuzz
for h in "${HARNESSES[@]}"; do printf '%s\tinconclusive\t\n' "$h"; done > bench/.kfuzz/triage.tsv
# one throwaway run builds the libafl binaries
"$KFUZZ" fuzz --root bench --engine libafl --fuzz-time 1 --no-reach -j 1 >/dev/null 2>&1
(cd bench/fuzz && cargo +nightly fuzz build >&2) || exit 1
TRIPLE=$(rustc +nightly -vV | sed -n 's/^host: //p')

# run <engine> <harness> <seed>  ->  prints seconds to crash, or "-" when none in TIME
run() {
  local engine=$1 h=$2 seed=$3
  local dir=$OUT/$engine/$h/$seed
  rm -rf "$dir"; mkdir -p "$dir/corpus" "$dir/artifacts"
  local t0 t1 code
  t0=$(now)
  case $engine in
    libfuzzer)
      "$ROOT/bench/fuzz/target/$TRIPLE/release/$h" -use_value_profile=1 -max_total_time="$TIME" -seed="$seed" \
        -artifact_prefix="$dir/artifacts/" "$dir/corpus" >"$dir/log" 2>&1; code=$? ;;
    libafl|libafl+gradient)
      local g=1; [ "$engine" = libafl ] && g=0
      "$ROOT/bench/fuzz/target/kfuzz-libafl/$h" -max_total_time="$TIME" -seed="$seed" -gradient=$g \
        -artifact_prefix="$dir/artifacts/" "$dir/corpus" >"$dir/log" 2>&1; code=$? ;;
  esac
  t1=$(now)
  if [ "$code" -ne 0 ] && ls "$dir"/artifacts/crash-* >/dev/null 2>&1; then
    perl -e "printf '%.1f', $t1 - $t0"
  else
    printf -- '-'
  fi
}

printf '\nbudget %ss, %s seed(s); each cell: seeds that found the bug / median seconds to find it\n\n' "$TIME" "$SEEDS"
printf '%-16s %-16s %-16s %-16s\n' harness libfuzzer libafl libafl+gradient
for h in "${HARNESSES[@]}"; do
  row=$(printf '%-16s' "$h")
  for engine in libfuzzer libafl libafl+gradient; do
    times=()
    for seed in $(seq 1 "$SEEDS"); do
      times+=("$(run "$engine" "$h" "$seed")")
    done
    found=$(printf '%s\n' "${times[@]}" | grep -vc '^-$')
    median=$(printf '%s\n' "${times[@]}" | grep -v '^-$' | sort -n | awk '{a[NR]=$1} END{if(NR) print a[int((NR+1)/2)]; else print "-"}')
    row+=$(printf ' %-16s' "$found/$SEEDS  ${median}s")
  done
  echo "$row"
done
