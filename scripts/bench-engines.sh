#!/usr/bin/env bash
# Compare fuzzing engines on bench/: for each harness and engine, run SEEDS runs from an
# empty corpus with a TIME-second budget and report how many found the bug and how
# fast. Engines:
#   libfuzzer          cargo-fuzz's libFuzzer, -use_value_profile=1
#   libafl             kfuzz-libafl without the gradient stage (cmplog + I2S + havoc)
#   libafl+gradient    kfuzz-libafl with the gradient stage
#   libafl+concolic    kfuzz-libafl without the gradient stage, with the concolic stage
#                      (the target is also built through kfuzz-rustc; needs rustc-dev and z3)
#   libafl+both        gradient and concolic stages
#   libafl+focus       both, steered (-focus) towards the function the harness's bug is in
#                      (only harnesses listed in focus_target below; "n/a" for the others)
# Usage: scripts/bench-engines.sh [harness...]     (TIME=30 SEEDS=5 to change the budget;
#                                                    ENGINES="libafl libafl+concolic" to pick columns)
set -u
cd "$(dirname "$0")/.."
TIME=${TIME:-30}
SEEDS=${SEEDS:-5}
ROOT=$PWD
KFUZZ=$ROOT/target/release/cargo-kfuzz
OUT=$ROOT/bench/.kfuzz/bench
HARNESSES=("$@")
[ ${#HARNESSES[@]} -eq 0 ] && HARNESSES=(check_affine check_scaled check_assembled check_xored check_checksum check_checksum_masked check_product check_float check_root check_nested check_dispatch)
ENGINES=${ENGINES:-"libfuzzer libafl libafl+gradient libafl+concolic libafl+both libafl+focus"}

now() { perl -MTime::HiRes=time -e 'printf "%.2f", time'; }

# the function -focus steers towards, per harness
focus_target() {
  case $1 in
    check_dispatch) echo ladder_7 ;;
    *) echo "" ;;
  esac
}

echo "building..." >&2
cargo build --release -p cargo-kfuzz >&2 || exit 1
mkdir -p bench/.kfuzz
"$KFUZZ" init --root bench >/dev/null
# one throwaway run builds the libafl binaries
"$KFUZZ" fuzz --root bench --engine libafl --concolic --fuzz-time 1 -j 1 >/dev/null 2>&1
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
    libafl|libafl+gradient|libafl+concolic|libafl+both|libafl+focus)
      local g=0 c=0 focus=()
      case $engine in libafl+gradient) g=1 ;; libafl+concolic) c=1 ;; libafl+both) g=1; c=1 ;; esac
      if [ "$engine" = libafl+focus ]; then
        local fn; fn=$(focus_target "$h")
        [ -z "$fn" ] && { printf 'n/a'; return; }
        g=1; c=1
        awk -F'\t' -v f="$fn" '$2 == "F" && $3 == f { print $1 }' "$ROOT/bench/fuzz/target/concolic/inventory/"*.tsv > "$dir/focus.txt"
        focus=("-focus=$dir/focus.txt")
      fi
      KFUZZ_CONCOLIC_BIN="$ROOT/bench/fuzz/target/concolic/kfuzz-concolic/$h" \
      KFUZZ_INVENTORY_DIR="$ROOT/bench/fuzz/target/concolic/inventory" \
      "$ROOT/bench/fuzz/target/kfuzz-libafl/$h" -max_total_time="$TIME" -seed="$seed" -gradient=$g -concolic=$c \
        "${focus[@]}" -artifact_prefix="$dir/artifacts/" "$dir/corpus" >"$dir/log" 2>&1; code=$? ;;
  esac
  t1=$(now)
  if [ "$code" -ne 0 ] && ls "$dir"/artifacts/crash-* >/dev/null 2>&1; then
    perl -e "printf '%.1f', $t1 - $t0"
  else
    printf -- '-'
  fi
}

printf '\nbudget %ss, %s seed(s); each cell: seeds that found the bug / median seconds to find it\n\n' "$TIME" "$SEEDS"
printf '%-22s' harness; for engine in $ENGINES; do printf ' %-17s' "$engine"; done; echo
for h in "${HARNESSES[@]}"; do
  row=$(printf '%-22s' "$h")
  for engine in $ENGINES; do
    times=()
    for seed in $(seq 1 "$SEEDS"); do
      times+=("$(run "$engine" "$h" "$seed")")
    done
    if [ "${times[0]}" = n/a ]; then
      row+=$(printf ' %-17s' "n/a")
      continue
    fi
    found=$(printf '%s\n' "${times[@]}" | grep -vc '^-$')
    median=$(printf '%s\n' "${times[@]}" | grep -v '^-$' | sort -n | awk '{a[NR]=$1} END{if(NR) print a[int((NR+1)/2)]; else print "-"}')
    row+=$(printf ' %-17s' "$found/$SEEDS  ${median}s")
  done
  echo "$row"
done
