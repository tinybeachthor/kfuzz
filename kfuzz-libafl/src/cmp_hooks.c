// The comparison hooks of `-fsanitize-coverage=trace-cmp` for the fast build. They
// replace libafl_targets' own (its `sancov_cmplog` feature is off): each comparison
// still goes to LibAFL's cmplog map, for input-to-state replacement, and, while
// `kfuzz_cmps_on` is set, is also appended to `kfuzz_cmps` in execution order, which the
// gradient stage reads (see src/ordered.rs). The map keeps a few operand pairs per site
// and no order across sites; the buffer keeps the order, so the solver can tell whether
// a changed input still reaches a comparison along the same path.

#include <stdint.h>

// libafl_targets/src/cmplog.h
#define CMPLOG_MAP_W 65536
void __libafl_targets_cmplog_instructions(uintptr_t k, uint8_t size, uint64_t arg1,
                                          uint64_t arg2);

#define KFUZZ_CMPS 65536

typedef struct {
  uint32_t site;
  uint32_t size;
  uint64_t a;
  uint64_t b;
} kfuzz_cmp;

kfuzz_cmp kfuzz_cmps[KFUZZ_CMPS];
uint32_t  kfuzz_cmps_len;
uint8_t   kfuzz_cmps_on;

// the hooks' own return address: a macro, so that it is the instrumented code's
#define RETADDR ((uintptr_t)__builtin_return_address(0))

static inline void record(uintptr_t k, uint32_t size, uint64_t a, uint64_t b) {
  k = (k >> 4) ^ (k << 8);
  k &= CMPLOG_MAP_W - 1;
  __libafl_targets_cmplog_instructions(k, (uint8_t)size, a, b);
  if (kfuzz_cmps_on && kfuzz_cmps_len < KFUZZ_CMPS) {
    kfuzz_cmp *c = &kfuzz_cmps[kfuzz_cmps_len++];
    c->site = (uint32_t)k;
    c->size = size;
    c->a = a;
    c->b = b;
  }
}

void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { record(RETADDR, 1, a, b); }
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { record(RETADDR, 2, a, b); }
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { record(RETADDR, 4, a, b); }
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { record(RETADDR, 8, a, b); }
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { record(RETADDR, 1, a, b); }
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { record(RETADDR, 2, a, b); }
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { record(RETADDR, 4, a, b); }
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { record(RETADDR, 8, a, b); }

// cases[0]: how many cases, cases[1]: the operand's width in bits, then the cases
void __sanitizer_cov_trace_switch(uint64_t val, uint64_t *cases) {
  uintptr_t rt = RETADDR;
  for (uint64_t i = 0; i < cases[0]; i++) {
    record(rt + i, (uint32_t)(cases[1] / 8), cases[i + 2], val);
  }
}

void __sanitizer_cov_trace_pc_indir(uintptr_t callee) { (void)callee; }
