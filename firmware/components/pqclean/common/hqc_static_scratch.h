#ifndef PQCLEAN_HQC_STATIC_SCRATCH_H
#define PQCLEAN_HQC_STATIC_SCRATCH_H

#include <stdint.h>

/* The benchmark runs HQC parameter sets sequentially and reuses this maximum-size workspace. */
#define PQCLEAN_HQC_STATIC_SCRATCH_MAX_N_WORDS 901u

int pqclean_hqc_static_scratch_enabled(void);

extern uint64_t pqclean_hqc_static_mul_stack[PQCLEAN_HQC_STATIC_SCRATCH_MAX_N_WORDS << 3];
extern uint64_t pqclean_hqc_static_mul_o_karat[PQCLEAN_HQC_STATIC_SCRATCH_MAX_N_WORDS << 1];

#endif
