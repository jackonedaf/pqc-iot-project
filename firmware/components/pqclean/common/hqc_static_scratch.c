#include "hqc_static_scratch.h"

int pqclean_hqc_static_scratch_enabled(void) {
#ifdef PQCLEAN_HQC_STATIC_SCRATCH
    return 1;
#else
    return 0;
#endif
}

#ifdef PQCLEAN_HQC_STATIC_SCRATCH
uint64_t pqclean_hqc_static_mul_stack[PQCLEAN_HQC_STATIC_SCRATCH_MAX_N_WORDS << 3];
uint64_t pqclean_hqc_static_mul_o_karat[PQCLEAN_HQC_STATIC_SCRATCH_MAX_N_WORDS << 1];
#endif
