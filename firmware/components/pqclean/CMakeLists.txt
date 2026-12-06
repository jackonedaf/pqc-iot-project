# PQClean "clean" implementations (revision 2cc6471, as bundled by pqcrypto 0.3.4) plus an ESP32
# randombytes() backend. HQC_STATIC_SCRATCH moves HQC Karatsuba scratch into one shared,
# maximum-size static workspace; this lab-only option is applied to HQC-128/192/256.
#
# PlatformIO flattens object filenames, so kem.c and duplicate-basename sources use wrappers.
file(GLOB_RECURSE PQCLEAN_SRCS "common/*.c" "crypto_kem/*/clean/*.c")
list(FILTER PQCLEAN_SRCS EXCLUDE REGEX "/kem\\.c$")
list(FILTER PQCLEAN_SRCS EXCLUDE
     REGEX "/crypto_kem/(hqc-192|hqc-256|ml-kem-512|ml-kem-1024)/clean/.*\\.c$")
idf_component_register(SRCS ${PQCLEAN_SRCS}
                       "wrap_hqc128_kem.c" "wrap_hqc192_kem.c" "wrap_hqc256_kem.c"
                       "wrap_hqc192_code.c" "wrap_hqc192_fft.c" "wrap_hqc192_gf.c"
                       "wrap_hqc192_gf2x.c" "wrap_hqc192_hqc.c" "wrap_hqc192_parsing.c"
                       "wrap_hqc192_reed_muller.c" "wrap_hqc192_reed_solomon.c"
                       "wrap_hqc192_shake_ds.c" "wrap_hqc192_shake_prng.c"
                       "wrap_hqc192_vector.c"
                       "wrap_hqc256_code.c" "wrap_hqc256_fft.c" "wrap_hqc256_gf.c"
                       "wrap_hqc256_gf2x.c" "wrap_hqc256_hqc.c" "wrap_hqc256_parsing.c"
                       "wrap_hqc256_reed_muller.c" "wrap_hqc256_reed_solomon.c"
                       "wrap_hqc256_shake_ds.c" "wrap_hqc256_shake_prng.c"
                       "wrap_hqc256_vector.c"
                       "wrap_mlkem512_cbd.c" "wrap_mlkem512_indcpa.c" "wrap_mlkem512_ntt.c"
                       "wrap_mlkem512_poly.c" "wrap_mlkem512_polyvec.c"
                       "wrap_mlkem512_reduce.c" "wrap_mlkem512_symmetric_shake.c"
                       "wrap_mlkem512_verify.c"
                       "wrap_mlkem1024_cbd.c" "wrap_mlkem1024_indcpa.c"
                       "wrap_mlkem1024_ntt.c" "wrap_mlkem1024_poly.c"
                       "wrap_mlkem1024_polyvec.c" "wrap_mlkem1024_reduce.c"
                       "wrap_mlkem1024_symmetric_shake.c" "wrap_mlkem1024_verify.c"
                       "wrap_mlkem512_kem.c" "wrap_mlkem768_kem.c" "wrap_mlkem1024_kem.c"
                       INCLUDE_DIRS "." "common"
                       REQUIRES esp_hw_support)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
if(HQC_STATIC_SCRATCH)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQCLEAN_HQC_STATIC_SCRATCH)
endif()
