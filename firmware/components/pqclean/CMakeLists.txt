# PQClean "clean" implementations (revision 2cc6471, as bundled by pqcrypto 0.3.4) plus an ESP32
# randombytes() backend. The only change to PQClean is an opt-in switch in hqc-128/clean/gf2x.c:
# configure with -DHQC_STATIC_SCRATCH=1 to move HQC's Karatsuba scratch off the stack.
#
# PlatformIO flattens object files of components outside the project, so the two kem.c files
# would collide; they are compiled through uniquely named wrappers instead.
file(GLOB_RECURSE PQCLEAN_SRCS "common/*.c" "crypto_kem/*.c")
list(FILTER PQCLEAN_SRCS EXCLUDE REGEX "/kem\\.c$")
idf_component_register(SRCS ${PQCLEAN_SRCS} "wrap_hqc128_kem.c" "wrap_mlkem768_kem.c"
                       INCLUDE_DIRS "." "common"
                       REQUIRES esp_hw_support)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
if(HQC_STATIC_SCRATCH)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQCLEAN_HQC_STATIC_SCRATCH)
endif()
