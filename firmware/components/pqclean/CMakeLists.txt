file(GLOB_RECURSE PQCLEAN_SRCS "common/*.c" "crypto_kem/*.c")
list(FILTER PQCLEAN_SRCS EXCLUDE REGEX "/kem\\.c$")
idf_component_register(SRCS ${PQCLEAN_SRCS} "wrap_hqc128_kem.c" "wrap_mlkem768_kem.c"
                       INCLUDE_DIRS "." "common"
                       REQUIRES esp_hw_support)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
if(HQC_STATIC_SCRATCH)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQCLEAN_HQC_STATIC_SCRATCH)
endif()
