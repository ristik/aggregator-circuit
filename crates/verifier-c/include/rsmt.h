#ifndef RSMT_H
#define RSMT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    RSMT_ABI_V1 = 1,
    RSMT_VALID = 0,
    RSMT_INVALID_STATEMENT = 1,
    RSMT_UNSUPPORTED_PROFILE = 2,
    RSMT_INVALID_ENCODING = 3,
    RSMT_INVALID_PROOF = 4,
    RSMT_INTERNAL_FAILURE = 5,
    RSMT_MAX_PROOF_BYTES = 2 * 1024 * 1024
};

/* Check the ABI at startup. An internal failure returns RSMT_INTERNAL_FAILURE. */
uint32_t rsmt_abi_version(void);

/* Prepare all quarter-rate setups and verify the built-in known answers. */
uint32_t rsmt_warm_v1(void);

/*
 * Check the authenticated signed count before passing it here. Both roots
 * point to 32 readable bytes. old_absent is 0 or 1, and 1 requires a zero
 * old root. A present all-zero digest is distinct from an absent root.
 * The proof may be NULL only for length zero. All buffers remain caller
 * owned, readable and immutable for the synchronous call. No pointers are
 * retained. The caller must handle process-ending failures separately.
 */
uint32_t rsmt_verify_v1(const uint8_t *proof, uint64_t proof_len,
                        const uint8_t old_root[32], const uint8_t new_root[32],
                        uint8_t old_absent, uint64_t tau, uint64_t count);

#ifdef __cplusplus
}
#endif
#endif
