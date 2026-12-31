#define _POSIX_C_SOURCE 200809L
#include "rsmt.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *proof;
static size_t length;
static uint8_t old_root[32], new_root[32];
static const uint64_t tau = 1800000000;

static uint32_t verify(const uint8_t *bytes, uint64_t len) {
    return rsmt_verify_v1(bytes, len, old_root, new_root, 1, tau, 1);
}

static void *check(void *unused) {
    (void)unused;
    assert(verify(proof, length) == RSMT_VALID);
    assert(verify(proof, length - 1) == RSMT_INVALID_ENCODING);
    return NULL;
}

static void *warm(void *unused) {
    (void)unused;
    assert(rsmt_warm_v1() == RSMT_VALID);
    return check(NULL);
}

static void load(const char *file) {
    FILE *input = fopen(file, "rb");
    assert(input);
    proof = malloc(RSMT_MAX_PROOF_BYTES);
    assert(proof);
    length = fread(proof, 1, RSMT_MAX_PROOF_BYTES, input);
    assert(length > 85 && !ferror(input) && fgetc(input) == EOF);
    assert(fclose(input) == 0);
    memcpy(new_root, proof + 41, sizeof(new_root));
}

int main(int argc, char **argv) {
    assert(argc == 2 || argc == 3);
    load(argv[1]);
    assert(rsmt_abi_version() == RSMT_ABI_V1);
    if (argc == 3) {
        size_t stack = (size_t)strtoull(argv[2], NULL, 10);
        pthread_attr_t attr;
        pthread_t thread;
        assert(pthread_attr_init(&attr) == 0);
        if (pthread_attr_setstacksize(&attr, stack) != 0) return 2;
        assert(pthread_create(&thread, &attr, warm, NULL) == 0);
        assert(pthread_join(thread, NULL) == 0);
        assert(pthread_attr_destroy(&attr) == 0);
        printf("stack_bytes=%zu passed\n", stack);
    } else {
        pthread_t threads[4];
        for (size_t i = 0; i < 4; ++i) assert(pthread_create(&threads[i], NULL, check, NULL) == 0);
        for (size_t i = 0; i < 4; ++i) assert(pthread_join(threads[i], NULL) == 0);
        assert(rsmt_warm_v1() == RSMT_VALID);
        assert(rsmt_warm_v1() == RSMT_VALID);
        assert(verify(NULL, 1) == RSMT_INVALID_ENCODING);
        assert(verify(proof, UINT64_MAX) == RSMT_INVALID_ENCODING);
        assert(verify(proof, RSMT_MAX_PROOF_BYTES + 1) == RSMT_INVALID_ENCODING);
        assert(rsmt_verify_v1(proof, length, NULL, new_root, 1, tau, 1) == RSMT_INVALID_STATEMENT);
        assert(rsmt_verify_v1(proof, length, old_root, NULL, 1, tau, 1) == RSMT_INVALID_STATEMENT);
        assert(rsmt_verify_v1(proof, length, old_root, new_root, 2, tau, 1) == RSMT_INVALID_STATEMENT);
        assert(rsmt_verify_v1(proof, length, old_root, new_root, 1, UINT64_MAX, 1) == RSMT_INVALID_STATEMENT);
        assert(rsmt_verify_v1(proof, length, old_root, new_root, 1, tau, UINT64_MAX) == RSMT_INVALID_STATEMENT);
        assert(rsmt_verify_v1(NULL, 0, old_root, old_root, 0, tau, 0) == RSMT_VALID);
        old_root[0] = 1;
        assert(verify(proof, length) == RSMT_INVALID_STATEMENT);
        old_root[0] = 0;
        proof[5] = 1;
        assert(verify(proof, length) == RSMT_UNSUPPORTED_PROFILE);
        proof[5] = 2;
        proof[86] ^= 1;
        assert(verify(proof, length) == RSMT_INVALID_PROOF);
        proof[86] ^= 1;
        for (size_t i = 0; i < 4; ++i) assert(pthread_create(&threads[i], NULL, check, NULL) == 0);
        for (size_t i = 0; i < 4; ++i) assert(pthread_join(threads[i], NULL) == 0);
        puts("C verifier checks passed");
    }
    free(proof);
    return 0;
}
