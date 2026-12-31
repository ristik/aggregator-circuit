package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../../../target/release -lverifier_c -lm -lpthread
#cgo linux LDFLAGS: -ldl
#cgo darwin LDFLAGS: -liconv
#include "rsmt.h"
*/
import "C"

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"
)

func verify(proof []byte, old, next *[32]byte, tau, n uint64) C.uint32_t {
	result := C.rsmt_verify_v1((*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(proof))), C.uint64_t(len(proof)),
		(*C.uint8_t)(unsafe.Pointer(old)), (*C.uint8_t)(unsafe.Pointer(next)), 1, C.uint64_t(tau), C.uint64_t(n))
	runtime.KeepAlive(proof)
	runtime.KeepAlive(old)
	runtime.KeepAlive(next)
	return result
}

func check(got, expected C.uint32_t) {
	if got != expected {
		panic(fmt.Sprintf("status %d, expected %d", got, expected))
	}
}

func main() {
	var vector struct {
		Proof, New string
		Tau, N     uint64
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		panic(err)
	}
	proof, err := hex.DecodeString(vector.Proof)
	if err != nil {
		panic(err)
	}
	root, err := hex.DecodeString(vector.New)
	if err != nil || len(root) != 32 {
		panic("invalid root")
	}
	old, next := [32]byte{}, [32]byte(root)
	check(C.rsmt_abi_version(), C.RSMT_ABI_V1)
	check(C.rsmt_warm_v1(), C.RSMT_VALID)
	check(verify(proof, &old, &next, vector.Tau, vector.N), C.RSMT_VALID)
	check(verify(proof, &old, &next, vector.Tau+1, vector.N), C.RSMT_INVALID_STATEMENT)
	check(verify(proof, &old, &next, vector.Tau, 1<<32+1), C.RSMT_INVALID_STATEMENT)
	check(verify(proof[:len(proof)-1], &old, &next, vector.Tau, vector.N), C.RSMT_INVALID_ENCODING)
	changed := append([]byte(nil), proof...)
	changed[86] ^= 1
	check(verify(changed, &old, &next, vector.Tau, vector.N), C.RSMT_INVALID_PROOF)
	var group sync.WaitGroup
	for range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			check(verify(proof, &old, &next, vector.Tau, vector.N), C.RSMT_VALID)
			check(verify(changed, &old, &next, vector.Tau, vector.N), C.RSMT_INVALID_PROOF)
		}()
	}
	group.Wait()
	fmt.Println("Go verifier checks passed")
}
