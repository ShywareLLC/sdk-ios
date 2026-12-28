// C ABI of the shyware-membership crate (src/ffi.rs): the zero-knowledge
// membership prover for the SDKs. Buffers come from shy_alloc and go back to
// shy_free; a result buffer is a u32 length (LE) followed by the bytes.
#pragma once
#include <stddef.h>
#include <stdint.h>

uint8_t *shy_alloc(size_t len);
void shy_free(uint8_t *p, size_t cap);
int32_t shy_verify(const uint8_t *proof, size_t proof_len, const uint8_t *root, const uint8_t *tag,
                   const uint8_t *poll, size_t poll_len, uint32_t weight, const uint8_t *msg, size_t msg_len);
int32_t shy_root(const uint8_t *leaves, size_t n, uint8_t *out32);
void shy_commitment(const uint8_t *secret, uint32_t weight, uint8_t *out32);
void shy_tag(const uint8_t *secret, const uint8_t *poll, size_t poll_len, uint8_t *out32);
uint8_t *shy_prove(const uint8_t *secret, uint32_t weight, const uint8_t *leaves, size_t n, size_t index,
                   const uint8_t *poll, size_t poll_len, const uint8_t *msg, size_t msg_len, const uint8_t *seed);

// Note transfers (src/notes.rs): hidden amounts, owned inputs, conservation.
void shy_note_point(const uint8_t *secret, uint8_t *out32);
int32_t shy_note_owner(const uint8_t *point, const uint8_t *tag, uint8_t *out32);
int32_t shy_note_value(uint64_t amount, const uint8_t *blind, uint8_t *out32);
// inputs: 104 bytes each (secret, tag, amount LE, blind); outputs: 40 bytes each (amount LE, blind).
uint8_t *shy_transfer_prove(const uint8_t *inputs, size_t n_in, const uint8_t *outputs, size_t n_out, uint64_t mint, uint64_t burn, const uint8_t *msg, size_t msg_len, const uint8_t *seed);
int32_t shy_transfer_verify(const uint8_t *proof, size_t proof_len, const uint8_t *owners, const uint8_t *ins, size_t n_in, const uint8_t *outs, size_t n_out, uint64_t mint, uint64_t burn, const uint8_t *msg, size_t msg_len);
