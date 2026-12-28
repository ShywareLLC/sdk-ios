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

// Note transfers (src/notes.rs, v4): hidden amounts, inputs named only by nullifiers, a registered device, conservation.
void shy_note_point(const uint8_t *secret, uint8_t *out32);
int32_t shy_note_owner(const uint8_t *point, const uint8_t *tag, uint8_t *out32);
int32_t shy_note_value(uint64_t amount, const uint8_t *blind, uint8_t *out32);
int32_t shy_note_nullifier(const uint8_t *wire_key, const uint8_t *tag, uint8_t *out32);
int32_t shy_note_leaf(const uint8_t *owner, const uint8_t *value, uint8_t *out32);
int32_t shy_device_leaf(const uint8_t *secret, const uint8_t *point, uint8_t *out32);
// inputs: 76 bytes each (tag, amount LE, blind, note index u32 LE); outputs: 40 bytes each (amount LE, blind).
uint8_t *shy_transfer_prove(const uint8_t *wire_key, const uint8_t *device, const uint8_t *registry, size_t n_reg, size_t reg_index, const uint8_t *notes, size_t n_notes, const uint8_t *inputs, size_t n_in, const uint8_t *outputs, size_t n_out, uint64_t mint, uint64_t burn, const uint8_t *msg, size_t msg_len, const uint8_t *seed);
int32_t shy_transfer_verify(const uint8_t *proof, size_t proof_len, const uint8_t *nullifiers, size_t n_in, const uint8_t *notes_root, const uint8_t *registry_root, const uint8_t *outs, size_t n_out, uint64_t mint, uint64_t burn, const uint8_t *msg, size_t msg_len);
