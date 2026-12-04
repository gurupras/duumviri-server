#ifndef BLAKE2B_H
#define BLAKE2B_H

#include <stddef.h>
#include <stdint.h>

// BLAKE2b (RFC 7693) in one call, for inputs held in memory. out_size 1..64, key_size 0..64.
void blake2b(uint8_t *out, size_t out_size, const void *key, size_t key_size, const void *data, size_t size);

#endif // BLAKE2B_H
