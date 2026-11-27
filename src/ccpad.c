#include <corecrypto/ccpad.h>
#include <corecrypto/cc.h>
#include <stdio.h>
#include <string.h>

// The largest block of the block ciphers (AES: 16 bytes)
#define PKCS7_MAX_BLOCK_SIZE 64

size_t ccpad_cts1_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}

size_t ccpad_cts1_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}
size_t ccpad_cts2_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}

size_t ccpad_cts2_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}
size_t ccpad_cts3_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}

size_t ccpad_cts3_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}

// PKCS #7 padding (RFC 5652 6.3): the last block is filled with n bytes of value n (1 <= n <= block size),
// a whole block of padding when the data is a multiple of the block size.
size_t ccpad_pkcs7_decrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                           size_t nbytes, const void *in, void *out) {
	const size_t block = cbc->block_size;
	if (nbytes == 0 || nbytes % block != 0)
		return 0;
	cccbc_update(cbc, ctx, iv, nbytes / block, in, out);
	return nbytes - ccpad_pkcs7_decode(block, (const uint8_t *) out + nbytes - block);
}

size_t ccpad_pkcs7_encrypt(const struct ccmode_cbc *cbc, cccbc_ctx *ctx, cccbc_iv *iv,
                         size_t nbytes, const void *in, void *out) {
	const size_t block = cbc->block_size;
	const size_t full = nbytes / block, rest = nbytes - full * block;
	uint8_t last[PKCS7_MAX_BLOCK_SIZE];
	if (block > sizeof(last))
		return 0;
	if (full > 0)
		cccbc_update(cbc, ctx, iv, full, in, out);
	memcpy(last, (const uint8_t *) in + full * block, rest);
	memset(last + rest, (int) (block - rest), block - rest);
	cccbc_update(cbc, ctx, iv, 1, last, (uint8_t *) out + full * block);
	cc_clear(sizeof(last), last);
	return (full + 1) * block;
}


size_t ccpad_pkcs7_ecb_decrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ecb_key,
                               size_t nbytes, const void *in, void *out) {
	const size_t block = ecb->block_size;
	if (nbytes == 0 || nbytes % block != 0)
		return 0;
	ccecb_update(ecb, ecb_key, nbytes / block, in, out);
	return nbytes - ccpad_pkcs7_decode(block, (const uint8_t *) out + nbytes - block);
}

size_t ccpad_pkcs7_ecb_encrypt(const struct ccmode_ecb *ecb, ccecb_ctx *ctx,
                             size_t nbytes, const void *in, void *out) {
	const size_t block = ecb->block_size;
	const size_t full = nbytes / block, rest = nbytes - full * block;
	uint8_t last[PKCS7_MAX_BLOCK_SIZE];
	if (block > sizeof(last))
		return 0;
	if (full > 0)
		ccecb_update(ecb, ctx, full, in, out);
	memcpy(last, (const uint8_t *) in + full * block, rest);
	memset(last + rest, (int) (block - rest), block - rest);
	ccecb_update(ecb, ctx, 1, last, (uint8_t *) out + full * block);
	cc_clear(sizeof(last), last);
	return (full + 1) * block;
}

// The number of padding bytes at the end of the last block. Invalid padding is not reported (see ccpad.h) and
// removes nothing: on macOS 27, CCCrypt decrypts a one-block ciphertext with a corrupted last byte to 16 bytes
// (notes/macos-observations/pkcs7-padding.md). The bytes are all looked at, whatever the padding, so that the
// time taken does not tell valid from invalid padding.
size_t ccpad_pkcs7_decode(const size_t block_size, const uint8_t* last_block) {
	const size_t pad = last_block[block_size - 1];
	size_t bad = (pad == 0) | (pad > block_size);
	for (size_t i = 0; i < block_size; i++) {
		// Within the padding (i >= block_size - pad), every byte must be pad.
		size_t inside = (i + pad >= block_size);
		bad |= inside & (last_block[i] != pad);
	}
	return bad ? 0 : pad;
}

size_t ccpad_xts_decrypt(const struct ccmode_xts *xts, ccxts_ctx *ctx, ccxts_tweak *tweak,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return 8;
}

void ccpad_xts_encrypt(const struct ccmode_xts *xts, ccxts_ctx *ctx, ccxts_tweak *tweak,
                       size_t nbytes, const void *in, void *out) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
}
