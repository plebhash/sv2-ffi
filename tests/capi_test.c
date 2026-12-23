/*
 * The C API on its own: a C program that links only libsv2_ffi and runs
 * each group of sv2_ffi.h the way a server and a miner would, with the
 * error paths a C caller relies on.  Nothing else is linked, so the library
 * can be checked wherever it is built:
 *
 *   ./test.sh          (builds the library, runs cargo test and this)
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>
#include <time.h>

#include <sv2_ffi.h>

static int failures;

#define CHECK(cond)                                                                         \
	do {                                                                                    \
		if (!(cond)) {                                                                      \
			fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);        \
			failures++;                                                                     \
		}                                                                                   \
	} while (0)

#define CHECK_EQ(a, b)                                                                      \
	do {                                                                                    \
		long long a_ = (long long)(a), b_ = (long long)(b);                                 \
		if (a_ != b_) {                                                                     \
			fprintf(stderr, "%s:%d: %s is %lld, expected %lld\n", __FILE__, __LINE__, #a, a_, b_); \
			failures++;                                                                     \
		}                                                                                   \
	} while (0)

static Sv2FfiBytes bytes(const void *p, size_t len) {
	Sv2FfiBytes b;
	b.data = (const uint8_t *)p;
	b.len = (uint32_t)len;
	return b;
}

static int bytes_eq(Sv2FfiBytes b, const void *p, size_t len) {
	return b.len == len && (len == 0 || memcmp(b.data, p, len) == 0);
}

static int str_eq(Sv2FfiBytes b, const char *s) {
	return bytes_eq(b, s, strlen(s));
}

static uint8_t authority_sk[32], authority_pk[32];
// An allocator's seed.  A server draws one from a CSPRNG for every
// allocator; the tests use a fixed one.
static const uint8_t seed[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

static void test_keys(void) {
	uint8_t pk[32], other_sk[32], other_pk[32];
	char text[SV2_FFI_AUTHORITY_BASE58_MAX];
	int n;

	CHECK_EQ(sv2_ffi_authority_keypair_generate(authority_sk, authority_pk), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_authority_pubkey(authority_sk, pk), SV2_FFI_OK);
	CHECK(memcmp(pk, authority_pk, 32) == 0);
	CHECK_EQ(sv2_ffi_authority_keypair_generate(other_sk, other_pk), SV2_FFI_OK);
	CHECK(memcmp(other_pk, authority_pk, 32) != 0);

	n = sv2_ffi_authority_pubkey_to_base58(authority_pk, text, sizeof(text));
	CHECK(n > 0 && (size_t)n == strlen(text));
	memset(pk, 0, sizeof(pk));
	CHECK_EQ(sv2_ffi_authority_pubkey_from_base58(text, pk), SV2_FFI_OK);
	CHECK(memcmp(pk, authority_pk, 32) == 0);
	CHECK_EQ(sv2_ffi_authority_pubkey_to_base58(authority_pk, text, 8), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_authority_pubkey_from_base58("9notbase58!", pk), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_authority_pubkey_from_base58(NULL, pk), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_authority_pubkey(NULL, pk), SV2_FFI_ERR_INVALID);
}

// A certificate verifies for the static key it was issued for, under the
// authority that signed it, inside its window.
static void test_certificate(void) {
	uint8_t static_sk[32], static_pk[32], other_sk[32], other_pk[32], cert[SV2_FFI_CERTIFICATE_SIZE], zero[32] = {0};
	uint8_t not_a_key[32];
	uint32_t from = 1700000000, until = from + 3600, leeway = SV2_FFI_CERTIFICATE_TIME_LEEWAY;

	CHECK_EQ(sv2_ffi_authority_keypair_generate(static_sk, static_pk), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_authority_keypair_generate(other_sk, other_pk), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, from, until, cert), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from - leeway), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, until + leeway), SV2_FFI_OK);
	// outside its window
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from - leeway - 1),
	         SV2_FFI_ERR_CERT_NOT_YET_VALID);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, until + leeway + 1), SV2_FFI_ERR_CERT_EXPIRED);
	// for another static key, or by another authority
	CHECK_EQ(sv2_ffi_certificate_verify(cert, other_pk, authority_pk, from), SV2_FFI_ERR_CERT);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, other_pk, from), SV2_FFI_ERR_CERT);
	// changed after it was signed: the signature is checked before the
	// window, so the time does not matter
	cert[2] ^= 1;
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from), SV2_FFI_ERR_CERT);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, until + 86400), SV2_FFI_ERR_CERT);
	cert[2] ^= 1;
	// another version, which is checked first
	cert[0] ^= 1;
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from), SV2_FFI_ERR_CERT_VERSION);
	// a window that ends before it starts is signed as asked, and holds no time
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, until, from, cert), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, authority_pk, from), SV2_FFI_ERR_CERT_WINDOW);
	CHECK_EQ(sv2_ffi_certificate_check_validity_window(cert, from), SV2_FFI_ERR_CERT_WINDOW);
	// the time check alone does not look at the signature
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, from, until, cert), SV2_FFI_OK);
	cert[73] ^= 1;
	CHECK_EQ(sv2_ffi_certificate_check_validity_window(cert, from), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_check_validity_window(cert, from - leeway - 1), SV2_FFI_ERR_CERT_NOT_YET_VALID);
	CHECK_EQ(sv2_ffi_certificate_check_validity_window(cert, until + leeway + 1), SV2_FFI_ERR_CERT_EXPIRED);
	CHECK_EQ(sv2_ffi_certificate_check_validity_window(NULL, from), SV2_FFI_ERR_INVALID);

	CHECK_EQ(sv2_ffi_certificate_sign(zero, static_pk, from, until, cert), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_sign(NULL, static_pk, from, until, cert), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, NULL, from, until, cert), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, from, until, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_verify(NULL, static_pk, authority_pk, from), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, NULL, authority_pk, from), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, NULL, from), SV2_FFI_ERR_INVALID);
	// 32 bytes that are no x-only public key
	memset(not_a_key, 0xff, sizeof(not_a_key));
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, not_a_key, from, until, cert), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, not_a_key, authority_pk, from), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_certificate_verify(cert, static_pk, not_a_key, from), SV2_FFI_ERR_INVALID);
}

// A responder and an initiator through the three acts: the certificate is
// valid from `signed_at` for `validity` seconds and checked at `checked_at`.
static int handshake_at(struct Sv2FfiNoise **server, struct Sv2FfiNoise **miner, const uint8_t *pinned,
                        uint32_t validity, uint32_t signed_at, uint32_t checked_at) {
	uint8_t act1[SV2_FFI_ACT1_SIZE], act2[SV2_FFI_ACT2_SIZE], static_sk[32], static_pk[32];
	uint8_t cert[SV2_FFI_CERTIFICATE_SIZE];
	int r;

	*server = *miner = NULL;
	if ((r = sv2_ffi_authority_keypair_generate(static_sk, static_pk)) != SV2_FFI_OK) return r;
	if ((r = sv2_ffi_certificate_sign(authority_sk, static_pk, signed_at, signed_at + validity, cert)) != SV2_FFI_OK)
		return r;
	*server = sv2_ffi_noise_responder_new(static_sk, cert);
	*miner = sv2_ffi_noise_initiator_new(pinned);
	if (!*server || !*miner) return SV2_FFI_ERR_INVALID;
	if ((r = sv2_ffi_noise_initiator_step0(*miner, act1)) != SV2_FFI_OK) return r;
	if ((r = sv2_ffi_noise_responder_step1(*server, act1, act2)) != SV2_FFI_OK) return r;
	return sv2_ffi_noise_initiator_step2(*miner, act2, checked_at, NULL);
}

// What a miner that pins the authority gets from a responder built from
// `static_sk` and `cert`, at `now`.
static int refused(const uint8_t *static_sk, const uint8_t *cert, uint32_t now, Sv2FfiCertificate *out) {
	uint8_t act1[SV2_FFI_ACT1_SIZE], act2[SV2_FFI_ACT2_SIZE];
	struct Sv2FfiNoise *server = sv2_ffi_noise_responder_new(static_sk, cert);
	struct Sv2FfiNoise *miner = sv2_ffi_noise_initiator_new(authority_pk);
	int r = SV2_FFI_ERR_INTERNAL;

	if (server && miner && sv2_ffi_noise_initiator_step0(miner, act1) == SV2_FFI_OK &&
	    sv2_ffi_noise_responder_step1(server, act1, act2) == SV2_FFI_OK)
		r = sv2_ffi_noise_initiator_step2(miner, act2, now, out);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	return r;
}

static int handshake(struct Sv2FfiNoise **server, struct Sv2FfiNoise **miner, const uint8_t *pinned) {
	uint32_t now = (uint32_t)time(NULL);
	return handshake_at(server, miner, pinned, 3600, now, now);
}

static void test_handshake(void) {
	struct Sv2FfiNoise *server, *miner;
	uint8_t other_sk[32], other_pk[32], act1[SV2_FFI_ACT1_SIZE], act2[SV2_FFI_ACT2_SIZE], wire[256];
	uint8_t static_sk[32], static_pk[32], zero[32] = {0}, cert[SV2_FFI_CERTIFICATE_SIZE];
	Sv2FfiCertificate accepted, untouched;
	uint8_t bad[SV2_FFI_CERTIFICATE_SIZE];
	uint32_t now = (uint32_t)time(NULL), consumed = 99;
	Sv2FfiMessage m;

	CHECK_EQ(handshake(&server, &miner, authority_pk), SV2_FFI_OK);
	CHECK(sv2_ffi_noise_is_transport(server));
	CHECK(sv2_ffi_noise_is_transport(miner));
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);

	// pinned to another authority, or checked past its validity, the
	// certificate is refused
	CHECK_EQ(sv2_ffi_authority_keypair_generate(other_sk, other_pk), SV2_FFI_OK);
	CHECK_EQ(handshake(&server, &miner, other_pk), SV2_FFI_ERR_CERT);
	CHECK(!sv2_ffi_noise_is_transport(miner));
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	CHECK_EQ(handshake_at(&server, &miner, authority_pk, 60, now, now + 3600), SV2_FFI_ERR_CERT_EXPIRED);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	CHECK_EQ(handshake_at(&server, &miner, authority_pk, 60, now + 3600, now), SV2_FFI_ERR_CERT_NOT_YET_VALID);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	// a window of one second still has the crate's leeway around it
	CHECK_EQ(handshake_at(&server, &miner, authority_pk, 0, now, now + SV2_FFI_CERTIFICATE_TIME_LEEWAY), SV2_FFI_OK);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);

	// no pinned key, a static key that is not one, a missing key or
	// certificate: no session
	CHECK_EQ(sv2_ffi_authority_keypair_generate(static_sk, static_pk), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, now, now + 3600, cert), SV2_FFI_OK);
	CHECK(sv2_ffi_noise_initiator_new(NULL) == NULL);
	CHECK(sv2_ffi_noise_responder_new(zero, cert) == NULL);
	CHECK(sv2_ffi_noise_responder_new(NULL, cert) == NULL);
	CHECK(sv2_ffi_noise_responder_new(static_sk, NULL) == NULL);
	sv2_ffi_noise_free(NULL);
	CHECK(!sv2_ffi_noise_is_transport(NULL));

	// a certificate issued for another static key is the initiator's to
	// refuse
	server = sv2_ffi_noise_responder_new(other_sk, cert);
	miner = sv2_ffi_noise_initiator_new(authority_pk);
	CHECK(server != NULL && miner != NULL);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(miner, act1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, act2), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, NULL), SV2_FFI_ERR_CERT);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);

	// a refused certificate is handed out too, with the reason and no keys
	memset(&accepted, 0xaa, sizeof(accepted));
	CHECK_EQ(refused(other_sk, cert, now, &accepted), SV2_FFI_ERR_CERT);
	CHECK(memcmp(accepted.certificate, cert, sizeof(cert)) == 0);
	CHECK_EQ(accepted.valid_from, now);
	CHECK_EQ(accepted.not_valid_after, now + 3600);
	CHECK(memcmp(accepted.static_pk, zero, 32) == 0 && memcmp(accepted.authority_pk, zero, 32) == 0);
	CHECK_EQ(refused(static_sk, cert, now + 7200, &accepted), SV2_FFI_ERR_CERT_EXPIRED);
	CHECK_EQ(accepted.not_valid_after, now + 3600);
	CHECK_EQ(refused(static_sk, cert, now - 3600, NULL), SV2_FFI_ERR_CERT_NOT_YET_VALID);
	// the responder sends whatever it was given: another version, and a
	// window that ends before it starts
	memcpy(bad, cert, sizeof(bad));
	bad[0] ^= 1;
	CHECK_EQ(refused(static_sk, bad, now, &accepted), SV2_FFI_ERR_CERT_VERSION);
	CHECK_EQ(accepted.version, 1);
	CHECK_EQ(sv2_ffi_certificate_sign(authority_sk, static_pk, now + 3600, now, bad), SV2_FFI_OK);
	CHECK_EQ(refused(static_sk, bad, now, NULL), SV2_FFI_ERR_CERT_WINDOW);

	// a responder that signs its own certificate, for development
	server = sv2_ffi_noise_responder_new_with_authority(authority_sk, 3600, now);
	miner = sv2_ffi_noise_initiator_new(authority_pk);
	CHECK(server != NULL && miner != NULL);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(miner, act1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, act2), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, &accepted), SV2_FFI_OK);
	CHECK_EQ(accepted.valid_from, now);
	CHECK_EQ(accepted.not_valid_after, now + 3600);
	CHECK(sv2_ffi_noise_is_transport(server) && sv2_ffi_noise_is_transport(miner));
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	CHECK(sv2_ffi_noise_responder_new_with_authority(zero, 3600, now) == NULL);
	CHECK(sv2_ffi_noise_responder_new_with_authority(NULL, 3600, now) == NULL);

	// each step only in its place, and no message before the handshake
	server = sv2_ffi_noise_responder_new(static_sk, cert);
	miner = sv2_ffi_noise_initiator_new(authority_pk);
	CHECK(server != NULL && miner != NULL);
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SETUP_CONNECTION_SUCCESS;
	CHECK_EQ(sv2_ffi_noise_encode(miner, &m, wire, sizeof(wire)), SV2_FFI_ERR_STATE);
	consumed = 99;
	CHECK_EQ(sv2_ffi_noise_try_decode(server, wire, 10, &consumed, &m), SV2_FFI_ERR_STATE);
	CHECK_EQ(consumed, 0);
	CHECK_EQ(sv2_ffi_noise_read_len(server), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_read_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(server, act1), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(miner, act1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(miner, act1), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_responder_step1(miner, act1, act2), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_responder_step1(NULL, act1, act2), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, NULL, act2), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(server, act2, now, NULL), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, act2), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, act2), SV2_FFI_ERR_STATE);
	// the certificate the miner accepted is the one the server was given
	memset(&accepted, 0, sizeof(accepted));
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, &accepted), SV2_FFI_OK);
	CHECK(memcmp(accepted.certificate, cert, sizeof(cert)) == 0);
	CHECK(memcmp(accepted.static_pk, static_pk, 32) == 0);
	CHECK(memcmp(accepted.authority_pk, authority_pk, 32) == 0);
	CHECK_EQ(accepted.version, 0);
	CHECK_EQ(accepted.valid_from, now);
	CHECK_EQ(accepted.not_valid_after, now + 3600);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, NULL), SV2_FFI_ERR_STATE);
	// a return that is not about the certificate leaves the record alone:
	// a step out of place, and an act 2 that was tampered with
	memset(&accepted, 0xaa, sizeof(accepted));
	memset(&untouched, 0xaa, sizeof(untouched));
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, &accepted), SV2_FFI_ERR_STATE);
	CHECK(memcmp(&accepted, &untouched, sizeof(accepted)) == 0);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	server = sv2_ffi_noise_responder_new(static_sk, cert);
	miner = sv2_ffi_noise_initiator_new(authority_pk);
	CHECK(server != NULL && miner != NULL);
	CHECK_EQ(sv2_ffi_noise_initiator_step0(miner, act1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_noise_responder_step1(server, act1, act2), SV2_FFI_OK);
	act2[SV2_FFI_ACT2_SIZE - 1] ^= 1;
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, act2, now, &accepted), SV2_FFI_ERR_CRYPTO);
	CHECK(memcmp(&accepted, &untouched, sizeof(accepted)) == 0);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(NULL, act2, now, &accepted), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_initiator_step2(miner, NULL, now, &accepted), SV2_FFI_ERR_INVALID);
	CHECK(memcmp(&accepted, &untouched, sizeof(accepted)) == 0);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
}

// Encode `m` on `from` and hand the wire bytes to `to` in pieces of `step`
// bytes; returns what the last try_decode returned, with the record in
// `back`.
static int send_msg(struct Sv2FfiNoise *from, struct Sv2FfiNoise *to, const Sv2FfiMessage *m, uint32_t step,
                    int tamper, Sv2FfiMessage *back) {
	int size = sv2_ffi_noise_encoded_size(m), n, r = SV2_FFI_NEED_MORE;
	uint32_t off = 0;
	uint8_t *wire;

	if (size < 0) return size;
	wire = malloc((size_t)size);
	if (!wire) return SV2_FFI_ERR_OVERFLOW;
	n = sv2_ffi_noise_encode(from, m, wire, (uint32_t)size);
	if (n != size) {
		free(wire);
		return n < 0 ? n : SV2_FFI_ERR_INVALID;
	}
	if (tamper) wire[n - 1] ^= 1;
	while (off < (uint32_t)n && r == SV2_FFI_NEED_MORE) {
		uint32_t piece = (uint32_t)n - off < step ? (uint32_t)n - off : step, consumed = 0;
		r = sv2_ffi_noise_try_decode(to, wire + off, piece, &consumed, back);
		off += consumed;
		if (r == SV2_FFI_NEED_MORE && consumed != piece) r = SV2_FFI_ERR_STATE;
	}
	// a message ends where its bytes do
	if (r == SV2_FFI_OK && off != (uint32_t)n) r = SV2_FFI_ERR_STATE;
	free(wire);
	return r;
}

static void test_transport_and_messages(void) {
	struct Sv2FfiNoise *server, *miner;
	uint8_t wire[4096], target[32], path[2 * 32], prefix[300], suffix[40], outputs[60];
	static const uint8_t ids[] = {7, 0, 0, 0, 9, 0, 0, 0, 0xff, 0xff, 0xff, 0xff};
	Sv2FfiMessage m, back;
	uint32_t consumed;
	int a, b;

	CHECK_EQ(handshake(&server, &miner, authority_pk), SV2_FFI_OK);

	// SetupConnection, miner to server, fed a byte at a time
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SETUP_CONNECTION;
	m.u.setup_connection.protocol = 0;
	m.u.setup_connection.min_version = 2;
	m.u.setup_connection.max_version = 2;
	m.u.setup_connection.flags = 1;
	m.u.setup_connection.endpoint_host = bytes("pool.example.org", 16);
	m.u.setup_connection.endpoint_port = 3336;
	m.u.setup_connection.vendor = bytes("capi_test", 9);
	m.u.setup_connection.hardware_version = bytes("", 0);
	m.u.setup_connection.firmware = bytes("1.0", 3);
	m.u.setup_connection.device_id = bytes("", 0);
	CHECK_EQ(send_msg(miner, server, &m, 1, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SETUP_CONNECTION);
	CHECK_EQ(back.u.setup_connection.endpoint_port, 3336);
	CHECK(str_eq(back.u.setup_connection.vendor, "capi_test"));
	CHECK(str_eq(back.u.setup_connection.endpoint_host, "pool.example.org"));
	// a protocol the crates have no name for goes through as it is: it is
	// the server's to refuse
	m.u.setup_connection.protocol = 3;
	CHECK_EQ(send_msg(miner, server, &m, 4096, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SETUP_CONNECTION);
	CHECK_EQ(back.u.setup_connection.protocol, 3);
	m.u.setup_connection.protocol = 0;

	// what the encoder refuses leaves the session as it was
	CHECK_EQ(sv2_ffi_noise_encode(miner, &m, wire, 10), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_noise_encode(miner, NULL, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &m, NULL, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encode(NULL, &m, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encoded_size(NULL), SV2_FFI_ERR_INVALID);
	back = m;
	back.msg_type = 0x7f;
	CHECK_EQ(sv2_ffi_noise_encoded_size(&back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &back, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	back = m;
	back.u.setup_connection.vendor = bytes(NULL, 5);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &back, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	// a string holds printable ASCII alone
	back.u.setup_connection.vendor = bytes("\x7f", 1);
	CHECK_EQ(sv2_ffi_noise_encoded_size(&back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &back, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	back.u.setup_connection.vendor = bytes("caf\xc3\xa9", 5);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &back, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_noise_is_transport(miner));
	m.msg_type = SV2_FFI_MSG_OPEN_STANDARD_MINING_CHANNEL;
	memset(&m.u.open_standard_mining_channel, 0, sizeof(m.u.open_standard_mining_channel));
	m.u.open_standard_mining_channel.user_identity = bytes("worker", 6);
	m.u.open_standard_mining_channel.nominal_hash_rate = -1.0f;
	CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_noise_encode(miner, &m, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	// and so does what the decoder refuses; empty input needs more
	consumed = 99;
	CHECK_EQ(sv2_ffi_noise_try_decode(server, NULL, 0, &consumed, &back), SV2_FFI_NEED_MORE);
	CHECK_EQ(consumed, 0);
	// between frames the decoder is missing an encrypted header
	CHECK_EQ(sv2_ffi_noise_read_len(server), 6 + 16);
	CHECK_EQ(sv2_ffi_noise_try_decode(server, wire, 3, &consumed, &back), SV2_FFI_NEED_MORE);
	CHECK_EQ(sv2_ffi_noise_read_len(server), 6 + 16 - 3);
	CHECK_EQ(sv2_ffi_noise_try_decode(server, wire + 3, 6 + 16 - 3, &consumed, &back), SV2_FFI_ERR_CRYPTO);
	CHECK_EQ(sv2_ffi_noise_read_len(server), SV2_FFI_ERR_STATE);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
	CHECK_EQ(handshake(&server, &miner, authority_pk), SV2_FFI_OK);
	// a NULL argument uses nothing, and *consumed says so
	consumed = 99;
	CHECK_EQ(sv2_ffi_noise_try_decode(server, NULL, 10, &consumed, &back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(consumed, 0);
	CHECK_EQ(sv2_ffi_noise_try_decode(server, wire, 10, NULL, &back), SV2_FFI_ERR_INVALID);
	consumed = 99;
	CHECK_EQ(sv2_ffi_noise_try_decode(server, wire, 10, &consumed, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(consumed, 0);
	consumed = 99;
	CHECK_EQ(sv2_ffi_noise_try_decode(NULL, wire, 10, &consumed, &back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(consumed, 0);
	CHECK(sv2_ffi_noise_is_transport(server));

	// a template distribution message and a job declaration one, with
	// their lists: transactions as on the wire, and 32 byte hashes
	{
		static const uint8_t txs[] = {3, 0, 0, 0xaa, 0xbb, 0xcc, 0, 0, 0};
		uint8_t wtxids[64];

		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_REQUEST_TRANSACTION_DATA_SUCCESS;
		m.u.request_transaction_data_success.template_id = 7;
		m.u.request_transaction_data_success.excess_data = bytes("x", 1);
		m.u.request_transaction_data_success.transaction_list_count = 2;
		m.u.request_transaction_data_success.transaction_list = bytes(txs, sizeof(txs));
		CHECK_EQ(send_msg(server, miner, &m, 4096, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_REQUEST_TRANSACTION_DATA_SUCCESS);
		CHECK_EQ(back.u.request_transaction_data_success.template_id, 7);
		CHECK_EQ(back.u.request_transaction_data_success.transaction_list_count, 2);
		CHECK_EQ(back.u.request_transaction_data_success.transaction_list.len, sizeof(txs));
		CHECK(memcmp(back.u.request_transaction_data_success.transaction_list.data, txs, sizeof(txs)) == 0);
		// a count the bytes do not hold is refused
		m.u.request_transaction_data_success.transaction_list_count = 3;
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);

		memset(wtxids, 0x5a, sizeof(wtxids));
		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_DECLARE_MINING_JOB;
		m.u.declare_mining_job.request_id = 2;
		m.u.declare_mining_job.mining_job_token = bytes("tok", 3);
		m.u.declare_mining_job.version = 0x20000000;
		m.u.declare_mining_job.coinbase_tx_prefix = bytes(wtxids, 40);
		m.u.declare_mining_job.coinbase_tx_suffix = bytes(wtxids, 20);
		m.u.declare_mining_job.wtxid_list_count = 2;
		m.u.declare_mining_job.wtxid_list = bytes(wtxids, sizeof(wtxids));
		m.u.declare_mining_job.excess_data = bytes(NULL, 0);
		CHECK_EQ(send_msg(miner, server, &m, 1, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_DECLARE_MINING_JOB);
		CHECK_EQ(back.u.declare_mining_job.wtxid_list_count, 2);
		CHECK(memcmp(back.u.declare_mining_job.wtxid_list.data, wtxids, sizeof(wtxids)) == 0);
		CHECK(str_eq(back.u.declare_mining_job.mining_job_token, "tok"));
		m.u.declare_mining_job.wtxid_list_count = 3;
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
		// a token longer than its field
		m.u.declare_mining_job.wtxid_list_count = 2;
		{
			static const uint8_t token[256] = {'a'};

			m.u.declare_mining_job.mining_job_token = bytes(token, sizeof(token));
			CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
		}
	}
	// the other lists: positions of 2 bytes each, transactions again, a
	// merkle path, and each of them empty
	{
		static const uint8_t positions[] = {1, 0, 5, 0};
		static const uint8_t txs[] = {1, 0, 0, 0xaa, 2, 0, 0, 0xbb, 0xcc};
		uint8_t path[64];

		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_PROVIDE_MISSING_TRANSACTIONS;
		m.u.provide_missing_transactions.request_id = 3;
		m.u.provide_missing_transactions.unknown_tx_position_list_count = 2;
		m.u.provide_missing_transactions.unknown_tx_position_list = bytes(positions, sizeof(positions));
		CHECK_EQ(send_msg(server, miner, &m, 3, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_PROVIDE_MISSING_TRANSACTIONS);
		CHECK_EQ(back.u.provide_missing_transactions.request_id, 3);
		CHECK_EQ(back.u.provide_missing_transactions.unknown_tx_position_list_count, 2);
		CHECK(bytes_eq(back.u.provide_missing_transactions.unknown_tx_position_list, positions, sizeof(positions)));
		m.u.provide_missing_transactions.unknown_tx_position_list_count = 3;
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
		m.u.provide_missing_transactions.unknown_tx_position_list_count = 0;
		m.u.provide_missing_transactions.unknown_tx_position_list = bytes(NULL, 0);
		CHECK_EQ(send_msg(server, miner, &m, 4096, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.u.provide_missing_transactions.unknown_tx_position_list_count, 0);
		CHECK(back.u.provide_missing_transactions.unknown_tx_position_list.len == 0 &&
		      back.u.provide_missing_transactions.unknown_tx_position_list.data != NULL);

		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_PROVIDE_MISSING_TRANSACTIONS_SUCCESS;
		m.u.provide_missing_transactions_success.request_id = 3;
		m.u.provide_missing_transactions_success.transaction_list_count = 2;
		m.u.provide_missing_transactions_success.transaction_list = bytes(txs, sizeof(txs));
		CHECK_EQ(send_msg(miner, server, &m, 2, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_PROVIDE_MISSING_TRANSACTIONS_SUCCESS);
		CHECK_EQ(back.u.provide_missing_transactions_success.transaction_list_count, 2);
		CHECK(bytes_eq(back.u.provide_missing_transactions_success.transaction_list, txs, sizeof(txs)));
		// a transaction that says it is longer than what is left
		m.u.provide_missing_transactions_success.transaction_list = bytes(txs, sizeof(txs) - 1);
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
		m.u.provide_missing_transactions_success.transaction_list_count = 0;
		m.u.provide_missing_transactions_success.transaction_list = bytes(NULL, 0);
		CHECK_EQ(send_msg(miner, server, &m, 4096, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.u.provide_missing_transactions_success.transaction_list_count, 0);
		CHECK(back.u.provide_missing_transactions_success.transaction_list.data != NULL);

		memset(path, 0x6b, sizeof(path));
		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_NEW_TEMPLATE;
		m.u.new_template.template_id = 4;
		m.u.new_template.future_template = true;
		m.u.new_template.coinbase_prefix = bytes("\x52", 1);
		m.u.new_template.coinbase_tx_outputs_count = 1;
		m.u.new_template.coinbase_tx_outputs = bytes(txs, sizeof(txs));
		m.u.new_template.merkle_path_count = 2;
		m.u.new_template.merkle_path = bytes(path, sizeof(path));
		CHECK_EQ(send_msg(server, miner, &m, 7, 0, &back), SV2_FFI_OK);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_NEW_TEMPLATE);
		CHECK(back.u.new_template.template_id == 4 && back.u.new_template.future_template);
		CHECK_EQ(back.u.new_template.merkle_path_count, 2);
		CHECK(bytes_eq(back.u.new_template.merkle_path, path, sizeof(path)));
		CHECK(bytes_eq(back.u.new_template.coinbase_tx_outputs, txs, sizeof(txs)));
		m.u.new_template.merkle_path_count = 3;
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);

		// a string that is not printable ASCII
		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_ALLOCATE_MINING_JOB_TOKEN;
		m.u.allocate_mining_job_token.user_identifier = bytes("\xff", 1);
		CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
	}

	// SetTarget, server to miner, in one piece
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_TARGET;
	m.u.set_target.channel_id = 7;
	memset(target, 0xff, 32);
	target[31] = 0x00;
	memcpy(m.u.set_target.target, target, 32);
	CHECK_EQ(send_msg(server, miner, &m, 4096, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_TARGET);
	CHECK_EQ(back.u.set_target.channel_id, 7);
	CHECK(memcmp(back.u.set_target.target, target, 32) == 0);

	// the two records whose byte ranges the library computes: a merkle
	// path and a list of channel ids
	memset(path, 0x5a, sizeof(path));
	path[32] = 0xa5;
	memset(prefix, 1, sizeof(prefix));
	memset(suffix, 2, sizeof(suffix));
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_NEW_EXTENDED_MINING_JOB;
	m.u.new_extended_mining_job.channel_id = 7;
	m.u.new_extended_mining_job.job_id = 3;
	m.u.new_extended_mining_job.version = 0x20000000;
	m.u.new_extended_mining_job.version_rolling_allowed = true;
	m.u.new_extended_mining_job.merkle_path_count = 2;
	m.u.new_extended_mining_job.merkle_path = bytes(path, sizeof(path));
	m.u.new_extended_mining_job.coinbase_tx_prefix = bytes(prefix, sizeof(prefix));
	m.u.new_extended_mining_job.coinbase_tx_suffix = bytes(suffix, sizeof(suffix));
	CHECK_EQ(send_msg(server, miner, &m, 7, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_NEW_EXTENDED_MINING_JOB);
	CHECK(!back.u.new_extended_mining_job.has_ntime_start);
	CHECK_EQ(back.u.new_extended_mining_job.merkle_path_count, 2);
	CHECK(bytes_eq(back.u.new_extended_mining_job.merkle_path, path, sizeof(path)));
	CHECK(bytes_eq(back.u.new_extended_mining_job.coinbase_tx_prefix, prefix, sizeof(prefix)));
	CHECK(bytes_eq(back.u.new_extended_mining_job.coinbase_tx_suffix, suffix, sizeof(suffix)));
	// a path that does not match its count is refused
	m.u.new_extended_mining_job.merkle_path_count = 3;
	CHECK_EQ(sv2_ffi_noise_encoded_size(&m), SV2_FFI_ERR_INVALID);
	// a job with only the coinbase: an empty path encodes from NULL and
	// decodes to a pointer memcpy takes
	m.u.new_extended_mining_job.merkle_path_count = 0;
	m.u.new_extended_mining_job.merkle_path = bytes(NULL, 0);
	CHECK_EQ(send_msg(server, miner, &m, 4096, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.u.new_extended_mining_job.merkle_path_count, 0);
	CHECK_EQ(back.u.new_extended_mining_job.merkle_path.len, 0);
	CHECK(back.u.new_extended_mining_job.merkle_path.data != NULL);
	memcpy(path, back.u.new_extended_mining_job.merkle_path.data, back.u.new_extended_mining_job.merkle_path.len);

	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_GROUP_CHANNEL;
	m.u.set_group_channel.group_channel_id = 1;
	m.u.set_group_channel.channel_ids_count = 3;
	m.u.set_group_channel.channel_ids = bytes(ids, sizeof(ids));
	CHECK_EQ(send_msg(server, miner, &m, 4096, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_GROUP_CHANNEL);
	CHECK_EQ(back.u.set_group_channel.channel_ids_count, 3);
	CHECK(bytes_eq(back.u.set_group_channel.channel_ids, ids, sizeof(ids)));

	// SetCustomMiningJob, miner (a job declarator client) to server
	memset(outputs, 4, sizeof(outputs));
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_CUSTOM_MINING_JOB;
	m.u.set_custom_mining_job.channel_id = 7;
	m.u.set_custom_mining_job.request_id = 11;
	m.u.set_custom_mining_job.token = bytes("token", 5);
	m.u.set_custom_mining_job.version = 0x20000000;
	memcpy(m.u.set_custom_mining_job.prev_hash, target, 32);
	m.u.set_custom_mining_job.ntime_start = 1700000000;
	m.u.set_custom_mining_job.nbits = 0x1d00ffff;
	m.u.set_custom_mining_job.coinbase_tx_version = 2;
	m.u.set_custom_mining_job.coinbase_prefix = bytes("\x03\x10\x20\x30", 4);
	m.u.set_custom_mining_job.coinbase_tx_input_n_sequence = 0xffffffff;
	m.u.set_custom_mining_job.coinbase_tx_outputs = bytes(outputs, sizeof(outputs));
	m.u.set_custom_mining_job.merkle_path_count = 2;
	m.u.set_custom_mining_job.merkle_path = bytes(path, sizeof(path));
	CHECK_EQ(send_msg(miner, server, &m, 13, 0, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_CUSTOM_MINING_JOB);
	CHECK_EQ(back.u.set_custom_mining_job.request_id, 11);
	CHECK(str_eq(back.u.set_custom_mining_job.token, "token"));
	CHECK(bytes_eq(back.u.set_custom_mining_job.coinbase_tx_outputs, outputs, sizeof(outputs)));
	CHECK(bytes_eq(back.u.set_custom_mining_job.merkle_path, path, sizeof(path)));

	// two messages in one read: the first leaves the second's bytes
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_SUCCESS;
	m.u.set_custom_mining_job_success.channel_id = 7;
	m.u.set_custom_mining_job_success.request_id = 11;
	m.u.set_custom_mining_job_success.job_id = 4;
	a = sv2_ffi_noise_encode(server, &m, wire, sizeof(wire));
	CHECK(a > 0);
	m.msg_type = SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_ERROR;
	m.u.set_custom_mining_job_error.channel_id = 7;
	m.u.set_custom_mining_job_error.request_id = 12;
	m.u.set_custom_mining_job_error.error_code = bytes("invalid-mining-job-token", 24);
	b = a > 0 ? sv2_ffi_noise_encode(server, &m, wire + a, sizeof(wire) - (uint32_t)a) : -1;
	CHECK(b > 0);
	if (a > 0 && b > 0) {
		CHECK_EQ(sv2_ffi_noise_try_decode(miner, wire, (uint32_t)(a + b), &consumed, &back), SV2_FFI_OK);
		CHECK_EQ(consumed, a);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_SUCCESS);
		CHECK_EQ(back.u.set_custom_mining_job_success.job_id, 4);
		CHECK_EQ(sv2_ffi_noise_try_decode(miner, wire + a, (uint32_t)b, &consumed, &back), SV2_FFI_OK);
		CHECK_EQ(consumed, b);
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_ERROR);
		CHECK(str_eq(back.u.set_custom_mining_job_error.error_code, "invalid-mining-job-token"));
	}
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);

	// a flipped bit on the wire fails the tag and ends the session: nothing
	// works on it after that
	CHECK_EQ(handshake(&server, &miner, authority_pk), SV2_FFI_OK);
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_TARGET;
	CHECK_EQ(send_msg(server, miner, &m, 4096, 1, &back), SV2_FFI_ERR_CRYPTO);
	CHECK(!sv2_ffi_noise_is_transport(miner));
	CHECK_EQ(sv2_ffi_noise_encode(miner, &m, wire, sizeof(wire)), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_noise_try_decode(miner, wire, 30, &consumed, &back), SV2_FFI_ERR_STATE);
	sv2_ffi_noise_free(server);
	sv2_ffi_noise_free(miner);
}

// What a server does to open a channel: allocate a prefix, open the channel
// with it, and free the prefix object the channel has emptied.
static struct Sv2FfiExtendedChannel *ext_new(struct Sv2FfiExtranonceAllocator *a, const Sv2FfiChannelOpen *o,
                                             int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p =
	    sv2_ffi_extranonce_allocator_allocate_extended(a, o ? o->rollable_extranonce_size : 0, status);
	struct Sv2FfiExtendedChannel *ch = p ? sv2_ffi_extended_channel_new(p, o, status) : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static struct Sv2FfiStandardChannel *std_new(struct Sv2FfiExtranonceAllocator *a, const Sv2FfiChannelOpen *o,
                                             int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_allocator_allocate_standard(a, status);
	struct Sv2FfiStandardChannel *ch = p ? sv2_ffi_standard_channel_new(p, o, status) : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static struct Sv2FfiExtendedChannel *ext_new_jdc(struct Sv2FfiExtranonceAllocator *a, const Sv2FfiChannelOpen *o,
                                                 bool has_pool_tag, const uint8_t *miner_tag, uint32_t miner_tag_len,
                                                 int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p =
	    sv2_ffi_extranonce_allocator_allocate_extended(a, o ? o->rollable_extranonce_size : 0, status);
	struct Sv2FfiExtendedChannel *ch =
	    p ? sv2_ffi_extended_channel_new_for_job_declaration_client(p, o, has_pool_tag, miner_tag, miner_tag_len, status)
	      : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static struct Sv2FfiStandardChannel *std_new_jdc(struct Sv2FfiExtranonceAllocator *a, const Sv2FfiChannelOpen *o,
                                                 bool has_pool_tag, const uint8_t *miner_tag, uint32_t miner_tag_len,
                                                 int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_allocator_allocate_standard(a, status);
	struct Sv2FfiStandardChannel *ch =
	    p ? sv2_ffi_standard_channel_new_for_job_declaration_client(p, o, has_pool_tag, miner_tag, miner_tag_len, status)
	      : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

// SetExtranoncePrefix on a server channel: a new prefix from `a`, for the
// rollable bytes the channel has.
static int32_t ext_rotate(struct Sv2FfiExtendedChannel *ch, struct Sv2FfiExtranonceAllocator *a) {
	int32_t status = sv2_ffi_extended_channel_rollable_extranonce_size(ch);
	struct Sv2FfiExtranoncePrefix *p;
	if (status < 0) return status;
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, (uint32_t)status, &status);
	if (p) status = sv2_ffi_extended_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

static int32_t std_rotate(struct Sv2FfiStandardChannel *ch, struct Sv2FfiExtranonceAllocator *a) {
	int32_t status = SV2_FFI_ERR_INVALID;
	struct Sv2FfiExtranoncePrefix *p = ch ? sv2_ffi_extranonce_allocator_allocate_standard(a, &status) : NULL;
	if (p) status = sv2_ffi_standard_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

// A prebuilt job for a standard channel, and the merkle root the crate
// computed for it, which the job's record has.
static int32_t std_prebuilt(struct Sv2FfiStandardChannel *ch, const Sv2FfiPrebuiltJob *job, uint32_t *job_id,
                            uint8_t *root) {
	Sv2FfiServerStandardJob rec;
	uint8_t buf[512];
	int32_t r = sv2_ffi_standard_channel_prebuilt_job(ch, job, job_id);
	if (r != SV2_FFI_OK) return r;
	r = job->has_ntime_start ? sv2_ffi_standard_channel_active_job(ch, &rec, buf, sizeof(buf), NULL)
	                         : sv2_ffi_standard_channel_future_job(ch, *job_id, &rec, buf, sizeof(buf), NULL);
	if (r == SV2_FFI_OK) memcpy(root, rec.merkle_root, 32);
	return r;
}

// A copy of the group's job `job_id`, its active job or one of its future
// ones, as an object.
static struct Sv2FfiExtendedJob *group_job_clone(const struct Sv2FfiGroupChannel *grp, uint32_t job_id, int32_t *status) {
	struct Sv2FfiExtendedJob *job = sv2_ffi_group_channel_future_job_clone(grp, job_id, status);
	Sv2FfiServerExtendedJob rec;
	uint8_t buf[1024];
	if (job || *status != SV2_FFI_ERR_CH_JOB_ID) return job;
	job = sv2_ffi_group_channel_active_job_clone(grp, status);
	if (job && (sv2_ffi_extended_job_record(job, &rec, buf, sizeof(buf), NULL) != SV2_FFI_OK || rec.job_id != job_id)) {
		sv2_ffi_extended_job_free(job);
		job = NULL;
		*status = SV2_FFI_ERR_CH_JOB_ID;
	}
	return job;
}

// What a server does with a job it sent to a group channel: hand a copy to
// each member.
static int32_t ext_group_job(struct Sv2FfiExtendedChannel *ch, const struct Sv2FfiGroupChannel *grp, uint32_t job_id) {
	int32_t status = 99;
	struct Sv2FfiExtendedJob *job = group_job_clone(grp, job_id, &status);
	if (job) status = sv2_ffi_extended_channel_on_group_channel_job(ch, job);
	sv2_ffi_extended_job_free(job);
	return status;
}

static int32_t std_group_job(struct Sv2FfiStandardChannel *ch, const struct Sv2FfiGroupChannel *grp, uint32_t job_id) {
	int32_t status = 99;
	struct Sv2FfiExtendedJob *job = group_job_clone(grp, job_id, &status);
	if (job) status = sv2_ffi_standard_channel_on_group_channel_job(ch, job);
	sv2_ffi_extended_job_free(job);
	return status;
}

// What a miner does: open a client channel with the prefix bytes of the
// Success message, here `cli_pfx`.
static Sv2FfiBytes cli_pfx;

static struct Sv2FfiClientExtendedChannel *cli_ext_new(const Sv2FfiClientChannelOpen *o, int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_prefix_from_wire(cli_pfx.data, (uint32_t)cli_pfx.len, NULL);
	struct Sv2FfiClientExtendedChannel *ch = sv2_ffi_client_extended_channel_new(p, o, status);
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static struct Sv2FfiClientStandardChannel *cli_std_new(const Sv2FfiClientChannelOpen *o, int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_prefix_from_wire(cli_pfx.data, (uint32_t)cli_pfx.len, NULL);
	struct Sv2FfiClientStandardChannel *ch = sv2_ffi_client_standard_channel_new(p, o, status);
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

// SetExtranoncePrefix on a client channel, with the bytes of the message
static int32_t cli_ext_set(struct Sv2FfiClientExtendedChannel *ch, const uint8_t *prefix, uint32_t len) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_prefix_from_wire(prefix, len, NULL);
	int32_t status = sv2_ffi_client_extended_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

static int32_t cli_std_set(struct Sv2FfiClientStandardChannel *ch, const uint8_t *prefix, uint32_t len) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_prefix_from_wire(prefix, len, NULL);
	int32_t status = sv2_ffi_client_standard_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

// A proxy's client channel: its prefix comes from the allocator the proxy
// keeps under the prefix its upstream gave.
static struct Sv2FfiClientExtendedChannel *cli_ext_sub(struct Sv2FfiExtranonceAllocator *a,
                                                       const Sv2FfiClientChannelOpen *o, int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_allocator_allocate_extended(a, o ? o->extranonce_size : 0, status);
	struct Sv2FfiClientExtendedChannel *ch = p ? sv2_ffi_client_extended_channel_new(p, o, status) : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static struct Sv2FfiClientStandardChannel *cli_std_sub(struct Sv2FfiExtranonceAllocator *a,
                                                       const Sv2FfiClientChannelOpen *o, int32_t *status) {
	struct Sv2FfiExtranoncePrefix *p = sv2_ffi_extranonce_allocator_allocate_standard(a, status);
	struct Sv2FfiClientStandardChannel *ch = p ? sv2_ffi_client_standard_channel_new(p, o, status) : NULL;
	sv2_ffi_extranonce_prefix_free(p);
	return ch;
}

static int32_t cli_ext_rotate(struct Sv2FfiClientExtendedChannel *ch, struct Sv2FfiExtranonceAllocator *a) {
	int32_t status = sv2_ffi_client_extended_channel_rollable_extranonce_size(ch);
	struct Sv2FfiExtranoncePrefix *p;
	if (status < 0) return status;
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, (uint32_t)status, &status);
	if (p) status = sv2_ffi_client_extended_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

static int32_t cli_std_rotate(struct Sv2FfiClientStandardChannel *ch, struct Sv2FfiExtranonceAllocator *a) {
	int32_t status = SV2_FFI_ERR_INVALID;
	struct Sv2FfiExtranoncePrefix *p = ch ? sv2_ffi_extranonce_allocator_allocate_standard(a, &status) : NULL;
	if (p) status = sv2_ffi_client_standard_channel_set_extranonce_prefix(ch, p);
	sv2_ffi_extranonce_prefix_free(p);
	return status;
}

// A coinbase around a 12 byte extranonce slot in its scriptSig, split at
// the slot (the same one as the crate's own channel tests).
static const uint8_t cb_prefix[] = {
	1, 0, 0, 0, 1,                                                                         // version, one input
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // prevout hash
	0xff, 0xff, 0xff, 0xff,                                                                // prevout index
	16, 3, 0x10, 0x20, 0x30,                                                               // scriptSig: height push, then the slot
};
static const uint8_t cb_suffix[] = {
	0xff, 0xff, 0xff, 0xff,          // sequence
	1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x51, // one output
	0, 0, 0, 0,                      // lock time
};

static void test_channels(void) {
	static const uint8_t local[] = {0xaa, 0xbb};
	uint8_t easy[32], prefix[32], target[32], derived[32], hash[32], zero[32] = {0}, long_extranonce[33] = {0};
	uint8_t extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8}, tip[32] = {1}, coinbase[512];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ch;
	Sv2FfiChannelOpen o;
	Sv2FfiPrebuiltJob job;
	Sv2FfiSubmitSharesExtended share;
	Sv2FfiShareAccounting acc;
	Sv2FfiBytes code;
	uint32_t job_id = 0, coinbase_len = 99;
	size_t block_len = sizeof(cb_prefix) + 4 + sizeof(extranonce) + sizeof(cb_suffix);
	int32_t status = 99, r = 0;
	bool changed = false;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_rollable_size(a), 8);
	CHECK(sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 0, 0, seed, NULL) == NULL);

	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	o.max_past_jobs = 4;
	// a share rate that gives no target is refused at open
	o.expected_shares_per_minute = 0.0f;
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_NOMINAL_HASHRATE);
	o.expected_shares_per_minute = 8.0f;
	ch = ext_new(a, &o, &status);
	CHECK(ch != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!ch) {
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ch, prefix, sizeof(prefix)), 4);
	CHECK(memcmp(prefix, local, sizeof(local)) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ch, prefix, 2), SV2_FFI_ERR_OVERFLOW);
	// the target the crate derived from the hashrate, which the open's
	// Success carries
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, derived), SV2_FFI_OK);
	CHECK(memcmp(derived, zero, 32) != 0 && memcmp(derived, easy, 32) != 0);
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_target(NULL, derived), SV2_FFI_ERR_INVALID);
	// UpdateChannel: a thousand times the hashrate gives a target of its
	// own, the one the SetTarget after it carries
	CHECK_EQ(sv2_ffi_extended_channel_update(ch, 1.0e9f, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, derived, 32) != 0 && memcmp(target, zero, 32) != 0);
	// a hashrate of the server's own vardiff keeps the max target
	CHECK_EQ(sv2_ffi_extended_channel_update(ch, 2.0e9f, NULL), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_requested_max_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_update(NULL, 1.0e9f, NULL), SV2_FFI_ERR_INVALID);
	// until a SetTarget of the server's own
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ch, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ch, zero), SV2_FFI_ERR_CH_TARGET);

	// a future job, activated by SetNewPrevHash
	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ch, &job, &job_id), SV2_FFI_OK);
	CHECK(job_id != 0);
	CHECK_EQ(sv2_ffi_extended_channel_job_target(ch, job_id, target), SV2_FFI_ERR_CH_JOB_ID);
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, zero), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(ch, job_id + 1, zero, 0x1d00ffff, 1700000000), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(ch, job_id, zero, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_job_target(ch, job_id, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);

	// no buffer for the hash: refused before the channel sees the share,
	// which is then accepted as new
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.sequence_number = 1;
	share.job_id = job_id;
	share.nonce = 42;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	// every return sets *coinbase_len, the refusals before the crate too
	coinbase_len = 99;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, NULL, coinbase, sizeof(coinbase), &coinbase_len, NULL),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(coinbase_len, 0);
	// the all-ones target takes any hash, once
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK(memcmp(hash, zero, 32) != 0);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ch, &acc), SV2_FFI_OK);
	CHECK(acc.should_acknowledge);
	CHECK_EQ(acc.last_share_sequence_number, 1);
	CHECK_EQ(acc.last_batch_accepted, 1);
	CHECK_EQ(acc.share_batch_size, 1);
	CHECK_EQ(acc.shares_accepted, 1);
	CHECK_EQ(acc.shares_rejected, 0);
	CHECK_EQ(acc.blocks_found, 0);
	CHECK(acc.share_work_sum > 0);

	status = sv2_ffi_extended_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL);
	CHECK_EQ(status, SV2_FFI_ERR_SHARE_DUPLICATE);
	code = sv2_ffi_channel_error_code(status);
	CHECK(str_eq(code, "duplicate-share"));
	share.job_id = job_id + 1;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_JOB_ID);
	share.job_id = job_id;
	share.nonce = 43;
	share.extranonce = bytes(extranonce, 4);
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE);
	// longer than any extranonce can be: the same verdict
	share.extranonce = bytes(long_extranonce, sizeof(long_extranonce));
	coinbase_len = 99;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, hash, coinbase, sizeof(coinbase), &coinbase_len, NULL),
	         SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE);
	CHECK_EQ(coinbase_len, 0);
	CHECK_EQ(sv2_ffi_channel_error_code(SV2_FFI_ERR_INTERNAL).len, 0);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ch, &acc), SV2_FFI_OK);
	CHECK_EQ(acc.shares_accepted, 1);
	// the duplicate, the unknown job and the short extranonce; the one over
	// 32 bytes never reached the crate
	CHECK_EQ(acc.shares_rejected, 3);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(NULL, &acc), SV2_FFI_ERR_INVALID);
	// a batch of one is full, never partial
	CHECK_EQ(sv2_ffi_extended_channel_close_partial_share_batch(ch), 0);
	CHECK_EQ(sv2_ffi_extended_channel_close_partial_share_batch(NULL), SV2_FFI_ERR_INVALID);
	// an upstream target no harder than max_target is the channel's, until
	// it is cleared
	CHECK_EQ(sv2_ffi_extended_channel_hashrate_target(ch, derived), SV2_FFI_OK);
	CHECK(memcmp(derived, easy, 32) != 0);
	changed = true;
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_target(ch, easy, &changed), SV2_FFI_OK);
	// the channel was put there by hand already
	CHECK(!changed);
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_target(ch, NULL, &changed), SV2_FFI_OK);
	CHECK(changed);
	CHECK_EQ(sv2_ffi_extended_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, derived, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_target(ch, NULL, NULL), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_target(NULL, easy, &changed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_hashrate_target(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_hashrate_target(NULL, derived), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ch, easy), SV2_FFI_OK);

	// a block, under a tip whose nbits about one hash in two meets
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ch, &job, &job_id), SV2_FFI_OK);
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(ch, job_id, tip, 0x207fffff, 1700000100), SV2_FFI_OK);
	share.job_id = job_id;
	share.ntime = 1700000101;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	// with a coinbase buffer too short: the length says so, the buffer is
	// left alone
	memset(coinbase, 0xee, sizeof(coinbase));
	for (share.nonce = 100; share.nonce < 200; share.nonce++) {
		Sv2FfiBlockFound found = {true, 99};
		r = sv2_ffi_extended_channel_validate_share(ch, &share, hash, coinbase, 16, &coinbase_len, &found);
		// a prebuilt job has no template, block or not
		CHECK(!found.has_template_id && found.template_id == 0);
		if (r == SV2_FFI_SHARE_BLOCK) break;
		CHECK_EQ(r, SV2_FFI_SHARE_VALID);
		CHECK_EQ(coinbase_len, 0);
	}
	CHECK_EQ(r, SV2_FFI_SHARE_BLOCK);
	CHECK_EQ(coinbase_len, block_len);
	CHECK(coinbase[0] == 0xee && coinbase[15] == 0xee);
	// with one that fits: the job's bytes around the channel's prefix and
	// the miner's extranonce
	for (share.nonce++; share.nonce < 300; share.nonce++) {
		r = sv2_ffi_extended_channel_validate_share(ch, &share, hash, coinbase, sizeof(coinbase), &coinbase_len, NULL);
		if (r == SV2_FFI_SHARE_BLOCK) break;
	}
	CHECK_EQ(r, SV2_FFI_SHARE_BLOCK);
	CHECK_EQ(coinbase_len, block_len);
	CHECK(memcmp(coinbase, cb_prefix, sizeof(cb_prefix)) == 0);
	CHECK(memcmp(coinbase + sizeof(cb_prefix), prefix, 4) == 0);
	CHECK(memcmp(coinbase + sizeof(cb_prefix) + 4, extranonce, sizeof(extranonce)) == 0);
	CHECK(memcmp(coinbase + sizeof(cb_prefix) + 4 + sizeof(extranonce), cb_suffix, sizeof(cb_suffix)) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ch, &acc), SV2_FFI_OK);
	CHECK_EQ(acc.blocks_found, 2);

	sv2_ffi_extended_channel_free(ch);
	sv2_ffi_extended_channel_free(NULL);
	sv2_ffi_extranonce_allocator_free(a);
	sv2_ffi_extranonce_allocator_free(NULL);
}

// A prefix as an object: allocated or from the wire, read, changed, and
// taken by a channel exactly once.
static void test_extranonce_prefix(void) {
	static const uint8_t local[] = {0xaa, 0xbb}, wire[] = {1, 2, 3, 4}, up[] = {9, 8};
	uint8_t max_target[32], zero_target[32] = {0}, buf[40], long_bytes[33] = {0};
	struct Sv2FfiExtranonceAllocator *a = sv2_ffi_extranonce_allocator_new(local, 2, 12, 64, 0, seed, NULL);
	struct Sv2FfiExtranoncePrefix *p, *w, *q;
	struct Sv2FfiExtendedChannel *ext;
	struct Sv2FfiStandardChannel *std;
	struct Sv2FfiClientStandardChannel *cli;
	Sv2FfiChannelOpen o;
	Sv2FfiClientChannelOpen co;
	int32_t status = 99, full;
	uint32_t n = 0, held, reserved;

	CHECK(a != NULL);
	if (!a) return;
	memset(max_target, 0xff, sizeof(max_target));
	memset(&o, 0, sizeof(o));
	o.channel_id = 1;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = max_target;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	memset(&co, 0, sizeof(co));
	co.channel_id = 2;
	co.user_identity = bytes("worker", 6);
	co.nominal_hash_rate = 1.0e6f;
	co.target = max_target;
	full = sv2_ffi_extranonce_allocator_full_prefix_len(a);

	// what the allocator refuses allocates nothing
	CHECK(sv2_ffi_extranonce_allocator_allocate_extended(a, 10, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_SIZE);
	CHECK(sv2_ffi_extranonce_allocator_allocate_extended(NULL, 8, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extranonce_allocator_allocate_standard(NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, 0);

	// an allocated prefix holds its index before any channel has it
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	CHECK(p != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!p) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), full);
	CHECK(memcmp(buf, local, 2) == 0);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, 1), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(NULL, buf, sizeof(buf)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(p), 0);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	// the crate has these two for the wider kind alone
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(p, up, sizeof(up)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(p), SV2_FFI_ERR_INVALID);

	// a prefix from the wire: upstream bytes alone, with no index anywhere
	CHECK(sv2_ffi_extranonce_prefix_from_wire(long_bytes, sizeof(long_bytes), &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	// more than a prefix holds is refused unread
	CHECK(sv2_ffi_extranonce_prefix_from_wire(NULL, 0xffffffff, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK(sv2_ffi_extranonce_prefix_from_wire(NULL, 4, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	// the two ends of what one holds: no byte, which is not an emptied
	// object, and 32
	w = sv2_ffi_extranonce_prefix_from_wire(NULL, 0, &status);
	CHECK(w != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 0);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(w), 0);
	sv2_ffi_extranonce_prefix_free(w);
	w = sv2_ffi_extranonce_prefix_from_wire(long_bytes, 32, NULL);
	CHECK(w != NULL);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 32);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, NULL, 32), SV2_FFI_ERR_INVALID);
	sv2_ffi_extranonce_prefix_free(w);
	w = sv2_ffi_extranonce_prefix_from_wire(wire, sizeof(wire), &status);
	CHECK(w != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!w) return;
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 4);
	CHECK(memcmp(buf, wire, 4) == 0);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(w), 4);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(w), 0);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(NULL), SV2_FFI_ERR_INVALID);
	// already of the wider kind
	CHECK_EQ(sv2_ffi_extranonce_prefix_from_allocated(w), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 4);
	CHECK_EQ(sv2_ffi_extranonce_prefix_from_allocated(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(w, long_bytes, sizeof(long_bytes)),
	         SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(w, NULL, 2), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(NULL, up, sizeof(up)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 4);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(w, up, sizeof(up)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 2);
	CHECK(memcmp(buf, up, 2) == 0);

	// a server channel refuses a prefix no allocator made, and leaves it
	CHECK(sv2_ffi_extended_channel_new(w, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_standard_channel_new(w, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extended_channel_new(NULL, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(w, buf, sizeof(buf)), 2);

	// a channel takes its prefix once: the object is empty from then on
	ext = sv2_ffi_extended_channel_new(p, &o, &status);
	CHECK(ext != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!ext) return;
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ext, buf, sizeof(buf)), full);
	CHECK_EQ(sv2_ffi_extended_channel_rollable_extranonce_size(ext), 8);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(p), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extranonce_prefix_from_allocated(p), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(p, up, sizeof(up)), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(p), SV2_FFI_ERR_STATE);
	CHECK(sv2_ffi_extended_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extended_channel_set_extranonce_prefix(ext, p), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_extended_channel_set_extranonce_prefix(ext, w), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_set_extranonce_prefix(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_client_standard_channel_new(p, &co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);

	// a refused open has taken the prefix all the same
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	CHECK(p != NULL);
	CHECK(sv2_ffi_extended_channel_new(p, NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	// a bad miner tag is found after the prefix was taken
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	CHECK(sv2_ffi_extended_channel_new_for_job_declaration_client(p, &o, false, (const uint8_t *)"\xff", 1, &status) ==
	      NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK(sv2_ffi_standard_channel_new_for_job_declaration_client(p, &o, false, NULL, 3, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	// and so is a NULL channel
	sv2_ffi_extranonce_prefix_free(p);
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK_EQ(sv2_ffi_standard_channel_set_extranonce_prefix(NULL, p), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	// the crate opens a channel whose prefix and rollable bytes pass 32
	// together: keeping within it is the caller's
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	o.rollable_extranonce_size = 30;
	{
		struct Sv2FfiExtendedChannel *wide = sv2_ffi_extended_channel_new(p, &o, &status);
		CHECK(wide != NULL);
		CHECK_EQ(sv2_ffi_extended_channel_full_extranonce_size(wide), full + 30);
		sv2_ffi_extended_channel_free(wide);
	}
	sv2_ffi_extranonce_prefix_free(p);
	// rollable bytes the scriptSig has no room for
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	o.rollable_extranonce_size = 200;
	CHECK(sv2_ffi_extended_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	o.rollable_extranonce_size = 8;
	sv2_ffi_extranonce_prefix_free(p);

	// an allocated prefix turned into the wider kind: it keeps its index,
	// can be changed, and goes to a client channel alone
	q = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK(q != NULL);
	if (!q) return;
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(q, buf, sizeof(buf)), 12);
	CHECK_EQ(sv2_ffi_extranonce_prefix_from_allocated(q), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(q), 1);
	CHECK_EQ(sv2_ffi_extranonce_prefix_set_upstream_prefix(q, up, 1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(q, buf, sizeof(buf)), 13);
	CHECK_EQ(buf[0], 9);
	CHECK_EQ(sv2_ffi_extranonce_prefix_upstream_prefix_len(q), 1);
	CHECK(sv2_ffi_standard_channel_new(q, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	cli = sv2_ffi_client_standard_channel_new(q, &co, &status);
	CHECK(cli != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(cli, buf, sizeof(buf)), 13);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_extranonce_prefix(cli, q), SV2_FFI_ERR_STATE);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_extranonce_prefix(cli, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_extranonce_prefix(cli, w), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(cli, buf, sizeof(buf)), 2);
	sv2_ffi_extranonce_prefix_free(q);
	sv2_ffi_extranonce_prefix_free(w);

	// a standard channel and its rotation
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	std = sv2_ffi_standard_channel_new(p, &o, &status);
	CHECK(std != NULL);
	CHECK_EQ(sv2_ffi_standard_channel_set_extranonce_prefix(std, p), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), 12);
	CHECK_EQ(sv2_ffi_standard_channel_set_extranonce_prefix(std, p), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_extranonce_prefix(std, buf + 20, 20), 12);
	CHECK(memcmp(buf, buf + 20, 12) == 0);
	sv2_ffi_extranonce_prefix_free(p);

	// what a channel refuses for itself has taken the prefix, and its
	// index is reserved from then on
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &n), SV2_FFI_OK);
	reserved = n;
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	o.max_target = zero_target;
	CHECK(sv2_ffi_extended_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_MAX_TARGET);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK(sv2_ffi_standard_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_MAX_TARGET);
	CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(p, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
	sv2_ffi_extranonce_prefix_free(p);
	o.max_target = max_target;
	o.nominal_hash_rate = -1.0f;
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	CHECK(sv2_ffi_extended_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_NOMINAL_HASHRATE);
	sv2_ffi_extranonce_prefix_free(p);
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK(sv2_ffi_standard_channel_new(p, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_NOMINAL_HASHRATE);
	sv2_ffi_extranonce_prefix_free(p);
	o.nominal_hash_rate = 1.0e6f;
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, reserved + 4);

	// a new prefix the extended channel refuses for its length: the
	// channel keeps the one it has, and the new one is taken and reserved
	{
		static const uint8_t big_local[20] = {0};
		struct Sv2FfiExtranonceAllocator *big = sv2_ffi_extranonce_allocator_new(big_local, 20, 32, 16, 0, seed, &status);
		uint8_t before[32], after[32];
		uint32_t big_reserved = 99;
		CHECK(big != NULL);
		// 21 bytes of prefix and the channel's 30 rollable ones pass 32
		o.rollable_extranonce_size = 30;
		p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
		q = sv2_ffi_extranonce_allocator_allocate_extended(big, 8, &status);
		CHECK(p != NULL && q != NULL);
		{
			struct Sv2FfiExtendedChannel *wide = sv2_ffi_extended_channel_new(p, &o, &status);
			CHECK(wide != NULL);
			CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(wide, before, 32), full);
			CHECK_EQ(sv2_ffi_extended_channel_set_extranonce_prefix(wide, q), SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
			CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(wide, after, 32), full);
			CHECK(memcmp(before, after, (size_t)full) == 0);
			CHECK_EQ(sv2_ffi_extranonce_prefix_bytes(q, buf, sizeof(buf)), SV2_FFI_ERR_STATE);
			CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(big, &big_reserved), SV2_FFI_OK);
			CHECK_EQ(big_reserved, 1);
			sv2_ffi_extended_channel_free(wide);
		}
		o.rollable_extranonce_size = 8;
		sv2_ffi_extranonce_prefix_free(p);
		sv2_ffi_extranonce_prefix_free(q);
		sv2_ffi_extranonce_allocator_free(big);
	}

	// a prefix nobody took, freed while its allocator lives: held, then
	// reserved
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	held = n;
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &n), SV2_FFI_OK);
	reserved = n;
	p = sv2_ffi_extranonce_allocator_allocate_standard(a, &status);
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, held + 1);
	sv2_ffi_extranonce_prefix_free(p);
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, held);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, reserved + 1);

	// what the allocator constructors refuse, each with its status
	CHECK(sv2_ffi_extranonce_allocator_new(local, 2, 33, 64, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK(sv2_ffi_extranonce_allocator_new(local, 2, 2, 64, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_ALLOCATOR_PREFIX_LEN);
	CHECK(sv2_ffi_extranonce_allocator_new(NULL, 0xffffffff, 12, 64, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK(sv2_ffi_extranonce_allocator_new(local, 2, 12, 0, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_ALLOCATOR_ZERO_CHANNELS);
	CHECK(sv2_ffi_extranonce_allocator_new(local, 2, 12, 64, 0, NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(up, 2, local, 2, 4, 64, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_ALLOCATOR_PREFIX_LEN);
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(NULL, 33, local, 2, 12, 64, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(up, 2, local, 2, 12, 0, 0, seed, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_ALLOCATOR_ZERO_CHANNELS);

	// a prefix nobody took, freed after its allocator: its index is gone
	// with the allocator
	p = sv2_ffi_extranonce_allocator_allocate_extended(a, 8, &status);
	CHECK_EQ(sv2_ffi_extranonce_prefix_from_allocated(p), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(p), 1);
	sv2_ffi_client_standard_channel_free(cli);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);
	CHECK_EQ(sv2_ffi_extranonce_prefix_holds_allocator_slot(p), 0);
	// and a channel that outlives its allocator still has its prefix
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ext, buf, sizeof(buf)), full);
	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_extranonce_prefix_free(p);
	sv2_ffi_extranonce_prefix_free(NULL);
}

// The prefix of a freed channel is not handed out again while a share
// could still be accepted on a prev_hash the channel worked on.
static void test_freed_prefix_stays_reserved(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	static const uint8_t other_seed[16] = {0xff};
	uint8_t easy[32], tip[32] = {1}, first[32], second[32];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ch;
	struct Sv2FfiStandardChannel *std;
	Sv2FfiChannelOpen o;
	int32_t status = 99;
	uint32_t reserved = 99;
	int i;

	memset(easy, 0xff, sizeof(easy));
	memset(&o, 0, sizeof(o));
	o.channel_id = 1;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;

	// room for one channel, and two random bytes in each prefix
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 13, 1, 2, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_rollable_size(a), 8);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(NULL, tip), SV2_FFI_ERR_INVALID);

	ch = ext_new(a, &o, &status);
	CHECK(ch != NULL);
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ch, first, sizeof(first)), 5);
	CHECK_EQ(sv2_ffi_extranonce_allocator_random_len(a), 2);
	CHECK_EQ(sv2_ffi_extranonce_allocator_random_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &reserved), SV2_FFI_OK);
	CHECK_EQ(reserved, 0);
	sv2_ffi_extended_channel_free(ch);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &reserved), SV2_FFI_OK);
	CHECK_EQ(reserved, 1);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(NULL, &reserved), SV2_FFI_ERR_INVALID);

	// under the same tip, and under the SV2_FFI_PAST_PREV_HASHES that
	// follow it
	for (i = 0; i < SV2_FFI_PAST_PREV_HASHES + 1; i++) {
		CHECK(ext_new(a, &o, &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_CAPACITY);
		tip[0]++;
		CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	}
	// the first tip is forgotten: the index is free again
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &reserved), SV2_FFI_OK);
	CHECK_EQ(reserved, 0);
	ch = ext_new(a, &o, &status);
	CHECK(ch != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ch, second, sizeof(second)), 5);
	CHECK(memcmp(first, second, 3) == 0);
	sv2_ffi_extended_channel_free(ch);

	// the random bytes have to fit too, and there is no allocator without
	// a seed
	CHECK(sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 11, seed, NULL) == NULL);
	CHECK(sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, NULL, NULL) == NULL);
	sv2_ffi_extranonce_allocator_free(a);

	// a standard channel's prefix is reserved the same way
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	std = std_new(a, &o, &status);
	CHECK(std != NULL);
	sv2_ffi_standard_channel_free(std);
	for (i = 0; i < SV2_FFI_PAST_PREV_HASHES + 1; i++) {
		CHECK(std_new(a, &o, &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_CAPACITY);
		tip[0]++;
		CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	}
	std = std_new(a, &o, &status);
	CHECK(std != NULL);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);

	// the prefixes are the seed's: the same one gives the same prefixes,
	// another one gives others
	for (i = 0; i < 3; i++) {
		a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 16, 1024, 4, i < 2 ? seed : other_seed, NULL);
		CHECK(a != NULL);
		if (!a) return;
		ch = ext_new(a, &o, &status);
		CHECK(ch != NULL);
		CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ch, i == 0 ? first : second, 32), 8);
		sv2_ffi_extended_channel_free(ch);
		sv2_ffi_extranonce_allocator_free(a);
		if (i > 0) CHECK((memcmp(first, second, 8) == 0) == (i == 1));
	}

	// a request the channel refuses has used a prefix, which is reserved
	// like a freed channel's; one the allocator refuses has used none
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 2, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	o.rollable_extranonce_size = 32;
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_SIZE);
	o.rollable_extranonce_size = 8;
	o.expected_shares_per_minute = 0.0f;
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_NOMINAL_HASHRATE);
	CHECK(std_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_NOMINAL_HASHRATE);
	o.expected_shares_per_minute = 8.0f;
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_CAPACITY);
	CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(a, &reserved), SV2_FFI_OK);
	CHECK_EQ(reserved, 2);
	sv2_ffi_extranonce_allocator_free(a);
}

// A channel remembers the shares it accepted under the tips it left last:
// the same header under a job of a tip it comes back to is a duplicate,
// until the tip is forgotten.  The client standard channel keeps its
// hashes as the client extended one does, in channels_sv2's client
// ShareAccounting, and is not repeated here.
static void test_tip_memory(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], hash[32], root[32], pfx[32], extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t tip_a[32] = {0xa}, tip[32] = {0};
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ext;
	struct Sv2FfiStandardChannel *std;
	struct Sv2FfiClientExtendedChannel *cli;
	Sv2FfiChannelOpen o;
	Sv2FfiClientChannelOpen co;
	Sv2FfiPrebuiltJob job;
	Sv2FfiNewExtendedMiningJob mj;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiSubmitSharesExtended es;
	Sv2FfiSubmitSharesStandard ss;
	uint32_t job_id = 0;
	int32_t status = 99, pfx_len;
	int visit, i;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	ext = ext_new(a, &o, &status);
	std = std_new(a, &o, &status);
	CHECK(a != NULL && ext != NULL && std != NULL);
	if (!a || !ext || !std) return;
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ext, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_set_target(std, easy), SV2_FFI_OK);
	pfx_len = sv2_ffi_extended_channel_extranonce_prefix(ext, pfx, sizeof(pfx));
	memset(&co, 0, sizeof(co));
	co.channel_id = 7;
	co.user_identity = bytes("worker", 6);
	co.nominal_hash_rate = 1.0e6f;
	co.target = easy;
	cli_pfx = bytes(pfx, (size_t)pfx_len);
	co.extranonce_size = 8;
	cli = cli_ext_new(&co, &status);
	CHECK(cli != NULL);
	if (!cli) return;

	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);
	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 7;
	mj.version = 0x20000000;
	mj.version_rolling_allowed = true;
	mj.merkle_path = bytes(NULL, 0);
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 7;
	snp.ntime_start = 1700000000;
	snp.nbits = 0x1d00ffff;
	memset(&es, 0, sizeof(es));
	es.channel_id = 7;
	es.nonce = 42;
	es.ntime = 1700000001;
	es.version = 0x20000000;
	es.extranonce = bytes(extranonce, sizeof(extranonce));
	memset(&ss, 0, sizeof(ss));
	ss.channel_id = 7;
	ss.nonce = 42;
	ss.ntime = 1700000001;
	ss.version = 0x20000000;

// the same job bytes as a new future job, activated under `t`, on the three
// channels; the share of each is left pointing at it
#define MOVE_TO(t)                                                                                    \
	do {                                                                                              \
		CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, (t)), SV2_FFI_OK);                     \
		CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &job, &job_id), SV2_FFI_OK);              \
		CHECK_EQ(sv2_ffi_extended_channel_activate_job(ext, job_id, (t), 0x1d00ffff, 1700000000),     \
		         SV2_FFI_OK);                                                                         \
		es.job_id = job_id;                                                                           \
		mj.job_id = job_id;                                                                           \
		snp.job_id = job_id;                                                                          \
		memcpy(snp.prev_hash, (t), 32);                                                               \
		CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_OK);   \
		CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);        \
		CHECK_EQ(std_prebuilt(std, &job, &job_id, root), SV2_FFI_OK);        \
		CHECK_EQ(sv2_ffi_standard_channel_activate_job(std, job_id, (t), 0x1d00ffff, 1700000000),     \
		         SV2_FFI_OK);                                                                         \
		ss.job_id = job_id;                                                                           \
	} while (0)
// what each channel says of its share
#define SHARES(expected)                                                                              \
	do {                                                                                              \
		CHECK_EQ(sv2_ffi_extended_channel_validate_share(ext, &es, hash, NULL, 0, NULL, NULL), (expected)); \
		CHECK_EQ(sv2_ffi_standard_channel_validate_share(std, &ss, hash, NULL, 0, NULL, NULL), (expected)); \
		CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &es, hash), (expected));         \
	} while (0)

	// accepted on A, then away and back within what a channel remembers,
	// then away for one tip more than that
	for (visit = 0; visit < 2; visit++) {
		MOVE_TO(tip_a);
		SHARES(visit == 0 ? SV2_FFI_SHARE_VALID : SV2_FFI_ERR_SHARE_DUPLICATE);
		for (i = 0; i < SV2_FFI_PAST_PREV_HASHES + visit; i++) {
			tip[0]++;
			MOVE_TO(tip);
		}
	}
	// Back on a tip the channels and the allocator have forgotten, which is
	// what a caller must not let happen: done here only to show that the
	// hash is gone.
	MOVE_TO(tip_a);
	SHARES(SV2_FFI_SHARE_VALID);
#undef MOVE_TO
#undef SHARES

	sv2_ffi_client_extended_channel_free(cli);
	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);
}

// What bounds the hashes a channel remembers counts every tip it
// remembers.  A server channel refuses shares once its budget is full, and
// a client channel forgets its oldest hash, of a tip it still remembers.
// The standard channels keep their hashes in the ShareAccounting of their
// extended sibling, on each side, and are not repeated here.
static void test_seen_shares_bounds(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	// what a server channel is given at the lowest share rates, and a
	// client channel always (MIN_SEEN_SHARES_CAP and client::MAX_SEEN_SHARES
	// of channels_sv2)
	enum { BOUND = 4096 };
	uint8_t easy[32], hash[32], pfx[32], extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	uint8_t tip_a[32] = {0xa}, tip_b[32] = {0xb};
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *srv;
	struct Sv2FfiClientExtendedChannel *cli;
	Sv2FfiChannelOpen o;
	Sv2FfiClientChannelOpen co;
	Sv2FfiPrebuiltJob job;
	Sv2FfiNewExtendedMiningJob mj;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiSubmitSharesExtended share;
	uint32_t job_id = 0, accepted = 0;
	int32_t status = 99, pfx_len;
	int t;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 1.0f;
	srv = ext_new(a, &o, &status);
	CHECK(a != NULL && srv != NULL);
	if (!a || !srv) return;
	CHECK_EQ(sv2_ffi_extended_channel_set_target(srv, easy), SV2_FFI_OK);
	pfx_len = sv2_ffi_extended_channel_extranonce_prefix(srv, pfx, sizeof(pfx));
	memset(&co, 0, sizeof(co));
	co.channel_id = 7;
	co.user_identity = bytes("worker", 6);
	co.nominal_hash_rate = 1.0e6f;
	co.target = easy;
	cli_pfx = bytes(pfx, (size_t)pfx_len);
	co.extranonce_size = 8;
	cli = cli_ext_new(&co, &status);
	CHECK(cli != NULL);
	if (!cli) return;

	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));

	// server: half the budget under one tip and half under the next fill it
	for (t = 0; t < 2; t++) {
		CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, t ? tip_b : tip_a), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(srv, &job, &job_id), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_extended_channel_activate_job(srv, job_id, t ? tip_b : tip_a, 0x1d00ffff, 1700000000),
		         SV2_FFI_OK);
		share.job_id = job_id;
		for (share.nonce = 0; share.nonce < BOUND / 2; share.nonce++)
			if (sv2_ffi_extended_channel_validate_share(srv, &share, hash, NULL, 0, NULL, NULL) == SV2_FFI_SHARE_VALID)
				accepted++;
	}
	CHECK_EQ(accepted, BOUND);
	share.nonce = BOUND;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(srv, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_BUDGET);

	// client: a share of tip A, as many shares of tip B as the queue holds,
	// and back on A, which the channel remembers, the share is new again
	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 7;
	mj.version = 0x20000000;
	mj.version_rolling_allowed = true;
	mj.merkle_path = bytes(NULL, 0);
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 7;
	snp.ntime_start = 1700000000;
	snp.nbits = 0x1d00ffff;
	for (t = 0; t < 3; t++) {
		mj.job_id = snp.job_id = share.job_id = (uint32_t)t + 1;
		memcpy(snp.prev_hash, t == 1 ? tip_b : tip_a, 32);
		CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);
		if (t == 1) {
			accepted = 0;
			for (share.nonce = 0; share.nonce < BOUND; share.nonce++)
				if (sv2_ffi_client_extended_channel_validate_share(cli, &share, hash) == SV2_FFI_SHARE_VALID)
					accepted++;
			CHECK_EQ(accepted, BOUND);
			continue;
		}
		share.nonce = 42;
		CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, hash), SV2_FFI_SHARE_VALID);
		CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, hash), SV2_FFI_ERR_SHARE_DUPLICATE);
	}

	sv2_ffi_client_extended_channel_free(cli);
	sv2_ffi_extended_channel_free(srv);
	sv2_ffi_extranonce_allocator_free(a);
}

// The jobs a server has the crate build: from a template, for a channel and
// for a group channel whose members take the group's job, and from a
// client's SetCustomMiningJob.  The template and the outputs are the ones of
// channels_sv2's own tests.
static void test_template_jobs(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	static const uint8_t template_outputs[] = {
		0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209, 222, 253,
		63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180, 139, 235, 216, 54, 151, 78, 140, 249,
	};
	// one output: 50 BTC to a P2WPKH script
	static const uint8_t reward_outputs[] = {
		1, 0, 0xf2, 0x05, 0x2a, 0x01, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194,
		147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
	};
	static const uint8_t coinbase_prefix[] = {82, 0};
	uint8_t easy[32], hash[32], buf[1024], small[4], out32[32], pfx_before[32], pfx_after[32];
	uint8_t tip[32] = {0x11}, extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	char user[32];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ext, *jdc_ext;
	struct Sv2FfiStandardChannel *std, *jdc_std;
	struct Sv2FfiGroupChannel *grp, *jdc_grp;
	Sv2FfiChannelOpen o;
	Sv2FfiNewTemplate t;
	Sv2FfiSetNewPrevHashTemplate snp;
	Sv2FfiSetCustomMiningJob custom;
	Sv2FfiServerExtendedJob job;
	Sv2FfiServerStandardJob sjob;
	Sv2FfiSubmitSharesExtended share;
	Sv2FfiPrebuiltJob pj;
	Sv2FfiChainTip ct;
	uint32_t job_id = 0, group_job = 0, needed = 99, ids[4], count = 99;
	int32_t status = 99;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	o.pool_tag = bytes("pool", 4);
	ext = ext_new(a, &o, &status);
	o.channel_id = 9;
	std = std_new(a, &o, &status);
	grp = sv2_ffi_group_channel_new(100, 12, true, (const uint8_t *)"pool", 4, &status);
	CHECK(a != NULL && ext != NULL && std != NULL && grp != NULL);
	if (!a || !ext || !std || !grp) return;
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ext, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_set_target(std, easy), SV2_FFI_OK);
	// a tag that is not UTF-8, and one too long for the scriptSig
	o.pool_tag = bytes("\xff\xfe", 2);
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_group_channel_new(1, 12, true, (const uint8_t *)"\xff", 1, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	memset(buf, 'x', 120);
	CHECK(sv2_ffi_group_channel_new(1, 12, true, buf, 120, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	o.pool_tag = bytes("pool", 4);

	// what the channel was opened with
	CHECK_EQ(sv2_ffi_extended_channel_user_identity(ext, (uint8_t *)user, sizeof(user)), 6);
	CHECK(memcmp(user, "worker", 6) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_user_identity(ext, (uint8_t *)user, 2), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extended_channel_user_identity(NULL, (uint8_t *)user, 6), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_user_identity(std, (uint8_t *)user, sizeof(user)), 6);
	CHECK_EQ(sv2_ffi_extended_channel_shares_per_minute(ext, &f), SV2_FFI_OK);
	CHECK(f == 8.0f);
	CHECK_EQ(sv2_ffi_extended_channel_shares_per_minute(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_shares_per_minute(std, &f), SV2_FFI_OK);
	CHECK(f == 8.0f);
	CHECK_EQ(sv2_ffi_extended_channel_nominal_hashrate(ext, &f), SV2_FFI_OK);
	CHECK(f == 1.0e6f);
	CHECK_EQ(sv2_ffi_extended_channel_set_nominal_hashrate(ext, 2.0e6f), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_nominal_hashrate(ext, &f), SV2_FFI_OK);
	CHECK(f == 2.0e6f);
	CHECK_EQ(sv2_ffi_extended_channel_set_nominal_hashrate(NULL, 1.0f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_nominal_hashrate(NULL, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_nominal_hashrate(std, 2.0e6f), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_nominal_hashrate(std, &f), SV2_FFI_OK);
	CHECK(f == 2.0e6f);
	CHECK_EQ(sv2_ffi_extended_channel_stable_hashrate(ext), 0);
	CHECK_EQ(sv2_ffi_extended_channel_set_stable_hashrate(ext, true), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_stable_hashrate(ext), 1);
	CHECK_EQ(sv2_ffi_extended_channel_stable_hashrate(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_set_stable_hashrate(NULL, true), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_stable_hashrate(std, true), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_stable_hashrate(std), 1);
	CHECK_EQ(sv2_ffi_extended_channel_requested_max_target(ext, out32), SV2_FFI_OK);
	CHECK(memcmp(out32, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_requested_max_target(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_requested_max_target(std, out32), SV2_FFI_OK);
	CHECK(memcmp(out32, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_rollable_extranonce_size(ext), 8);
	CHECK_EQ(sv2_ffi_extended_channel_full_extranonce_size(ext), 12);
	CHECK_EQ(sv2_ffi_extended_channel_rollable_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_full_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_chain_tip(ext, &ct), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_standard_channel_chain_tip(std, &ct), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_group_channel_chain_tip(grp, &ct), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_extended_channel_chain_tip(ext, NULL), SV2_FFI_ERR_INVALID);

	// a future template gives a future job on each of them
	memset(&t, 0, sizeof(t));
	t.template_id = 1;
	t.future_template = true;
	t.version = 0x20000000;
	t.coinbase_tx_version = 2;
	t.coinbase_prefix = bytes(coinbase_prefix, sizeof(coinbase_prefix));
	t.coinbase_tx_input_sequence = 0xffffffff;
	t.coinbase_tx_value_remaining = 5000000000ull;
	t.coinbase_tx_outputs_count = 1;
	t.coinbase_tx_outputs = bytes(template_outputs, sizeof(template_outputs));
	t.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_future_job_id_from_template_id(ext, 1, &job_id), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_outputs, sizeof(reward_outputs)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_outputs, sizeof(reward_outputs)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_outputs, sizeof(reward_outputs)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(NULL, &t, reward_outputs, sizeof(reward_outputs)),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, NULL, reward_outputs, sizeof(reward_outputs)),
	         SV2_FFI_ERR_INVALID);
	// outputs that are not outputs
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_outputs, 5), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, NULL, 5), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_future_job_id_from_template_id(ext, 1, &job_id), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_future_job_id_from_template_id(ext, 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	// the size first, then the job
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, job_id, &job, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK(needed > 0 && needed <= sizeof(buf));
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, job_id, &job, small, sizeof(small), NULL), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, job_id, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, job_id);
	CHECK_EQ(job.origin, SV2_FFI_JOB_ORIGIN_TEMPLATE);
	CHECK(job.has_template_id && job.template_id == 1);
	CHECK(!job.has_ntime_start);
	CHECK_EQ(job.version, 0x20000000);
	CHECK(job.version_rolling_allowed);
	CHECK(job.coinbase_tx_prefix.len > 0 && job.coinbase_tx_suffix.len > 0);
	CHECK(job.coinbase_outputs.len > sizeof(reward_outputs));
	CHECK_EQ(job.extranonce_prefix.len, 4);
	// stripping the BIP141 data of the coinbase gives the crate's own
	// stripped form of it
	{
		uint8_t p[512], q[512];
		uint32_t plen = 99, qlen = 99;

		CHECK_EQ(sv2_ffi_try_strip_bip141(job.coinbase_tx_prefix_with_bip141.data, job.coinbase_tx_prefix_with_bip141.len,
		                                  job.coinbase_tx_suffix_with_bip141.data, job.coinbase_tx_suffix_with_bip141.len,
		                                  p, sizeof(p), &plen, q, sizeof(q), &qlen),
		         1);
		CHECK(plen == job.coinbase_tx_prefix_without_bip141.len &&
		      memcmp(p, job.coinbase_tx_prefix_without_bip141.data, plen) == 0);
		CHECK(qlen == job.coinbase_tx_suffix_without_bip141.len &&
		      memcmp(q, job.coinbase_tx_suffix_without_bip141.data, qlen) == 0);
		CHECK_EQ(sv2_ffi_try_strip_bip141(job.coinbase_tx_prefix_with_bip141.data, job.coinbase_tx_prefix_with_bip141.len,
		                                  job.coinbase_tx_suffix_with_bip141.data, job.coinbase_tx_suffix_with_bip141.len,
		                                  p, 2, &plen, q, sizeof(q), &qlen),
		         SV2_FFI_ERR_OVERFLOW);
		CHECK_EQ(plen, job.coinbase_tx_prefix_without_bip141.len);
		// nothing to strip from a coinbase without it
		CHECK_EQ(sv2_ffi_try_strip_bip141(p, job.coinbase_tx_prefix_without_bip141.len, q,
		                                  job.coinbase_tx_suffix_without_bip141.len, p, sizeof(p), &plen, q, sizeof(q), &qlen),
		         0);
		CHECK_EQ(sv2_ffi_try_strip_bip141(NULL, 4, q, 4, p, sizeof(p), &plen, q, sizeof(q), &qlen), SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_try_strip_bip141(p, 4, q, 4, p, sizeof(p), NULL, q, sizeof(q), &qlen), SV2_FFI_ERR_INVALID);
	}
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, job_id + 5, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	// what the job was built from: the template, as it was given
	{
		Sv2FfiNewTemplate origin;
		Sv2FfiSetCustomMiningJob not_one;

		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(ext, job_id, &origin, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
		CHECK(needed > 0);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(ext, job_id, &origin, buf, sizeof(buf), &needed), SV2_FFI_OK);
		CHECK(origin.template_id == 1 && origin.future_template && origin.coinbase_tx_outputs_count == 1);
		CHECK(origin.coinbase_prefix.len == sizeof(coinbase_prefix) &&
		      memcmp(origin.coinbase_prefix.data, coinbase_prefix, sizeof(coinbase_prefix)) == 0);
		CHECK(origin.coinbase_tx_outputs.len == sizeof(template_outputs) &&
		      memcmp(origin.coinbase_tx_outputs.data, template_outputs, sizeof(template_outputs)) == 0);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_custom_job(ext, job_id, &not_one, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_JOB_ORIGIN);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(ext, job_id + 5, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_JOB_ID);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(ext, job_id, NULL, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(NULL, job_id, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_custom_job(NULL, job_id, &not_one, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_custom_job(ext, job_id, NULL, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
	}
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, job_id, NULL, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_future_job(NULL, job_id, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);

	// the template's SetNewPrevHash activates it
	memset(&snp, 0, sizeof(snp));
	snp.template_id = 1;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.n_bits = 0x1d00ffff;
	memset(snp.target, 0xff, 32);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(NULL, &snp), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(NULL, &snp), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_chain_tip(ext, &ct), SV2_FFI_OK);
	CHECK(memcmp(ct.prev_hash, tip, 32) == 0 && ct.nbits == 0x1d00ffff && ct.ntime_start == 1700000000);
	CHECK_EQ(sv2_ffi_standard_channel_chain_tip(std, &ct), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_chain_tip(grp, &ct), SV2_FFI_OK);
	CHECK(memcmp(ct.prev_hash, tip, 32) == 0);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, job_id);
	CHECK(job.has_ntime_start && job.ntime_start == 1700000000);
	// a share on the job the crate built
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.sequence_number = 1;
	share.job_id = job_id;
	share.nonce = 42;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ext, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK_EQ(sv2_ffi_standard_channel_active_job(std, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(sjob.origin, SV2_FFI_JOB_ORIGIN_TEMPLATE);
	CHECK(sjob.has_template_id && sjob.template_id == 1 && sjob.has_ntime_start);
	CHECK_EQ(sjob.extranonce_prefix.len, 12);
	// the job's merkle root is the one of its coinbase
	CHECK_EQ(sv2_ffi_merkle_root_from_path(sjob.coinbase_tx_prefix.data, sjob.coinbase_tx_prefix.len,
	                                       sjob.coinbase_tx_suffix.data, sjob.coinbase_tx_suffix.len,
	                                       sjob.extranonce_prefix.data, sjob.extranonce_prefix.len, NULL, 0, out32),
	         SV2_FFI_OK);
	CHECK(memcmp(out32, sjob.merkle_root, 32) == 0);
	{
		Sv2FfiNewTemplate origin;

		CHECK_EQ(sv2_ffi_standard_channel_job_origin_template(std, sjob.job_id, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_OK);
		CHECK_EQ(origin.template_id, 1);
		CHECK_EQ(sv2_ffi_standard_channel_job_origin_template(std, 12345, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_JOB_ID);
		CHECK_EQ(sv2_ffi_standard_channel_job_origin_template(NULL, sjob.job_id, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
		// the standard record's fields point into `buf`: read it again
		CHECK_EQ(sv2_ffi_standard_channel_active_job(std, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	}
	CHECK_EQ(sv2_ffi_standard_channel_active_job(std, &sjob, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_active_job(NULL, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(std, sjob.job_id, &sjob, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_stale_job(std, 12345, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);

	// a template that is not a future one is active at once, and the job
	// before it is a past one
	t.template_id = 2;
	t.future_template = false;
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_outputs, sizeof(reward_outputs)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_past_job(ext, job_id, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, job_id);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(job.job_id != job_id && job.template_id == 2);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_outputs, sizeof(reward_outputs)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_past_job(std, sjob.job_id, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);

	// the group: its members, and its job taken by each of them
	CHECK_EQ(sv2_ffi_group_channel_id(grp, &count), SV2_FFI_OK);
	CHECK_EQ(count, 100);
	CHECK_EQ(sv2_ffi_group_channel_id(grp, NULL), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_group_channel_is_empty(grp));
	CHECK(sv2_ffi_group_channel_is_empty(NULL));
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(grp, 7, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(grp, 9, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(grp, 11, 16), SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE);
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(NULL, 7, 12), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_group_channel_has_channel_id(grp, 7) && !sv2_ffi_group_channel_has_channel_id(grp, 11));
	CHECK(!sv2_ffi_group_channel_has_channel_id(NULL, 7));
	CHECK(!sv2_ffi_group_channel_is_empty(grp));
	CHECK_EQ(sv2_ffi_group_channel_channel_ids(grp, NULL, 0, &count), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(count, 2);
	CHECK_EQ(sv2_ffi_group_channel_channel_ids(grp, ids, 4, &count), SV2_FFI_OK);
	CHECK(count == 2 && ids[0] + ids[1] == 16);
	CHECK_EQ(sv2_ffi_group_channel_channel_ids(NULL, ids, 4, &count), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_full_extranonce_size(grp), 12);
	CHECK_EQ(sv2_ffi_group_channel_full_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_future_job_id_from_template_id(grp, 99, &group_job), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_group_channel_active_job(grp, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	group_job = job.job_id;
	CHECK(job.has_template_id && job.template_id == 1 && job.has_ntime_start);
	{
		Sv2FfiNewTemplate origin;

		CHECK_EQ(sv2_ffi_group_channel_job_origin_template(grp, group_job, &origin, buf, sizeof(buf), &needed), SV2_FFI_OK);
		CHECK_EQ(origin.template_id, 1);
		CHECK_EQ(sv2_ffi_group_channel_job_origin_template(grp, group_job + 9, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_JOB_ID);
		CHECK_EQ(sv2_ffi_group_channel_job_origin_template(NULL, group_job, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
	}
	CHECK_EQ(sv2_ffi_group_channel_active_job(NULL, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_future_job(grp, group_job + 9, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(ext_group_job(ext, grp, group_job), SV2_FFI_OK);
	CHECK_EQ(std_group_job(std, grp, group_job), SV2_FFI_OK);
	CHECK_EQ(ext_group_job(ext, grp, group_job + 9), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(ext_group_job(ext, NULL, group_job), SV2_FFI_ERR_INVALID);
	CHECK_EQ(ext_group_job(NULL, grp, group_job), SV2_FFI_ERR_INVALID);
	{
		// a copy of a channel's job is the caller's, and reads as the job
		Sv2FfiServerExtendedJob copy;
		uint8_t copy_buf[1024];
		int32_t st = 99;
		struct Sv2FfiExtendedJob *c = sv2_ffi_extended_channel_active_job_clone(ext, &st);

		CHECK(c != NULL);
		CHECK_EQ(st, SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_extended_job_record(c, &copy, copy_buf, sizeof(copy_buf), NULL), SV2_FFI_OK);
		CHECK_EQ(copy.job_id, group_job);
		// what is done to it does not reach the channel
		CHECK_EQ(sv2_ffi_extended_job_activate(c, 1), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
		CHECK(job.ntime_start != 1);
		sv2_ffi_extended_job_free(c);
		CHECK(sv2_ffi_extended_channel_active_job_clone(NULL, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_INVALID);
		CHECK(sv2_ffi_extended_channel_future_job_clone(ext, 7777, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_CH_JOB_ID);
		CHECK(sv2_ffi_extended_channel_past_job_clone(ext, 7777, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_CH_JOB_ID);
		CHECK(sv2_ffi_extended_channel_past_job_clone(NULL, 1, NULL) == NULL);
		CHECK(sv2_ffi_group_channel_future_job_clone(grp, 7777, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_CH_JOB_ID);
		CHECK(sv2_ffi_group_channel_active_job_clone(NULL, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_INVALID);
		// a job a channel is handed directly: NULL, and one that is not a
		// group's to share
		CHECK_EQ(sv2_ffi_extended_channel_on_group_channel_job(ext, NULL), SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_standard_channel_on_group_channel_job(std, NULL), SV2_FFI_ERR_INVALID);
	}
	CHECK_EQ(std_group_job(std, NULL, group_job), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, group_job);
	// a job handed to the group as bytes, and activated by its id
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(grp, &pj, &group_job), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(grp, NULL, &group_job), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_future_job(grp, group_job, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.origin, SV2_FFI_JOB_ORIGIN_PREBUILT);
	CHECK(!job.has_template_id);
	CHECK_EQ(sv2_ffi_group_channel_activate_job(grp, group_job + 9, tip, 0x1d00ffff, 1700000000), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_group_channel_activate_job(grp, group_job, tip, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_activate_job(NULL, group_job, tip, 0x1d00ffff, 1700000000), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_remove_channel_id(grp, 9), SV2_FFI_OK);
	CHECK(!sv2_ffi_group_channel_has_channel_id(grp, 9));
	CHECK_EQ(sv2_ffi_group_channel_remove_channel_id(NULL, 9), SV2_FFI_ERR_INVALID);
	// a new size, and the group starts over
	CHECK_EQ(sv2_ffi_group_channel_set_full_extranonce_size(grp, 16), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_full_extranonce_size(grp), 16);
	CHECK(sv2_ffi_group_channel_is_empty(grp));
	CHECK_EQ(sv2_ffi_group_channel_set_full_extranonce_size(grp, 200), SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_group_channel_set_full_extranonce_size(NULL, 16), SV2_FFI_ERR_INVALID);

	// a client's custom job is the channel's active job at once
	memset(&custom, 0, sizeof(custom));
	custom.channel_id = 7;
	custom.request_id = 1;
	custom.token = bytes("t", 1);
	custom.version = 0x20000000;
	memcpy(custom.prev_hash, tip, 32);
	custom.ntime_start = 1700000000;
	custom.nbits = 0x1d00ffff;
	custom.coinbase_tx_version = 2;
	custom.coinbase_prefix = bytes(coinbase_prefix, sizeof(coinbase_prefix));
	custom.coinbase_tx_input_n_sequence = 0xffffffff;
	custom.coinbase_tx_outputs = bytes(reward_outputs, sizeof(reward_outputs));
	custom.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, &custom, &job_id), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, job_id);
	CHECK_EQ(job.origin, SV2_FFI_JOB_ORIGIN_CUSTOM);
	CHECK(!job.has_template_id);
	{
		Sv2FfiSetCustomMiningJob origin;
		Sv2FfiNewTemplate not_one;

		CHECK_EQ(sv2_ffi_extended_channel_job_origin_custom_job(ext, job_id, &origin, buf, sizeof(buf), &needed),
		         SV2_FFI_OK);
		CHECK(origin.request_id == 1 && origin.token.len == 1 && origin.token.data[0] == 't');
		CHECK(memcmp(origin.prev_hash, tip, 32) == 0);
		CHECK(origin.coinbase_tx_outputs.len == sizeof(reward_outputs) &&
		      memcmp(origin.coinbase_tx_outputs.data, reward_outputs, sizeof(reward_outputs)) == 0);
		CHECK_EQ(sv2_ffi_extended_channel_job_origin_template(ext, job_id, &not_one, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_JOB_ORIGIN);
	}
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, NULL, &job_id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, &custom, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(NULL, &custom, &job_id), SV2_FFI_ERR_INVALID);

	// a new prefix from the allocator, and the upstream part of a prefix
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ext, pfx_before, sizeof(pfx_before)), 4);
	CHECK_EQ(ext_rotate(ext, a), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_extranonce_prefix(ext, pfx_after, sizeof(pfx_after)), 4);
	CHECK(memcmp(pfx_before, pfx_after, 4) != 0);
	CHECK_EQ(ext_rotate(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(ext_rotate(NULL, a), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_extranonce_prefix(std, pfx_before, sizeof(pfx_before)), 12);
	CHECK_EQ(std_rotate(std, a), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_extranonce_prefix(std, pfx_after, sizeof(pfx_after)), 12);
	CHECK(memcmp(pfx_before, pfx_after, 12) != 0);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(ext, NULL, 0), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(ext, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(ext, buf, 40), SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(NULL, NULL, 0), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_extranonce_prefix(std, NULL, 0), SV2_FFI_OK);

	// the same channels as a Job Declaration Client opens them
	o.channel_id = 20;
	jdc_ext = ext_new_jdc(a, &o, true, (const uint8_t *)"miner", 5, &status);
	CHECK(jdc_ext != NULL);
	o.channel_id = 21;
	jdc_std = std_new_jdc(a, &o, false, (const uint8_t *)"miner", 5, &status);
	CHECK(jdc_std != NULL);
	jdc_grp = sv2_ffi_group_channel_new_for_job_declaration_client(101, 12, true, true, (const uint8_t *)"pool", 4,
	                                                              (const uint8_t *)"miner", 5, &status);
	CHECK(jdc_grp != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK(ext_new_jdc(a, &o, true, (const uint8_t *)"\xff", 1, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(ext_new_jdc(a, NULL, true, NULL, 0, &status) == NULL);
	CHECK(sv2_ffi_group_channel_new_for_job_declaration_client(1, 12, true, true, NULL, 4, NULL, 0, &status) == NULL);

	sv2_ffi_group_channel_free(jdc_grp);
	sv2_ffi_group_channel_free(grp);
	sv2_ffi_group_channel_free(NULL);
	sv2_ffi_extended_channel_free(jdc_ext);
	sv2_ffi_standard_channel_free(jdc_std);
	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);
}

// The jobs a client channel holds, by their state (future, past, stale),
// and the rest of what a client channel can be asked and told.
static void test_client_job_views(void) {
	static const uint8_t prefix[4] = {0xaa, 0xbb, 0x00, 0x01};
	static const uint8_t reward_outputs[] = {
		1, 0, 0xf2, 0x05, 0x2a, 0x01, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194,
		147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
	};
	static const uint8_t coinbase_prefix[] = {82, 0};
	uint8_t easy[32], buf[1024], tip_a[32] = {0xa}, tip_b[32] = {0xb}, long_pfx[40] = {0};
	char user[32];
	struct Sv2FfiClientExtendedChannel *ext;
	struct Sv2FfiClientStandardChannel *std;
	struct Sv2FfiClientGroupChannel *grp;
	Sv2FfiClientChannelOpen o;
	Sv2FfiNewExtendedMiningJob mj;
	Sv2FfiNewMiningJob nmj;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiSetCustomMiningJob custom;
	Sv2FfiSetCustomMiningJobSuccess success;
	Sv2FfiClientExtendedJob job;
	Sv2FfiClientStandardJob sjob;
	uint32_t ids[4], needed = 99;
	int32_t status = 99;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("miner", 5);
	o.nominal_hash_rate = 1.0e6f;
	o.target = easy;
	cli_pfx = bytes(prefix, sizeof(prefix));
	o.extranonce_size = 8;
	ext = cli_ext_new(&o, &status);
	std = cli_std_new(&o, &status);
	grp = sv2_ffi_client_group_channel_new(1);
	CHECK(ext != NULL && std != NULL && grp != NULL);
	if (!ext || !std || !grp) return;

	CHECK(sv2_ffi_client_group_channel_is_empty(grp));
	CHECK(sv2_ffi_client_group_channel_is_empty(NULL));
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(grp, 7, 12), SV2_FFI_OK);
	CHECK(!sv2_ffi_client_group_channel_is_empty(grp));

	// what the channels were opened with
	CHECK_EQ(sv2_ffi_client_extended_channel_user_identity(ext, (uint8_t *)user, sizeof(user)), 5);
	CHECK(memcmp(user, "miner", 5) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_user_identity(ext, (uint8_t *)user, 2), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_extended_channel_user_identity(NULL, (uint8_t *)user, 5), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_user_identity(std, (uint8_t *)user, sizeof(user)), 5);
	CHECK_EQ(sv2_ffi_client_extended_channel_upstream_prefix_len(ext), 4);
	CHECK_EQ(sv2_ffi_client_extended_channel_upstream_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_upstream_prefix_len(std), 4);
	CHECK_EQ(sv2_ffi_client_extended_channel_is_version_rolling(ext), 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_is_version_rolling(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_full_extranonce_size(ext), 12);
	CHECK_EQ(sv2_ffi_client_extended_channel_full_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_nominal_hashrate(ext, &f), SV2_FFI_OK);
	CHECK(f == 1.0e6f);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_nominal_hashrate(ext, 2.0e6f), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_nominal_hashrate(ext, &f), SV2_FFI_OK);
	CHECK(f == 2.0e6f);
	CHECK_EQ(sv2_ffi_client_extended_channel_nominal_hashrate(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_nominal_hashrate(NULL, 1.0f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_nominal_hashrate(std, &f), SV2_FFI_OK);
	CHECK(f == 1.0e6f);

	// a future job, by its id and among the future ones
	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 7;
	mj.job_id = 1;
	mj.version = 0x20000000;
	mj.version_rolling_allowed = true;
	mj.merkle_path = bytes(NULL, 0);
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_extended_channel_future_jobs_count(ext), 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_jobs_count(ext), 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_jobs_count(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job_ids(ext, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job_ids(ext, ids, 4, &needed), SV2_FFI_OK);
	CHECK(needed == 1 && ids[0] == 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job(ext, 1, &job, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK(needed > 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job(ext, 1, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(job.job_id == 1 && !job.has_ntime_start);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job(ext, 2, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job(ext, 1, NULL, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_future_job(NULL, 1, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);

	// activated, then replaced by another under the same tip: a past job
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 7;
	snp.job_id = 1;
	memcpy(snp.prev_hash, tip_a, 32);
	snp.ntime_start = 1700000000;
	snp.nbits = 0x1d00ffff;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	// the tip the channel is on already changes nothing
	CHECK_EQ(sv2_ffi_client_extended_channel_set_chain_tip(ext, tip_a, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(job.job_id == 1 && job.has_ntime_start && job.ntime_start == 1700000000);
	mj.job_id = 2;
	mj.has_ntime_start = true;
	mj.ntime_start = 1700000000;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_jobs_count(ext), 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job_ids(ext, ids, 4, &needed), SV2_FFI_OK);
	CHECK(needed == 1 && ids[0] == 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job(ext, 1, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job(ext, 2, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_jobs_count(ext), 0);

	// a Job Declaration Client is told of a new tip: everything goes stale
	CHECK_EQ(sv2_ffi_client_extended_channel_on_chain_tip_update(ext, tip_b, 0x1d00ffff, 1700000600), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_chain_tip_update(ext, NULL, 0x1d00ffff, 1700000600), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_chain_tip_update(NULL, tip_b, 0x1d00ffff, 1700000600), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_jobs_count(ext), 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_jobs_count(ext), 2);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job_ids(ext, ids, 4, &needed), SV2_FFI_OK);
	CHECK(needed == 2 && ids[0] + ids[1] == 3);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job(ext, 2, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, 2);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job(ext, 9, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);

	// its own custom job, once the upstream accepted it
	memset(&custom, 0, sizeof(custom));
	custom.channel_id = 7;
	custom.request_id = 1;
	custom.token = bytes("t", 1);
	custom.version = 0x20000000;
	memcpy(custom.prev_hash, tip_b, 32);
	custom.ntime_start = 1700000600;
	custom.nbits = 0x1d00ffff;
	custom.coinbase_tx_version = 2;
	custom.coinbase_prefix = bytes(coinbase_prefix, sizeof(coinbase_prefix));
	custom.coinbase_tx_input_n_sequence = 0xffffffff;
	custom.coinbase_tx_outputs = bytes(reward_outputs, sizeof(reward_outputs));
	custom.merkle_path = bytes(NULL, 0);
	success.channel_id = 7;
	success.request_id = 1;
	success.job_id = 77;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(ext, &custom, &success), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.job_id, 77);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(ext, NULL, &success), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(ext, &custom, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(NULL, &custom, &success),
	         SV2_FFI_ERR_INVALID);

	// the upstream part of the prefix
	CHECK_EQ(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(ext, prefix, sizeof(prefix)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(ext, long_pfx, sizeof(long_pfx)),
	         SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(ext, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(NULL, prefix, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(std, prefix, sizeof(prefix)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_chain_tip(ext, NULL, 0x1d00ffff, 1), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_chain_tip(NULL, tip_a, 0x1d00ffff, 1), SV2_FFI_ERR_INVALID);

	// the standard channel's jobs, the same way
	memset(&nmj, 0, sizeof(nmj));
	nmj.channel_id = 7;
	nmj.job_id = 1;
	nmj.version = 0x20000000;
	memset(nmj.merkle_root, 0x33, 32);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(std, &nmj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_jobs_count(std), 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job_ids(std, ids, 4, &needed), SV2_FFI_OK);
	CHECK(needed == 1 && ids[0] == 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job(std, 1, &sjob), SV2_FFI_OK);
	CHECK(sjob.job_id == 1 && !sjob.has_ntime_start);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job(std, 2, &sjob), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job(std, 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job(NULL, 1, &sjob), SV2_FFI_ERR_INVALID);
	snp.job_id = 1;
	memcpy(snp.prev_hash, tip_a, 32);
	snp.ntime_start = 1700000000;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_OK);
	nmj.job_id = 2;
	nmj.has_ntime_start = true;
	nmj.ntime_start = 1700000000;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(std, &nmj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_jobs_count(std), 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job_ids(std, ids, 4, &needed), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job(std, 1, &sjob), SV2_FFI_OK);
	CHECK(sjob.job_id == 1 && sjob.has_ntime_start);
	// another tip: the jobs of the first go stale
	CHECK_EQ(sv2_ffi_client_standard_channel_set_chain_tip(std, tip_b, 0x1d00ffff, 1700000600), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_chain_tip(std, NULL, 0x1d00ffff, 1700000600), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_jobs_count(std), 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_jobs_count(std), 2);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_job_ids(std, ids, 4, &needed), SV2_FFI_OK);
	CHECK_EQ(needed, 2);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_job(std, 2, &sjob), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_job(std, 9, &sjob), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_jobs_count(NULL), SV2_FFI_ERR_INVALID);

	sv2_ffi_client_group_channel_free(grp);
	sv2_ffi_client_extended_channel_free(ext);
	sv2_ffi_client_standard_channel_free(std);
}

// What channels_sv2 offers next to its channels, the rest of the allocator,
// and what a channel's share accounting can be asked.
static void test_utilities(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	static const uint8_t upstream[3] = {1, 2, 3};
	static const uint8_t reward_outputs[] = {
		1, 0, 0xf2, 0x05, 0x2a, 0x01, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194,
		147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
	};
	uint8_t easy[32], target[32], zero[32] = {0}, hash[32], other[32], root[32], id[32], path[64], out[40];
	uint8_t extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	char code[64];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ch;
	struct Sv2FfiVardiff *v;
	Sv2FfiChannelOpen o;
	Sv2FfiPrebuiltJob job;
	Sv2FfiSubmitSharesExtended share;
	uint32_t n = 99, job_id = 0;
	uint64_t t = 0;
	int32_t status = 99, r;
	double rate = 0;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	CHECK_EQ(SV2_FFI_VERSION_ROLLING_MASK, 0x1fffffe0);
	CHECK_EQ(SV2_FFI_MAX_FUTURE_BLOCK_TIME, 7200);
	CHECK_EQ(SV2_FFI_MAX_SCRIPT_SIG_SIZE, 100);
	CHECK_EQ(SV2_FFI_MAX_EXTRANONCE_LEN, 32);
	CHECK_EQ(sv2_ffi_seen_shares_budget(1.0), SV2_FFI_MIN_SEEN_SHARES_CAP);
	CHECK_EQ(sv2_ffi_seen_shares_budget(1.0e12), SV2_FFI_MAX_SEEN_SHARES_CAP);
	CHECK_EQ(sv2_ffi_seen_shares_budget(8.0), 8 * SV2_FFI_WORST_CASE_TIP_MINUTES * SV2_FFI_SEEN_SHARES_MARGIN);
	CHECK_EQ(sv2_ffi_extranonce_bytes_needed(1), 1);
	CHECK_EQ(sv2_ffi_extranonce_bytes_needed(1024), 2);

	// a hashrate and the target for it, there and back
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, 6.0, target), SV2_FFI_OK);
	CHECK(memcmp(target, zero, 32) != 0);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(target, 6.0, &rate), SV2_FFI_OK);
	CHECK(rate > 0.99e12 && rate < 1.01e12);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(-1.0, 6.0, target), SV2_FFI_ERR_CH_HASHRATE_NEGATIVE);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, 0.0, target), SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, 6.0, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(zero, 6.0, &rate), SV2_FFI_ERR_CH_HASHRATE_OVERFLOW);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(easy, 0.0, &rate), SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(target, -6.0, &rate), SV2_FFI_ERR_CH_HASHRATE_NEGATIVE);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(zero, 0.0, &rate), SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(NULL, 6.0, &rate), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(easy, 6.0, NULL), SV2_FFI_ERR_INVALID);

	// a merkle root: with no path it is the coinbase id, and bytes that are
	// no coinbase have none
	memset(id, 0x11, sizeof(id));
	memset(path, 0x22, sizeof(path));
	CHECK_EQ(sv2_ffi_merkle_root_from_coinbase_id(id, NULL, 0, root), SV2_FFI_OK);
	CHECK(memcmp(root, id, 32) == 0);
	CHECK_EQ(sv2_ffi_merkle_root_from_coinbase_id(id, path, 2, root), SV2_FFI_OK);
	CHECK(memcmp(root, id, 32) != 0);
	CHECK_EQ(sv2_ffi_merkle_root_from_coinbase_id(NULL, path, 2, root), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_merkle_root_from_coinbase_id(id, NULL, 2, root), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_merkle_root_from_coinbase_id(id, path, 2, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_merkle_root_from_path(cb_prefix, sizeof(cb_prefix), cb_suffix, sizeof(cb_suffix), path, 12, path, 2,
	                                       root),
	         SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_merkle_root_from_path(path, 8, path, 8, NULL, 0, NULL, 0, root), SV2_FFI_ERR_CH_MERKLE_ROOT);
	CHECK_EQ(sv2_ffi_merkle_root_from_path(NULL, 8, path, 8, NULL, 0, NULL, 0, root), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_merkle_root_from_path(cb_prefix, sizeof(cb_prefix), cb_suffix, sizeof(cb_suffix), path, 12, NULL, 0,
	                                       NULL),
	         SV2_FFI_ERR_INVALID);

	// coinbase outputs, with their count and without
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_outputs, sizeof(reward_outputs), NULL, 0, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_outputs, 5, NULL, 0, &n), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK_EQ(sv2_ffi_deserialize_outputs(NULL, 5, NULL, 0, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_outputs, sizeof(reward_outputs), NULL, 0, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(reward_outputs + 1, sizeof(reward_outputs) - 1, 1, NULL, 0), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(reward_outputs + 1, sizeof(reward_outputs) - 1, 2, NULL, 0),
	         SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(NULL, 4, 1, NULL, 0), SV2_FFI_ERR_INVALID);

	// the vardiff state of a channel
	v = sv2_ffi_vardiff_new(100.0f);
	CHECK(v != NULL);
	if (!v) return;
	CHECK_EQ(sv2_ffi_vardiff_min_allowed_hashrate(v, &f), SV2_FFI_OK);
	CHECK(f == 100.0f);
	CHECK_EQ(sv2_ffi_vardiff_shares_since_last_update(v, &n), SV2_FFI_OK);
	CHECK_EQ(n, 0);
	CHECK_EQ(sv2_ffi_vardiff_increment_shares(v), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_shares_since_last_update(v, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_vardiff_set_shares_since_last_update(v, 500), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_shares_since_last_update(v, &n), SV2_FFI_OK);
	CHECK_EQ(n, 500);
	CHECK_EQ(sv2_ffi_vardiff_last_update_timestamp(v, &t), SV2_FFI_OK);
	CHECK(t > 1700000000);
	// long after the last adjustment, with far more shares than asked for
	CHECK_EQ(sv2_ffi_vardiff_set_timestamp_of_last_update(v, t - 600), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e6, 6.0, target), SV2_FFI_OK);
	r = sv2_ffi_vardiff_try_vardiff(v, 1.0e6f, target, 6.0f, &f);
	CHECK_EQ(r, 1);
	CHECK(f > 1.0e6f);
	// right after an adjustment it leaves the channel alone
	CHECK_EQ(sv2_ffi_vardiff_reset_counter(v), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_try_vardiff(v, 1.0e6f, target, 6.0f, &f), 0);
	CHECK_EQ(sv2_ffi_vardiff_try_vardiff(v, 1.0e6f, NULL, 6.0f, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_try_vardiff(v, 1.0e6f, target, 6.0f, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_try_vardiff(NULL, 1.0e6f, target, 6.0f, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_increment_shares(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_shares_since_last_update(v, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_set_shares_since_last_update(NULL, 1), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_last_update_timestamp(NULL, &t), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_set_timestamp_of_last_update(NULL, 1), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_reset_counter(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_vardiff_min_allowed_hashrate(v, NULL), SV2_FFI_ERR_INVALID);
	sv2_ffi_vardiff_free(v);
	sv2_ffi_vardiff_free(NULL);

	// an allocator under an upstream prefix, and what an allocator is made of
	a = sv2_ffi_extranonce_allocator_new_from_upstream_prefix(upstream, sizeof(upstream), local, sizeof(local), 16, 1024, 1,
	                                                          seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix_len(a), 3);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_prefix_len(a), 2);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_index_len(a), 2);
	CHECK_EQ(sv2_ffi_extranonce_allocator_full_prefix_len(a), 8);
	CHECK_EQ(sv2_ffi_extranonce_allocator_total_extranonce_len(a), 16);
	CHECK_EQ(sv2_ffi_extranonce_allocator_rollable_size(a), 8);
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix(a, out, sizeof(out)), 3);
	CHECK(memcmp(out, upstream, 3) == 0);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_prefix(a, out, sizeof(out)), 2);
	CHECK(memcmp(out, local, 2) == 0);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_prefix(a, out, 1), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extranonce_allocator_max_channels(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1024);
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, 0);
	// a longer upstream prefix makes the whole extranonce longer
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_upstream_prefix(a, path, 5), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix_len(a), 5);
	CHECK_EQ(sv2_ffi_extranonce_allocator_total_extranonce_len(a), 18);
	CHECK_EQ(sv2_ffi_extranonce_allocator_rollable_size(a), 8);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_upstream_prefix(a, path, 30), SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_upstream_prefix(a, NULL, 5), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_upstream_prefix(NULL, path, 5), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_index_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_full_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_total_extranonce_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix(NULL, out, sizeof(out)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_local_prefix(NULL, out, sizeof(out)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_max_channels(a, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(NULL, &n), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(upstream, 3, local, 2, 16, 1024, 1, NULL, NULL) == NULL);
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(NULL, 3, local, 2, 16, 1024, 1, seed, NULL) == NULL);
	sv2_ffi_extranonce_allocator_free(a);

	// what a channel's share accounting can be asked
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	ch = ext_new(a, &o, &status);
	CHECK(a != NULL && ch != NULL);
	if (!a || !ch) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(a, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ch, easy), SV2_FFI_OK);
	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ch, &job, &job_id), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, zero), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(ch, job_id, zero, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.sequence_number = 1;
	share.job_id = job_id;
	share.nonce = 42;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ch, &share, other, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_DUPLICATE);
	CHECK_EQ(sv2_ffi_extended_channel_is_share_seen(ch, hash), 1);
	memset(other, 0x77, sizeof(other));
	CHECK_EQ(sv2_ffi_extended_channel_is_share_seen(ch, other), 0);
	CHECK_EQ(sv2_ffi_extended_channel_is_share_seen(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_is_share_seen(NULL, hash), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_seen_shares_budget_exhausted(ch), 0);
	CHECK_EQ(sv2_ffi_extended_channel_seen_shares_budget_exhausted(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares_error_count(ch, (const uint8_t *)"duplicate-share", 15, &n),
	         SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares_error_count(ch, (const uint8_t *)"stale-share", 11, &n), SV2_FFI_OK);
	CHECK_EQ(n, 0);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares_error_count(ch, (const uint8_t *)"\xff", 1, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares_error_count(ch, NULL, 4, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares_error_count(NULL, (const uint8_t *)"x", 1, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares(ch, 0, (uint8_t *)code, sizeof(code), &n), 15);
	CHECK(memcmp(code, "duplicate-share", 15) == 0 && n == 1);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares(ch, 0, (uint8_t *)code, 3, &n), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares(ch, 1, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares(ch, 0, (uint8_t *)code, sizeof(code), NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_rejected_shares(NULL, 0, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	sv2_ffi_extended_channel_free(ch);
	sv2_ffi_extranonce_allocator_free(a);
}

// What the message crates offer next to their messages: the flags and the
// versions of a SetupConnection, the names of the message types, and the
// error code strings.
static void test_protocol(void) {
	char name[64];
	Sv2FfiBytes code;

	CHECK_EQ(SV2_FFI_PROTOCOL_MINING, 0);
	CHECK_EQ(SV2_FFI_PROTOCOL_JOB_DECLARATION, 1);
	CHECK_EQ(SV2_FFI_PROTOCOL_TEMPLATE_DISTRIBUTION, 2);
	// REQUIRES_STANDARD_JOBS is bit 0, REQUIRES_WORK_SELECTION bit 1 and
	// REQUIRES_VERSION_ROLLING bit 2
	CHECK(sv2_ffi_has_requires_std_job(1) && !sv2_ffi_has_requires_std_job(6));
	CHECK(sv2_ffi_has_work_selection(2) && !sv2_ffi_has_work_selection(5));
	CHECK(sv2_ffi_has_version_rolling(4) && !sv2_ffi_has_version_rolling(3));
	CHECK(sv2_ffi_has_declare_tx_data(1) && !sv2_ffi_has_declare_tx_data(0));
	CHECK_EQ(sv2_ffi_setup_connection_set_requires_standard_job(4), 5);
	CHECK(sv2_ffi_setup_connection_requires_standard_job(5) && !sv2_ffi_setup_connection_requires_standard_job(4));
	CHECK_EQ(sv2_ffi_setup_connection_allow_full_template_mode(0), 1);
	// a requirement set on one side has to be set on the other; template
	// distribution has no flags to check
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_MINING, 0, 0));
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_MINING, 0, 2));
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_MINING, 6, 6));
	CHECK(!sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_MINING, 2, 0));
	CHECK(!sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_MINING, 4, 2));
	CHECK(!sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_TEMPLATE_DISTRIBUTION, 0, 0));
	CHECK(!sv2_ffi_setup_connection_check_flags(9, 0, 0));
	CHECK_EQ(sv2_ffi_setup_connection_get_version(2, 2, 2, 2), 2);
	CHECK_EQ(sv2_ffi_setup_connection_get_version(2, 5, 2, 3), 3);
	CHECK_EQ(sv2_ffi_setup_connection_get_version(3, 5, 2, 2), SV2_FFI_ERR_UNSUPPORTED);
	// version 0 is a version
	CHECK_EQ(sv2_ffi_setup_connection_get_version(0, 0, 0, 0), 0);

	CHECK_EQ(sv2_ffi_message_type_name(SV2_FFI_MSG_SETUP_CONNECTION, (uint8_t *)name, sizeof(name)), 15);
	CHECK(memcmp(name, "SetupConnection", 15) == 0);
	CHECK_EQ(sv2_ffi_message_type_name(SV2_FFI_MSG_SETUP_CONNECTION, (uint8_t *)name, 3), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_message_type_name(SV2_FFI_MSG_SETUP_CONNECTION, NULL, 30), SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_message_type_name(0xee, (uint8_t *)name, sizeof(name)) > 0);

	code = sv2_ffi_error_code(SV2_FFI_ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL);
	CHECK(str_eq(code, "unsupported-protocol"));
	code = sv2_ffi_error_code(SV2_FFI_ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE);
	CHECK(str_eq(code, "duplicate-share"));
	// the same string a channel status gives
	CHECK(str_eq(sv2_ffi_channel_error_code(SV2_FFI_ERR_SHARE_DUPLICATE), "duplicate-share"));
	CHECK(str_eq(sv2_ffi_channel_error_code(SV2_FFI_ERR_CH_UPDATE_MAX_TARGET), "max-target-out-of-range"));
	CHECK(str_eq(sv2_ffi_channel_error_code(SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE), "invalid-nominal-hashrate"));
	CHECK_EQ(sv2_ffi_error_code(100000).len, 0);
}

// An unencrypted session: the same records, as plain frames.
static void test_plain_session(void) {
	struct Sv2FfiPlain *a = sv2_ffi_plain_new(), *b = sv2_ffi_plain_new();
	uint8_t wire[512], target[32];
	uint32_t consumed = 99;
	Sv2FfiMessage m, back;
	int n, i;

	CHECK(a != NULL && b != NULL);
	if (!a || !b) return;
	memset(target, 0x11, sizeof(target));
	memset(&m, 0, sizeof(m));
	m.msg_type = SV2_FFI_MSG_SET_TARGET;
	m.u.set_target.channel_id = 7;
	memcpy(m.u.set_target.target, target, 32);
	n = sv2_ffi_plain_encoded_size(&m);
	// a 6 byte header, then the u32 channel id and the target
	CHECK_EQ(n, 6 + 4 + 32);
	CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, sizeof(wire)), n);
	CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, 10), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_plain_encode(a, NULL, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_plain_encode(NULL, &m, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_plain_encoded_size(NULL), SV2_FFI_ERR_INVALID);
	// a byte at a time, then the frame after it in one piece
	// the decoder says what it is missing: the header, then the payload
	CHECK_EQ(sv2_ffi_plain_read_len(b), 6);
	CHECK_EQ(sv2_ffi_plain_read_len(NULL), SV2_FFI_ERR_INVALID);
	for (i = 0; i < n - 1; i++) {
		CHECK_EQ(sv2_ffi_plain_try_decode(b, wire + i, 1, &consumed, &back), SV2_FFI_NEED_MORE);
		CHECK_EQ(consumed, 1);
		CHECK_EQ(sv2_ffi_plain_read_len(b), i < 5 ? 5 - i : n - 1 - i);
	}
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire + n - 1, 1, &consumed, &back), SV2_FFI_OK);
	CHECK_EQ(back.msg_type, SV2_FFI_MSG_SET_TARGET);
	CHECK_EQ(back.u.set_target.channel_id, 7);
	CHECK(memcmp(back.u.set_target.target, target, 32) == 0);
	CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, sizeof(wire)), n);
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, &consumed, &back), SV2_FFI_OK);
	CHECK_EQ(consumed, (uint32_t)n);
	// a frame of a type nobody knows is reported, and the session goes on
	wire[2] = 0x7f;
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, &consumed, &back), SV2_FFI_ERR_UNSUPPORTED);
	CHECK_EQ(consumed, (uint32_t)n);
	wire[2] = SV2_FFI_MSG_SET_TARGET;
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, &consumed, &back), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_plain_try_decode(b, NULL, 0, &consumed, &back), SV2_FFI_NEED_MORE);
	consumed = 99;
	CHECK_EQ(sv2_ffi_plain_try_decode(b, NULL, 4, &consumed, &back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(consumed, 0);
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, NULL, &back), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, &consumed, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_plain_try_decode(NULL, wire, (uint32_t)n, &consumed, &back), SV2_FFI_ERR_INVALID);
	// a frame that ends before its message does, then a good one
	{
		uint8_t bad[9] = {0, 0, SV2_FFI_MSG_SET_TARGET, 3, 0, 0, 1, 2, 3};

		bad[1] = 0x80; // the channel_msg bit SetTarget has
		CHECK_EQ(sv2_ffi_plain_try_decode(b, bad, sizeof(bad), &consumed, &back), SV2_FFI_ERR_TRUNCATED);
		CHECK_EQ(consumed, sizeof(bad));
		CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)n, &consumed, &back), SV2_FFI_OK);
		CHECK_EQ(back.u.set_target.channel_id, 7);
	}
	// a template distribution message, whose byte fields stay valid until
	// the session's next decode
	{
		static const uint8_t outputs[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 0x51};
		uint8_t path[32];
		int len;

		memset(path, 0x3c, sizeof(path));
		memset(&m, 0, sizeof(m));
		m.msg_type = SV2_FFI_MSG_NEW_TEMPLATE;
		m.u.new_template.template_id = 9;
		m.u.new_template.coinbase_prefix = bytes("\x52", 1);
		m.u.new_template.coinbase_tx_outputs_count = 1;
		m.u.new_template.coinbase_tx_outputs = bytes(outputs, sizeof(outputs));
		m.u.new_template.merkle_path_count = 1;
		m.u.new_template.merkle_path = bytes(path, sizeof(path));
		len = sv2_ffi_plain_encoded_size(&m);
		CHECK(len > 0 && (size_t)len <= sizeof(wire));
		CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, sizeof(wire)), len);
		CHECK_EQ(sv2_ffi_plain_try_decode(b, wire, (uint32_t)len, &consumed, &back), SV2_FFI_OK);
		// the caller's buffer can go: the record points into the session
		memset(wire, 0, sizeof(wire));
		CHECK_EQ(back.msg_type, SV2_FFI_MSG_NEW_TEMPLATE);
		CHECK_EQ(back.u.new_template.template_id, 9);
		CHECK(bytes_eq(back.u.new_template.coinbase_tx_outputs, outputs, sizeof(outputs)));
		CHECK(bytes_eq(back.u.new_template.merkle_path, path, sizeof(path)));
		// records the encoder refuses
		m.u.new_template.merkle_path_count = 2;
		CHECK_EQ(sv2_ffi_plain_encoded_size(&m), SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
		m.msg_type = 0xee;
		CHECK_EQ(sv2_ffi_plain_encoded_size(&m), SV2_FFI_ERR_INVALID);
		CHECK_EQ(sv2_ffi_plain_encode(a, &m, wire, sizeof(wire)), SV2_FFI_ERR_INVALID);
	}
	sv2_ffi_plain_free(a);
	sv2_ffi_plain_free(b);
	sv2_ffi_plain_free(NULL);
}

// A server that acknowledges on its own clock opens its channels with a
// batch size of 0, and closes the batch when it is time.
static void test_partial_share_batch(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], zero[32] = {0}, hash[32], root[32], extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *ext;
	struct Sv2FfiStandardChannel *std;
	Sv2FfiChannelOpen o;
	Sv2FfiPrebuiltJob job;
	Sv2FfiSubmitSharesExtended es;
	Sv2FfiSubmitSharesStandard ss;
	Sv2FfiShareAccounting acc;
	uint32_t job_id = 0;
	int32_t status = 99;
	bool changed;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 0;
	o.expected_shares_per_minute = 8.0f;
	ext = ext_new(a, &o, &status);
	o.channel_id = 9;
	std = std_new(a, &o, &status);
	CHECK(a != NULL && ext != NULL && std != NULL);
	if (!a || !ext || !std) return;
	// `changed` is written, whatever it held
	memset(&changed, 0xcc, sizeof(changed));
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_target(ext, easy, &changed), SV2_FFI_OK);
	CHECK(changed == true);
	memset(&changed, 0xcc, sizeof(changed));
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_target(std, easy, &changed), SV2_FFI_OK);
	CHECK(changed == true);

	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);

	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, zero), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &job, &job_id), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(ext, job_id, zero, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_close_partial_share_batch(ext), 0);
	// with a batch size of 0 the flag is the crate's "0 accepted of 0": it
	// is only read after a share was accepted
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ext, &acc), SV2_FFI_OK);
	CHECK(acc.should_acknowledge);
	CHECK_EQ(acc.last_batch_accepted, 0);
	memset(&es, 0, sizeof(es));
	es.channel_id = 7;
	es.sequence_number = 1;
	es.job_id = job_id;
	es.nonce = 42;
	es.ntime = 1700000001;
	es.version = 0x20000000;
	es.extranonce = bytes(extranonce, sizeof(extranonce));
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ext, &es, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(ext, &acc), SV2_FFI_OK);
	CHECK(!acc.should_acknowledge);
	CHECK_EQ(acc.last_batch_accepted, 1);
	// one share waits for its SubmitShares.Success: once
	CHECK_EQ(sv2_ffi_extended_channel_close_partial_share_batch(ext), 1);
	CHECK_EQ(sv2_ffi_extended_channel_close_partial_share_batch(ext), 0);

	CHECK_EQ(std_prebuilt(std, &job, &job_id, root), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(std, job_id, zero, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	memset(&ss, 0, sizeof(ss));
	ss.channel_id = 9;
	ss.sequence_number = 1;
	ss.job_id = job_id;
	ss.nonce = 1;
	ss.ntime = 1700000001;
	ss.version = 0x20000000;
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(std, &ss, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK_EQ(sv2_ffi_standard_channel_share_accounting(std, &acc), SV2_FFI_OK);
	CHECK(!acc.should_acknowledge);
	CHECK_EQ(sv2_ffi_standard_channel_close_partial_share_batch(std), 1);
	CHECK_EQ(sv2_ffi_standard_channel_close_partial_share_batch(std), 0);

	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);
}

static void test_standard_channel(void) {
	static const uint8_t local[] = {0xcc};
	uint8_t easy[32], prefix[32], target[32], derived[32], root[32], hash[32], zero[32] = {0}, tip[32] = {2};
	uint8_t coinbase[512];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiStandardChannel *ch;
	Sv2FfiChannelOpen o;
	Sv2FfiPrebuiltJob job;
	Sv2FfiSubmitSharesStandard share;
	Sv2FfiShareAccounting acc;
	uint32_t job_id = 0, old_job, coinbase_len = 99;
	int32_t status = 99, r = 0, prefix_len, valid = 0, blocks = 0;

	memset(easy, 0xff, sizeof(easy));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 16, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;

	memset(&o, 0, sizeof(o));
	o.channel_id = 9;
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.share_batch_size = 2;
	o.expected_shares_per_minute = 8.0f;
	// the user identity comes from the miner, UTF-8 or not
	o.user_identity = bytes("\xff\xfe", 2);
	CHECK(std_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	o.user_identity = bytes("worker.std", 10);
	ch = std_new(a, &o, &status);
	CHECK(ch != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!ch) {
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}
	// the whole extranonce is the channel's
	prefix_len = sv2_ffi_standard_channel_extranonce_prefix(ch, prefix, sizeof(prefix));
	CHECK_EQ(prefix_len, 12);
	CHECK_EQ(prefix[0], 0xcc);
	CHECK_EQ(sv2_ffi_standard_channel_extranonce_prefix(ch, prefix, 11), SV2_FFI_ERR_OVERFLOW);

	CHECK_EQ(sv2_ffi_standard_channel_target(ch, derived), SV2_FFI_OK);
	CHECK(memcmp(derived, zero, 32) != 0 && memcmp(derived, easy, 32) != 0);
	CHECK_EQ(sv2_ffi_standard_channel_target(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_update(ch, 1.0e9f, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, derived, 32) != 0);
	CHECK_EQ(sv2_ffi_standard_channel_update(NULL, 1.0e9f, easy), SV2_FFI_ERR_INVALID);
	// a hashrate of the server's own vardiff keeps the max target
	CHECK_EQ(sv2_ffi_standard_channel_update(ch, 2.0e9f, NULL), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_requested_max_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_standard_channel_set_target(ch, zero), SV2_FFI_ERR_CH_TARGET);
	CHECK_EQ(sv2_ffi_standard_channel_set_target(ch, easy), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_target(ch, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);

	// a future job and its merkle root, which the crate computes from the
	// job's bytes and the channel's extranonce; no buffer for the root is
	// refused before the channel takes the job
	memset(&job, 0, sizeof(job));
	job.version = 0x20000000;
	job.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	job.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	job.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_standard_channel_prebuilt_job(ch, &job, NULL), SV2_FFI_ERR_INVALID);
	memset(root, 0, sizeof(root));
	CHECK_EQ(std_prebuilt(ch, &job, &job_id, root), SV2_FFI_OK);
	CHECK(memcmp(root, zero, 32) != 0);
	CHECK_EQ(sv2_ffi_standard_channel_job_target(ch, job_id, target), SV2_FFI_ERR_CH_JOB_ID);
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(ch, job_id, tip, 0x207fffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_job_target(ch, job_id, target), SV2_FFI_OK);
	CHECK(memcmp(target, easy, 32) == 0);

	// shares until one is a block, which hands back the whole coinbase
	memset(&share, 0, sizeof(share));
	share.channel_id = 9;
	share.job_id = job_id;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	for (share.nonce = 1; share.nonce < 100 && !blocks; share.nonce++) {
		Sv2FfiBlockFound found = {true, 99};
		share.sequence_number = share.nonce;
		r = sv2_ffi_standard_channel_validate_share(ch, &share, hash, coinbase, sizeof(coinbase), &coinbase_len, &found);
		// a prebuilt job has no template, block or not
		CHECK(!found.has_template_id && found.template_id == 0);
		if (r == SV2_FFI_SHARE_VALID) {
			valid++;
			CHECK_EQ(coinbase_len, 0);
		} else {
			CHECK_EQ(r, SV2_FFI_SHARE_BLOCK);
			blocks++;
		}
	}
	CHECK_EQ(blocks, 1);
	CHECK_EQ(coinbase_len, sizeof(cb_prefix) + 12 + sizeof(cb_suffix));
	CHECK(memcmp(coinbase, cb_prefix, sizeof(cb_prefix)) == 0);
	CHECK(memcmp(coinbase + sizeof(cb_prefix), prefix, 12) == 0);
	CHECK(memcmp(coinbase + sizeof(cb_prefix) + 12, cb_suffix, sizeof(cb_suffix)) == 0);
	CHECK_EQ(sv2_ffi_standard_channel_share_accounting(ch, &acc), SV2_FFI_OK);
	CHECK_EQ(acc.shares_accepted, valid + 1);
	CHECK_EQ(acc.blocks_found, 1);
	CHECK_EQ(acc.share_batch_size, 2);
	CHECK_EQ(acc.shares_rejected, 0);

	// the same share again, then one on a job the next tip made stale
	share.nonce--;
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(ch, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_DUPLICATE);
	old_job = job_id;
	CHECK_EQ(std_prebuilt(ch, &job, &job_id, root), SV2_FFI_OK);
	tip[0] = 3;
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(ch, job_id, tip, 0x207fffff, 1700000200), SV2_FFI_OK);
	share.job_id = old_job;
	share.nonce = 1000;
	{
		// a refused share names no template
		Sv2FfiBlockFound found = {true, 99};
		CHECK_EQ(sv2_ffi_standard_channel_validate_share(ch, &share, hash, NULL, 0, NULL, &found), SV2_FFI_ERR_SHARE_STALE);
		CHECK(!found.has_template_id && found.template_id == 0);
		found.has_template_id = true;
		CHECK_EQ(sv2_ffi_standard_channel_validate_share(NULL, &share, hash, NULL, 0, NULL, &found), SV2_FFI_ERR_INVALID);
		CHECK(!found.has_template_id);
	}
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(ch, &share, NULL, NULL, 0, NULL, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_share_accounting(ch, &acc), SV2_FFI_OK);
	CHECK_EQ(acc.shares_rejected, 2);
	CHECK_EQ(sv2_ffi_standard_channel_share_accounting(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_close_partial_share_batch(ch), 0);
	CHECK_EQ(sv2_ffi_standard_channel_close_partial_share_batch(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_hashrate_target(ch, derived), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_hashrate_target(ch, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_hashrate_target(NULL, derived), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_target(ch, easy, NULL), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_target(ch, NULL, NULL), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_target(NULL, easy, NULL), SV2_FFI_ERR_INVALID);

	sv2_ffi_standard_channel_free(ch);
	sv2_ffi_standard_channel_free(NULL);
	sv2_ffi_extranonce_allocator_free(a);
}

static void test_client_extended_channel(void) {
	static const uint8_t local[] = {0xaa, 0xbb};
	static const uint8_t rotated[] = {0x11, 0x22, 0x33, 0x44};
	uint8_t easy[32], harder[32], zero[32] = {0}, srv_pfx[32], got_pfx[32], got_tgt[32];
	uint8_t cli_hash[32], srv_hash[32], path[64], tip[32] = {7}, tip2[32] = {8};
	uint8_t extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8}, long_extranonce[33] = {0};
	uint8_t job_buf[512];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiExtendedChannel *srv;
	struct Sv2FfiClientExtendedChannel *cli;
	Sv2FfiChannelOpen so;
	Sv2FfiClientChannelOpen co;
	Sv2FfiPrebuiltJob pj;
	Sv2FfiNewExtendedMiningJob mj;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiClientExtendedJob active;
	Sv2FfiChainTip ctip;
	Sv2FfiSubmitSharesExtended share;
	Sv2FfiShareAccounting srv_acc;
	Sv2FfiClientShareAccounting cli_acc;
	uint32_t job_id = 0, needed = 99, expected_needed = 0;
	int32_t status = 99, pfx_len, r = 0;

	memset(easy, 0xff, sizeof(easy));
	memset(harder, 0xff, sizeof(harder));
	harder[31] = 0x0f;
	memset(path, 0x3c, sizeof(path));

	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;

	memset(&so, 0, sizeof(so));
	so.channel_id = 17;
	so.user_identity = bytes("miner.ext", 9);
	so.nominal_hash_rate = 6.0e12f;
	so.max_target = easy;
	so.rollable_extranonce_size = 8;
	so.share_batch_size = 1;
	so.expected_shares_per_minute = 6.0f;
	srv = ext_new(a, &so, &status);
	CHECK(srv != NULL);
	if (!srv) {
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}
	CHECK_EQ(sv2_ffi_extended_channel_set_target(srv, easy), SV2_FFI_OK);
	pfx_len = sv2_ffi_extended_channel_extranonce_prefix(srv, srv_pfx, sizeof(srv_pfx));
	CHECK_EQ(pfx_len, 4);

	// constructor validation: NULL, zero target, bad UTF-8, extranonce > 32
	memset(&co, 0, sizeof(co));
	co.channel_id = 17;
	co.user_identity = bytes("miner.ext", 9);
	co.nominal_hash_rate = 6.0e12f;
	co.target = zero;
	cli_pfx = bytes(srv_pfx, (size_t)pfx_len);
	co.extranonce_size = 8;
	CHECK(cli_ext_new(NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(cli_ext_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_TARGET);
	co.target = easy;
	co.user_identity = bytes("\xff\xfe", 2);
	CHECK(cli_ext_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	co.user_identity = bytes("miner.ext", 9);
	co.extranonce_size = 30;
	CHECK(cli_ext_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	co.extranonce_size = 8;

	cli = cli_ext_new(&co, &status);
	CHECK(cli != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!cli) {
		sv2_ffi_extended_channel_free(srv);
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}

	CHECK_EQ(sv2_ffi_client_extended_channel_rollable_extranonce_size(cli), 8);
	CHECK_EQ(sv2_ffi_client_extended_channel_rollable_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_extranonce_prefix(cli, got_pfx, sizeof(got_pfx)), 4);
	CHECK(memcmp(got_pfx, srv_pfx, 4) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_extranonce_prefix(cli, got_pfx, 2), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_extended_channel_target(cli, got_tgt), SV2_FFI_OK);
	CHECK(memcmp(got_tgt, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_target(cli, zero), SV2_FFI_ERR_CH_TARGET);

	// before any job or tip
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, sizeof(job_buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(needed, 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_chain_tip(cli, &ctip), SV2_FFI_ERR_CH_CHAIN_TIP);

	// future job queued, then prefix rotated before SetNewPrevHash
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(path, sizeof(path));
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(srv, &pj, &job_id), SV2_FFI_OK);

	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 17;
	mj.job_id = job_id;
	mj.version = 0x20000000;
	mj.version_rolling_allowed = true;
	mj.merkle_path_count = 2;
	mj.merkle_path = bytes(path, sizeof(path));
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, sizeof(job_buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(needed, 0);

	CHECK_EQ(cli_ext_set(cli, rotated, sizeof(rotated)), SV2_FFI_OK);
	CHECK_EQ(cli_ext_set(cli, long_extranonce, 30),
	         SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	CHECK_EQ(cli_ext_set(cli, NULL, 4), SV2_FFI_ERR_INVALID);

	// SetNewPrevHash miss leaves future queue intact; matching job_id activates
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 17;
	snp.job_id = job_id + 99;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_ERR_CH_JOB_ID);
	snp.job_id = job_id;
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_activate_job(srv, job_id, tip, 0x207fffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);

	CHECK_EQ(sv2_ffi_client_extended_channel_chain_tip(cli, &ctip), SV2_FFI_OK);
	CHECK(memcmp(ctip.prev_hash, tip, 32) == 0 && ctip.nbits == 0x207fffff && ctip.ntime_start == 1700000000);
	expected_needed = (uint32_t)(sizeof(path) + sizeof(cb_prefix) + sizeof(cb_suffix) + 4);
	// size query, NULL buffer with non-zero cap, short buffer, then fitting buffer
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, NULL, 16, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(needed, 0);
	memset(job_buf, 0xaa, sizeof(job_buf));
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, expected_needed - 1, &needed),
	         SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(job_buf[0], 0xaa);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, sizeof(job_buf), &needed), SV2_FFI_OK);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(active.job_id, job_id);
	CHECK_EQ(active.ntime_start, 1700000000);
	CHECK_EQ(active.merkle_path_count, 2);

	// SetTarget, queueing a future job, validate_share and accounting calls
	// leave the caller-buffered `active` copy intact
	CHECK_EQ(sv2_ffi_client_extended_channel_set_target(cli, harder), SV2_FFI_OK);
	mj.job_id = job_id + 50;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_OK);

	memset(&share, 0, sizeof(share));
	share.channel_id = 17;
	share.sequence_number = 1;
	share.job_id = job_id;
	share.nonce = 1;
	share.ntime = 1700000001;
	share.version = 0x20002000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, NULL), SV2_FFI_ERR_INVALID);
	r = sv2_ffi_client_extended_channel_validate_share(cli, &share, cli_hash);
	CHECK(r == SV2_FFI_SHARE_VALID || r == SV2_FFI_SHARE_BLOCK);
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(srv, &share, srv_hash, NULL, 0, NULL, NULL), r);
	CHECK(memcmp(cli_hash, srv_hash, 32) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, cli_hash), SV2_FFI_ERR_SHARE_DUPLICATE);
	share.extranonce = bytes(long_extranonce, sizeof(long_extranonce));
	CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, cli_hash), SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE);

	// upstream acknowledgement and rejection accounting (including non-UTF-8
	// upstream error_code counted under "unknown", and NULL rejected)
	CHECK_EQ(sv2_ffi_extended_channel_share_accounting(srv, &srv_acc), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_acknowledgement(cli, srv_acc.last_batch_accepted,
	                                                                  srv_acc.last_batch_work_sum),
	         SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_rejection(cli, (const uint8_t *)"stale-share", 11), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_rejection(cli, (const uint8_t *)"\xff", 1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_rejection(cli, NULL, 3), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_share_accounting(cli, &cli_acc), SV2_FFI_OK);
	CHECK_EQ(cli_acc.validated_shares, 1);
	CHECK_EQ(cli_acc.acknowledged_shares, 1);
	CHECK_EQ(cli_acc.shares_rejected, 2);
	CHECK_EQ(cli_acc.last_share_sequence_number, 1);
	CHECK(cli_acc.best_diff > 0.0);

	// active fields copied into job_buf match what was active before those calls
	CHECK(bytes_eq(active.merkle_path, path, sizeof(path)));
	CHECK(bytes_eq(active.coinbase_tx_prefix, cb_prefix, sizeof(cb_prefix)));
	CHECK(bytes_eq(active.coinbase_tx_suffix, cb_suffix, sizeof(cb_suffix)));
	CHECK(bytes_eq(active.extranonce_prefix, srv_pfx, 4));
	CHECK(memcmp(active.target, easy, 32) == 0);

	// non-future job picks up rotated prefix and harder target, with empty merkle path non-NULL
	mj.job_id = job_id + 1;
	mj.has_ntime_start = true;
	mj.ntime_start = 1699999999;
	mj.merkle_path_count = 0;
	mj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_ERR_CH_NTIME_START);
	mj.ntime_start = 1700000005;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, sizeof(job_buf), NULL), SV2_FFI_OK);
	CHECK_EQ(active.merkle_path_count, 0);
	CHECK(active.merkle_path.data != NULL);
	memcpy(got_pfx, active.merkle_path.data, active.merkle_path.len);
	CHECK(bytes_eq(active.extranonce_prefix, rotated, sizeof(rotated)));
	CHECK(memcmp(active.target, harder, 32) == 0);

	// SetNewPrevHash onto queued future job (job_id + 50) marks earlier jobs stale
	snp.job_id = job_id + 50;
	memcpy(snp.prev_hash, tip2, 32);
	snp.ntime_start = 1700000100;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(cli, &active, job_buf, sizeof(job_buf), &needed), SV2_FFI_OK);
	CHECK_EQ(active.job_id, job_id + 50);
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	share.nonce = 55;
	CHECK_EQ(sv2_ffi_client_extended_channel_validate_share(cli, &share, cli_hash), SV2_FFI_ERR_SHARE_STALE);

	sv2_ffi_client_extended_channel_free(cli);
	sv2_ffi_client_extended_channel_free(NULL);
	sv2_ffi_extended_channel_free(srv);
	sv2_ffi_extranonce_allocator_free(a);
}

static void test_client_standard_channel(void) {
	static const uint8_t local[] = {0xdd};
	static const uint8_t rotated_std[12] = {0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
	uint8_t easy[32], harder[32], zero[32] = {0}, long_pfx[33] = {0};
	uint8_t srv_pfx[32], got_pfx[32], got_tgt[32], root[32], cli_hash[32], srv_hash[32];
	uint8_t tip[32] = {9}, tip2[32] = {10};
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiStandardChannel *srv;
	struct Sv2FfiClientStandardChannel *cli;
	Sv2FfiChannelOpen so;
	Sv2FfiClientChannelOpen co;
	Sv2FfiPrebuiltJob pj;
	Sv2FfiNewMiningJob nmj;
	Sv2FfiNewExtendedMiningJob grp;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiClientStandardJob active;
	Sv2FfiChainTip ctip;
	Sv2FfiSubmitSharesStandard share;
	Sv2FfiClientShareAccounting acc;
	uint32_t job_id = 0;
	int32_t status = 99, pfx_len, r;

	memset(easy, 0xff, sizeof(easy));
	memset(harder, 0xff, sizeof(harder));
	harder[31] = 0x0f;
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 16, 0, seed, NULL);
	CHECK(a != NULL);
	if (!a) return;

	memset(&so, 0, sizeof(so));
	so.channel_id = 21;
	so.user_identity = bytes("miner.std", 9);
	so.nominal_hash_rate = 1.0e9f;
	so.max_target = easy;
	so.share_batch_size = 1;
	so.expected_shares_per_minute = 6.0f;
	srv = std_new(a, &so, &status);
	CHECK(srv != NULL);
	if (!srv) {
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}
	CHECK_EQ(sv2_ffi_standard_channel_set_target(srv, easy), SV2_FFI_OK);
	pfx_len = sv2_ffi_standard_channel_extranonce_prefix(srv, srv_pfx, sizeof(srv_pfx));
	CHECK_EQ(pfx_len, 12);

	// constructor error paths
	memset(&co, 0, sizeof(co));
	co.channel_id = 21;
	co.user_identity = bytes("miner.std", 9);
	co.nominal_hash_rate = 1.0e9f;
	co.target = zero;
	cli_pfx = bytes(srv_pfx, (size_t)pfx_len);
	CHECK(cli_std_new(NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(cli_std_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_TARGET);
	co.target = easy;
	co.user_identity = bytes("\xff\xfe", 2);
	CHECK(cli_std_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	co.user_identity = bytes("miner.std", 9);
	cli_pfx = bytes(long_pfx, sizeof(long_pfx));
	// more than 32 bytes make no prefix, so the channel is given none
	CHECK(cli_std_new(&co, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	cli_pfx = bytes(srv_pfx, (size_t)pfx_len);

	cli = cli_std_new(&co, &status);
	CHECK(cli != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!cli) {
		sv2_ffi_standard_channel_free(srv);
		sv2_ffi_extranonce_allocator_free(a);
		return;
	}
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(cli, got_pfx, sizeof(got_pfx)), 12);
	CHECK(memcmp(got_pfx, srv_pfx, 12) == 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(cli, got_pfx, 4), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_standard_channel_target(cli, got_tgt), SV2_FFI_OK);
	CHECK(memcmp(got_tgt, easy, 32) == 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_target(cli, zero), SV2_FFI_ERR_CH_TARGET);
	CHECK_EQ(sv2_ffi_client_standard_channel_active_job(cli, &active), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_standard_channel_chain_tip(cli, &ctip), SV2_FFI_ERR_CH_CHAIN_TIP);

	// future NewMiningJob + prefix rotation + SetNewPrevHash
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(std_prebuilt(srv, &pj, &job_id, root), SV2_FFI_OK);

	memset(&nmj, 0, sizeof(nmj));
	nmj.channel_id = 21;
	nmj.job_id = job_id;
	nmj.version = 0x20000000;
	memcpy(nmj.merkle_root, root, 32);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(cli, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(cli, &nmj), SV2_FFI_OK);

	CHECK_EQ(cli_std_set(cli, long_pfx, sizeof(long_pfx)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(cli_std_set(cli, rotated_std, sizeof(rotated_std)),
	         SV2_FFI_OK);

	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 21;
	snp.job_id = job_id + 99;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_ERR_CH_JOB_ID);
	snp.job_id = job_id;
	// the allocator is told of a tip before a channel is put on it
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(srv, job_id, tip, 0x207fffff, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_target(cli, harder), SV2_FFI_OK);

	CHECK_EQ(sv2_ffi_client_standard_channel_chain_tip(cli, &ctip), SV2_FFI_OK);
	CHECK(memcmp(ctip.prev_hash, tip, 32) == 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_active_job(cli, &active), SV2_FFI_OK);
	CHECK(memcmp(active.merkle_root, root, 32) == 0);
	CHECK_EQ(active.extranonce_prefix_len, 12);
	CHECK(memcmp(active.extranonce_prefix, srv_pfx, 12) == 0);
	CHECK(memcmp(active.target, easy, 32) == 0);

	memset(&share, 0, sizeof(share));
	share.channel_id = 21;
	share.sequence_number = 1;
	share.job_id = job_id;
	share.nonce = 7;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	CHECK_EQ(sv2_ffi_client_standard_channel_validate_share(cli, &share, NULL), SV2_FFI_ERR_INVALID);
	r = sv2_ffi_client_standard_channel_validate_share(cli, &share, cli_hash);
	CHECK(r == SV2_FFI_SHARE_VALID || r == SV2_FFI_SHARE_BLOCK);
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(srv, &share, srv_hash, NULL, 0, NULL, NULL), r);
	CHECK(memcmp(cli_hash, srv_hash, 32) == 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_validate_share(cli, &share, cli_hash), SV2_FFI_ERR_SHARE_DUPLICATE);
	// active copy is value data and stays valid across validate_share
	CHECK_EQ(active.extranonce_prefix_len, 12);
	CHECK(memcmp(active.extranonce_prefix, srv_pfx, 12) == 0);

	// restore srv_pfx so group job merkle root matches server's
	CHECK_EQ(cli_std_set(cli, srv_pfx, (uint32_t)pfx_len), SV2_FFI_OK);

	// group-channel NewExtendedMiningJob conversion on standard channel (and error paths)
	memset(&grp, 0, sizeof(grp));
	grp.channel_id = 1;
	grp.job_id = job_id + 10;
	grp.has_ntime_start = true;
	grp.ntime_start = 1699999999;
	grp.version = 0x20000000;
	grp.coinbase_tx_prefix = bytes("bad", 3);
	grp.coinbase_tx_suffix = bytes("bad", 3);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_group_channel_job(cli, &grp), SV2_FFI_ERR_CH_COINBASE);
	grp.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	grp.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_group_channel_job(cli, &grp), SV2_FFI_ERR_CH_NTIME_START);
	grp.ntime_start = 1700000002;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_group_channel_job(cli, &grp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_active_job(cli, &active), SV2_FFI_OK);
	CHECK_EQ(active.job_id, job_id + 10);
	CHECK(memcmp(active.merkle_root, root, 32) == 0);
	CHECK(memcmp(active.target, harder, 32) == 0);

	// SetNewPrevHash onto a future job marks earlier jobs stale
	nmj.job_id = job_id + 20;
	nmj.has_ntime_start = false;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(cli, &nmj), SV2_FFI_OK);
	snp.job_id = job_id + 20;
	memcpy(snp.prev_hash, tip2, 32);
	snp.ntime_start = 1700000100;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_set_new_prev_hash(cli, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_active_job(cli, &active), SV2_FFI_OK);
	CHECK_EQ(active.job_id, job_id + 20);
	share.nonce = 99;
	CHECK_EQ(sv2_ffi_client_standard_channel_validate_share(cli, &share, cli_hash), SV2_FFI_ERR_SHARE_STALE);

	CHECK_EQ(sv2_ffi_client_standard_channel_on_share_acknowledgement(cli, 1, 100), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_share_rejection(cli, (const uint8_t *)"unknown-code", 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_share_rejection(cli, (const uint8_t *)"\xff", 1), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_share_rejection(cli, NULL, 2), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_share_accounting(cli, &acc), SV2_FFI_OK);
	CHECK_EQ(acc.validated_shares, 1);
	CHECK_EQ(acc.acknowledged_shares, 1);
	CHECK_EQ(acc.shares_rejected, 2);

	sv2_ffi_client_standard_channel_free(cli);
	sv2_ffi_client_standard_channel_free(NULL);
	sv2_ffi_standard_channel_free(srv);
	sv2_ffi_extranonce_allocator_free(a);
}

static void test_client_group_channel(void) {
	struct Sv2FfiClientGroupChannel *grp;
	uint8_t path[64], tip[32] = {11}, job_buf[512], dummy[1];
	uint32_t gid = 0, ids[4] = {0}, count = 99, needed = 99, expected_needed = 0;
	Sv2FfiNewExtendedMiningJob mj, got;
	Sv2FfiSetNewPrevHashMining snp;

	memset(path, 0x7a, sizeof(path));

	grp = sv2_ffi_client_group_channel_new(42);
	CHECK(grp != NULL);
	if (!grp) return;

	// group id, NULL checks, empty state
	CHECK_EQ(sv2_ffi_client_group_channel_id(NULL, &gid), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_id(grp, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_id(grp, &gid), SV2_FFI_OK);
	CHECK_EQ(gid, 42);
	CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(grp), SV2_FFI_ERR_STATE);
	// a size can be set on a group that has no channel yet, and one the
	// getter cannot return is reported as such
	{
		struct Sv2FfiClientGroupChannel *fresh = sv2_ffi_client_group_channel_new(1);
		CHECK(fresh != NULL);
		CHECK_EQ(sv2_ffi_client_group_channel_set_full_extranonce_size(fresh, 12), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(fresh), 12);
		CHECK_EQ(sv2_ffi_client_group_channel_set_full_extranonce_size(fresh, 0x80000000u), SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(fresh), SV2_FFI_ERR_OVERFLOW);
		sv2_ffi_client_group_channel_free(fresh);
	}
	CHECK(!sv2_ffi_client_group_channel_has_channel_id(NULL, 10));
	CHECK(!sv2_ffi_client_group_channel_has_channel_id(grp, 10));
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, NULL, 0, &count), SV2_FFI_OK);
	CHECK_EQ(count, 0);
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, NULL, 2, &count), SV2_FFI_ERR_INVALID);
	CHECK_EQ(count, 0);
	CHECK_EQ(sv2_ffi_client_group_channel_future_jobs_count(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_future_jobs_count(grp), 0);
	count = 99;
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(NULL, ids, 4, &count), SV2_FFI_ERR_INVALID);
	CHECK_EQ(count, 0);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, NULL, 0, &count), SV2_FFI_OK);
	CHECK_EQ(count, 0);

	// add / remove members and enforce matching full_extranonce_size
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(NULL, 10, 12), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(grp, 10, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(grp, 11, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(grp, 12, 16), SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE);
	CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(grp), 12);
	// the upstream changed the size: the members stay, and a channel joins
	// with the new one
	CHECK_EQ(sv2_ffi_client_group_channel_set_full_extranonce_size(NULL, 16), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_set_full_extranonce_size(grp, 16), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_full_extranonce_size(grp), 16);
	CHECK_EQ(sv2_ffi_client_group_channel_add_channel_id(grp, 12, 12), SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE);
	CHECK_EQ(sv2_ffi_client_group_channel_set_full_extranonce_size(grp, 12), SV2_FFI_OK);
	CHECK(sv2_ffi_client_group_channel_has_channel_id(grp, 10));
	CHECK(sv2_ffi_client_group_channel_has_channel_id(grp, 11));
	CHECK(!sv2_ffi_client_group_channel_has_channel_id(grp, 12));

	// channel_ids query, short buffer, fitting buffer
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, NULL, 0, &count), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(count, 2);
	ids[0] = 0xdeadbeefu;
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, ids, 1, &count), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(count, 2);
	CHECK_EQ(ids[0], 0xdeadbeefu);
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, ids, 4, &count), SV2_FFI_OK);
	CHECK_EQ(count, 2);
	CHECK((ids[0] == 10 && ids[1] == 11) || (ids[0] == 11 && ids[1] == 10));

	CHECK_EQ(sv2_ffi_client_group_channel_remove_channel_id(NULL, 11), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_remove_channel_id(grp, 11), SV2_FFI_OK);
	CHECK(!sv2_ffi_client_group_channel_has_channel_id(grp, 11));
	CHECK_EQ(sv2_ffi_client_group_channel_channel_ids(grp, ids, 4, &count), SV2_FFI_OK);
	CHECK_EQ(count, 1);
	CHECK_EQ(ids[0], 10);

	// before any job
	CHECK_EQ(sv2_ffi_client_group_channel_active_job(grp, &got, job_buf, sizeof(job_buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(needed, 0);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, 5, &got, job_buf, sizeof(job_buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(needed, 0);

	// future job queued, size query, short buffer, read back
	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 42;
	mj.job_id = 5;
	mj.version = 0x20000000;
	mj.version_rolling_allowed = true;
	mj.merkle_path_count = 2;
	mj.merkle_path = bytes(path, sizeof(path));
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(NULL, &mj), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_future_jobs_count(grp), 1);

	// future job ids: count query, NULL with a capacity, fitting buffer
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, NULL, 0, &count), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(count, 1);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, NULL, 2, &count), SV2_FFI_ERR_INVALID);
	CHECK_EQ(count, 0);
	memset(ids, 0xff, sizeof(ids));
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, ids, 4, &count), SV2_FFI_OK);
	CHECK_EQ(count, 1);
	CHECK_EQ(ids[0], 5);
	CHECK_EQ(ids[1], 0xffffffff);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, ids, 1, NULL), SV2_FFI_OK);

	expected_needed = (uint32_t)(sizeof(path) + sizeof(cb_prefix) + sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, 5, &got, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, 5, &got, NULL, 8, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(needed, 0);
	memset(job_buf, 0xbb, sizeof(job_buf));
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, 5, &got, job_buf, expected_needed - 1, &needed),
	         SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(job_buf[0], 0xbb);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, 5, &got, job_buf, sizeof(job_buf), &needed), SV2_FFI_OK);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(got.channel_id, 42);
	CHECK_EQ(got.job_id, 5);
	CHECK(!got.has_ntime_start);
	CHECK(bytes_eq(got.merkle_path, path, sizeof(path)));
	CHECK(bytes_eq(got.coinbase_tx_prefix, cb_prefix, sizeof(cb_prefix)));
	CHECK(bytes_eq(got.coinbase_tx_suffix, cb_suffix, sizeof(cb_suffix)));

	// SetNewPrevHash miss leaves future job queued; hit activates with ntime_start and clears queue
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 42;
	snp.job_id = 99;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000200;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_group_channel_future_jobs_count(grp), 1);
	snp.job_id = 5;
	CHECK_EQ(sv2_ffi_client_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_future_jobs_count(grp), 0);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, ids, 4, &count), SV2_FFI_OK);
	CHECK_EQ(count, 0);

	CHECK_EQ(sv2_ffi_client_group_channel_active_job(grp, &got, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(sv2_ffi_client_group_channel_active_job(grp, &got, job_buf, sizeof(job_buf), &needed), SV2_FFI_OK);
	CHECK_EQ(needed, expected_needed);
	CHECK_EQ(got.job_id, 5);
	CHECK(got.has_ntime_start);
	CHECK_EQ(got.ntime_start, 1700000200);
	CHECK(bytes_eq(got.merkle_path, path, sizeof(path)));
	CHECK(bytes_eq(got.coinbase_tx_prefix, cb_prefix, sizeof(cb_prefix)));
	CHECK(bytes_eq(got.coinbase_tx_suffix, cb_suffix, sizeof(cb_suffix)));

	// non-future job replaces active job directly, empty merkle_path stays non-NULL
	mj.job_id = 6;
	mj.has_ntime_start = true;
	mj.ntime_start = 1700000210;
	mj.merkle_path_count = 0;
	mj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_group_channel_active_job(grp, &got, job_buf, sizeof(job_buf), NULL), SV2_FFI_OK);
	CHECK_EQ(got.job_id, 6);
	CHECK(got.has_ntime_start);
	CHECK_EQ(got.ntime_start, 1700000210);
	CHECK_EQ(got.merkle_path_count, 0);
	CHECK(got.merkle_path.data != NULL);
	memcpy(dummy, got.merkle_path.data, got.merkle_path.len);

	// two future jobs: a short buffer is left untouched, a fitting one gets both ids
	mj.has_ntime_start = false;
	mj.job_id = 7;
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &mj), SV2_FFI_OK);
	mj.job_id = 8;
	CHECK_EQ(sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &mj), SV2_FFI_OK);
	memset(ids, 0xff, sizeof(ids));
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, ids, 1, &count), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(count, 2);
	CHECK_EQ(ids[0], 0xffffffff);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job_ids(grp, ids, 2, &count), SV2_FFI_OK);
	CHECK_EQ(count, 2);
	CHECK((ids[0] == 7 && ids[1] == 8) || (ids[0] == 8 && ids[1] == 7));
	CHECK_EQ(ids[2], 0xffffffff);
	CHECK_EQ(sv2_ffi_client_group_channel_future_job(grp, ids[0], &got, job_buf, sizeof(job_buf), NULL), SV2_FFI_OK);
	CHECK_EQ(got.job_id, ids[0]);

	sv2_ffi_client_group_channel_free(grp);
	sv2_ffi_client_group_channel_free(NULL);
}

static const uint8_t tpl_outputs[] = {
	0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209, 222, 253,
	63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180, 139, 235, 216, 54, 151, 78, 140, 249,
};
// one output: 50 BTC to a P2WPKH script
static const uint8_t reward_50btc[] = {
	1, 0, 0xf2, 0x05, 0x2a, 0x01, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194,
	147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
};
static const uint8_t tpl_prefix[] = {82, 0};

static void a_template(Sv2FfiNewTemplate *t, uint64_t id, bool future) {
	memset(t, 0, sizeof(*t));
	t->template_id = id;
	t->future_template = future;
	t->version = 0x20000000;
	t->coinbase_tx_version = 2;
	t->coinbase_prefix = bytes(tpl_prefix, sizeof(tpl_prefix));
	t->coinbase_tx_input_sequence = 0xffffffff;
	t->coinbase_tx_value_remaining = 5000000000ull;
	t->coinbase_tx_outputs_count = 1;
	t->coinbase_tx_outputs = bytes(tpl_outputs, sizeof(tpl_outputs));
	t->merkle_path = bytes(NULL, 0);
}

// What the server channels refuse when the crate builds their jobs, and
// what becomes of the jobs a new one replaces.
static void test_server_job_refusals(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], buf[1024], long_bytes[130], tip[32] = {0x21}, hash[32];
	char code[64];
	struct Sv2FfiExtranonceAllocator *a, *full;
	struct Sv2FfiExtendedChannel *ext, *jdc;
	struct Sv2FfiStandardChannel *std;
	struct Sv2FfiGroupChannel *grp, *old;
	Sv2FfiChannelOpen o;
	Sv2FfiNewTemplate t, origin;
	Sv2FfiSetNewPrevHashTemplate snp;
	Sv2FfiSetCustomMiningJob custom;
	Sv2FfiServerExtendedJob job;
	Sv2FfiServerStandardJob sjob;
	Sv2FfiSubmitSharesStandard share;
	Sv2FfiPrebuiltJob pj;
	Sv2FfiChainTip ct;
	uint32_t id = 99, first = 0, second = 0, group_job = 0, needed = 99, ids[4], n = 99;
	int32_t status = 99;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	memset(long_bytes, 'x', sizeof(long_bytes));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = easy;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	o.pool_tag = bytes("pool", 4);
	o.no_version_rolling = true;
	ext = ext_new(a, &o, &status);
	o.channel_id = 9;
	std = std_new(a, &o, &status);
	grp = sv2_ffi_group_channel_new(100, 12, true, (const uint8_t *)"pool", 4, &status);
	old = sv2_ffi_group_channel_new(101, 12, false, (const uint8_t *)"pool", 4, &status);
	CHECK(a != NULL && ext != NULL && std != NULL && grp != NULL && old != NULL);
	if (!a || !ext || !std || !grp || !old) return;
	CHECK_EQ(sv2_ffi_standard_channel_set_target(std, easy), SV2_FFI_OK);

	CHECK_EQ(sv2_ffi_extended_channel_id(ext, &id), SV2_FFI_OK);
	CHECK_EQ(id, 7);
	CHECK_EQ(sv2_ffi_standard_channel_id(std, &id), SV2_FFI_OK);
	CHECK_EQ(id, 9);
	CHECK_EQ(sv2_ffi_extended_channel_id(NULL, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_id(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_id(NULL, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_id(std, NULL), SV2_FFI_ERR_INVALID);

	// a tag that leaves the scriptSig no room for the extranonce
	o.pool_tag = bytes(long_bytes, 120);
	CHECK(ext_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK(std_new(a, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	o.pool_tag = bytes("pool", 4);
	CHECK(ext_new_jdc(a, &o, true, long_bytes, 120, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK(std_new_jdc(a, &o, true, long_bytes, 120, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	// without a pool tag, the field is not read
	o.pool_tag = bytes("\xff", 1);
	jdc = ext_new_jdc(a, &o, false, (const uint8_t *)"m", 1, &status);
	CHECK(jdc != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	sv2_ffi_extended_channel_free(jdc);
	o.pool_tag = bytes("pool", 4);

	// a template that is not a future one needs the chain tip
	a_template(&t, 1, false);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_CHAIN_TIP);
	// reward outputs that do not add up to what the template leaves
	a_template(&t, 1, true);
	t.coinbase_tx_value_remaining = 1;
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_OUTPUTS_SUM);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_OUTPUTS_SUM);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_OUTPUTS_SUM);
	// template outputs the crate cannot read
	a_template(&t, 1, true);
	t.coinbase_tx_outputs = bytes(tpl_outputs, 3);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	// a coinbase_prefix that leaves the scriptSig no room
	a_template(&t, 1, true);
	t.coinbase_prefix = bytes(long_bytes, 90);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_50btc, sizeof(reward_50btc)),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_50btc, sizeof(reward_50btc)),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(NULL, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, NULL, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(NULL, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, NULL, reward_50btc, sizeof(reward_50btc)), SV2_FFI_ERR_INVALID);

	// a future job on each, found by its template, with the channel id
	// its message carries
	a_template(&t, 1, true);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_future_job_id_from_template_id(std, 1, &first), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_future_job_id_from_template_id(std, 5, &id), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job_id_from_template_id(std, 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job_id_from_template_id(NULL, 1, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_future_job_id_from_template_id(grp, 1, &group_job), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_future_job_id_from_template_id(grp, 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_future_job_id_from_template_id(NULL, 1, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(std, first, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(sjob.job_id == first && sjob.channel_id == 9 && !sjob.has_ntime_start);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(std, first + 9, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(std, first, &sjob, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(std, first, NULL, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_future_job(NULL, first, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_future_job_id_from_template_id(ext, 1, &id), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_future_job(ext, id, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.channel_id, 7);
	CHECK_EQ(sv2_ffi_group_channel_future_job(grp, group_job, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(job.channel_id, 100);

	// a SetNewPrevHash for a template none of the future jobs came from
	memset(&snp, 0, sizeof(snp));
	snp.template_id = 5;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.n_bits = 0x1d00ffff;
	memset(snp.target, 0xff, 32);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_ERR_CH_TEMPLATE_ID);
	CHECK_EQ(sv2_ffi_group_channel_chain_tip(grp, &ct), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(NULL, &snp), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, NULL), SV2_FFI_ERR_INVALID);
	snp.template_id = 1;
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_OK);

	// what the standard channel's share accounting can be asked
	memset(&share, 0, sizeof(share));
	share.channel_id = 9;
	share.sequence_number = 1;
	share.job_id = first + 50;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(std, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_ERR_SHARE_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares(std, 0, (uint8_t *)code, sizeof(code), &n), 14);
	CHECK(memcmp(code, "invalid-job-id", 14) == 0 && n == 1);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares(std, 0, (uint8_t *)code, 3, &n), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares(std, 1, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares(std, 0, (uint8_t *)code, sizeof(code), NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares(NULL, 0, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares_error_count(std, (const uint8_t *)"invalid-job-id", 14, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares_error_count(std, (const uint8_t *)"\xff", 1, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares_error_count(std, NULL, 4, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares_error_count(std, (const uint8_t *)"x", 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_rejected_shares_error_count(NULL, (const uint8_t *)"x", 1, &n), SV2_FFI_ERR_INVALID);
	share.job_id = first;
	CHECK_EQ(sv2_ffi_standard_channel_validate_share(std, &share, hash, NULL, 0, NULL, NULL), SV2_FFI_SHARE_VALID);
	CHECK_EQ(sv2_ffi_standard_channel_is_share_seen(std, hash), 1);
	CHECK_EQ(sv2_ffi_standard_channel_is_share_seen(std, easy), 0);
	CHECK_EQ(sv2_ffi_standard_channel_is_share_seen(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_is_share_seen(NULL, hash), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_seen_shares_budget_exhausted(std), 0);
	CHECK_EQ(sv2_ffi_standard_channel_seen_shares_budget_exhausted(NULL), SV2_FFI_ERR_INVALID);

	// a second template under the tip: the first job is a past one
	a_template(&t, 2, false);
	CHECK_EQ(sv2_ffi_standard_channel_on_new_template(std, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_active_job(std, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	second = sjob.job_id;
	CHECK(second != first);
	CHECK_EQ(sv2_ffi_standard_channel_past_job(std, first, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(sjob.job_id, first);
	CHECK_EQ(sv2_ffi_standard_channel_past_job(std, second, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_past_job(std, first, &sjob, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_past_job(NULL, first, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	// the group keeps no past job: the one a new one replaces is gone
	CHECK_EQ(sv2_ffi_group_channel_on_new_template(grp, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_active_job(grp, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(job.job_id != group_job);
	CHECK_EQ(sv2_ffi_group_channel_job_origin_template(grp, group_job, &origin, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ID);
	group_job = job.job_id;

	// a group's job that allows version rolling, for a channel that does not
	CHECK_EQ(ext_group_job(ext, grp, group_job), SV2_FFI_ERR_CH_VERSION_ROLLING);
	{
		// a job built for a SetCustomMiningJob is one channel's, and
		// one whose bytes are no coinbase gives a standard channel no
		// merkle root
		static const uint8_t pfx[4] = {1, 2, 3, 4};
		uint8_t tip_c[32] = {0x31}, cbuf[512];
		struct Sv2FfiJobFactory *jf = sv2_ffi_job_factory_new(true, NULL, 0, NULL, 0);
		Sv2FfiSetCustomMiningJob cj;
		Sv2FfiNewTemplate ct;
		Sv2FfiNewExtendedMiningJob bad;
		Sv2FfiServerStandardJob scopy;
		struct Sv2FfiExtendedJob *custom, *junk;
		struct Sv2FfiStandardJob *sc;
		int32_t st = 99;

		a_template(&ct, 3, true);
		CHECK_EQ(sv2_ffi_job_factory_new_custom_job(jf, 7, 3, (const uint8_t *)"t", 1, tip_c, 0x1d00ffff, 1700000000,
		                                            &ct, reward_50btc, sizeof(reward_50btc), 12, &cj, cbuf, sizeof(cbuf),
		                                            NULL),
		         SV2_FFI_OK);
		custom = sv2_ffi_job_factory_new_extended_job_from_custom_job(jf, &cj, pfx, 4, 12, NULL);
		CHECK(custom != NULL);
		CHECK_EQ(sv2_ffi_extended_channel_on_group_channel_job(ext, custom), SV2_FFI_ERR_CH_JOB_ORIGIN);
		CHECK_EQ(sv2_ffi_standard_channel_on_group_channel_job(std, custom), SV2_FFI_ERR_CH_JOB_ORIGIN);
		sv2_ffi_extended_job_free(custom);
		memset(&bad, 0, sizeof(bad));
		bad.channel_id = 100;
		bad.job_id = 4242;
		bad.version = 0x20000000;
		bad.coinbase_tx_prefix = bytes(tip_c, 8);
		bad.coinbase_tx_suffix = bytes(tip_c, 8);
		junk = sv2_ffi_extended_job_from_prebuilt_job(pfx, 4, &bad, NULL);
		CHECK(junk != NULL);
		CHECK_EQ(sv2_ffi_standard_channel_on_group_channel_job(std, junk), SV2_FFI_ERR_CH_MERKLE_ROOT);
		sv2_ffi_extended_job_free(junk);
		sv2_ffi_job_factory_free(jf);

		// a standard channel's job as an object
		sc = sv2_ffi_standard_channel_active_job_clone(std, &st);
		CHECK(sc != NULL);
		CHECK_EQ(st, SV2_FFI_OK);
		CHECK_EQ(sv2_ffi_standard_job_record(sc, &scopy, cbuf, sizeof(cbuf), NULL), SV2_FFI_OK);
		CHECK_EQ(scopy.channel_id, o.channel_id);
		CHECK_EQ(sv2_ffi_standard_job_record(sc, NULL, cbuf, sizeof(cbuf), NULL), SV2_FFI_ERR_INVALID);
		sv2_ffi_standard_job_free(sc);
		CHECK(sv2_ffi_standard_channel_active_job_clone(NULL, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_INVALID);
		CHECK(sv2_ffi_standard_channel_future_job_clone(std, 7777, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_CH_JOB_ID);
		CHECK(sv2_ffi_standard_channel_past_job_clone(std, 7777, &st) == NULL);
		CHECK_EQ(st, SV2_FFI_ERR_CH_JOB_ID);
		CHECK(sv2_ffi_standard_channel_stale_job_clone(std, 7777, NULL) == NULL);
	}
	// a group's job from under an older tip than the channel's
	snp.template_id = 9;
	snp.ntime_start = 1600000000;
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(old, &snp), SV2_FFI_OK);
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.has_ntime_start = true;
	pj.ntime_start = 1600000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(old, &pj, &id), SV2_FFI_OK);
	CHECK_EQ(ext_group_job(ext, old, id), SV2_FFI_ERR_CH_NTIME_START);
	CHECK_EQ(std_group_job(std, old, id), SV2_FFI_ERR_CH_NTIME_START);
	CHECK_EQ(std_group_job(NULL, old, id), SV2_FFI_ERR_INVALID);
	// a prebuilt job has no template to hand out
	CHECK_EQ(sv2_ffi_group_channel_job_origin_template(old, id, &origin, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_CH_JOB_ORIGIN);
	// what the group refuses of a prebuilt job
	pj.ntime_start = 1500000000;
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(old, &pj, &id), SV2_FFI_ERR_CH_NTIME_START);
	pj.ntime_start = 1600000000;
	pj.coinbase_tx_prefix = bytes(long_bytes, 8);
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(old, &pj, &id), SV2_FFI_ERR_CH_PREBUILT_COINBASE);
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(old, &pj, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(NULL, &pj, &id), SV2_FFI_ERR_INVALID);
	sv2_ffi_group_channel_free(old);
	old = sv2_ffi_group_channel_new(102, 12, false, (const uint8_t *)"pool", 4, &status);
	CHECK(old != NULL);
	if (!old) return;
	CHECK_EQ(sv2_ffi_group_channel_prebuilt_job(old, &pj, &id), SV2_FFI_ERR_CH_CHAIN_TIP);
	// more channel ids than the caller has room for
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(old, 1, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(old, 2, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_add_channel_id(old, 3, 12), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_channel_ids(old, ids, 1, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, 3);

	// a new tip with no future job: the tip is taken, and nothing is active
	snp.template_id = 9;
	snp.ntime_start = 1700000600;
	snp.prev_hash[1] = 1;
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, snp.prev_hash), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_chain_tip(ext, &ct), SV2_FFI_OK);
	CHECK_EQ(ct.ntime_start, 1700000600);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_active_job(std, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_group_channel_active_job(grp, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	// the standard channel's jobs of the tip before are stale ones
	CHECK_EQ(sv2_ffi_standard_channel_stale_job(std, second, &sjob, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK_EQ(sjob.job_id, second);
	CHECK_EQ(sv2_ffi_standard_channel_stale_job(std, second, &sjob, NULL, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_stale_job(std, second, NULL, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_stale_job(NULL, second, &sjob, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);

	// a client's custom job the crate refuses
	memset(&custom, 0, sizeof(custom));
	custom.channel_id = 7;
	custom.request_id = 1;
	custom.token = bytes("t", 1);
	custom.version = 0x20000000;
	memcpy(custom.prev_hash, snp.prev_hash, 32);
	custom.ntime_start = 1700000600;
	custom.nbits = 0x1d00ffff;
	custom.coinbase_tx_version = 2;
	custom.coinbase_prefix = bytes(long_bytes, 95);
	custom.coinbase_tx_input_n_sequence = 0xffffffff;
	custom.coinbase_tx_outputs = bytes(reward_50btc, sizeof(reward_50btc));
	custom.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, &custom, &id), SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	custom.coinbase_prefix = bytes(tpl_prefix, sizeof(tpl_prefix));
	custom.coinbase_tx_outputs = bytes(reward_50btc, 5);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, &custom, &id), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);

	// a new prefix the allocator has none of, and an upstream part too long
	full = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1, 0, seed, NULL);
	CHECK(full != NULL);
	if (!full) return;
	o.channel_id = 30;
	jdc = ext_new(full, &o, &status);
	CHECK(jdc != NULL);
	CHECK_EQ(ext_rotate(ext, full), SV2_FFI_ERR_CH_CAPACITY);
	CHECK_EQ(std_rotate(std, full), SV2_FFI_ERR_CH_CAPACITY);
	CHECK_EQ(std_rotate(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(std_rotate(NULL, a), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_extranonce_prefix(std, long_bytes, 40), SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_extranonce_prefix(std, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_upstream_extranonce_prefix(NULL, NULL, 0), SV2_FFI_ERR_INVALID);
	sv2_ffi_extended_channel_free(jdc);
	sv2_ffi_extranonce_allocator_free(full);

	// the standard channel's getters, without what they need
	CHECK_EQ(sv2_ffi_standard_channel_user_identity(std, (uint8_t *)code, 2), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_channel_user_identity(NULL, (uint8_t *)code, 6), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_chain_tip(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_chain_tip(NULL, &ct), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_shares_per_minute(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_shares_per_minute(NULL, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_nominal_hashrate(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_nominal_hashrate(NULL, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_nominal_hashrate(NULL, 1.0f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_set_stable_hashrate(NULL, true), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_stable_hashrate(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_requested_max_target(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_requested_max_target(NULL, hash), SV2_FFI_ERR_INVALID);

	sv2_ffi_group_channel_free(old);
	sv2_ffi_group_channel_free(grp);
	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(a);
}

// A job factory, for what a Job Declaration Client builds with it.
static void test_job_factory(void) {
	struct Sv2FfiJobFactory *f = sv2_ffi_job_factory_new(true, (const uint8_t *)"pool", 4, (const uint8_t *)"miner", 5);
	struct Sv2FfiJobFactory *bare = sv2_ffi_job_factory_new(false, NULL, 0, NULL, 0);
	uint8_t buf[512], prefix[256], suffix[256], long_bytes[130], tip[32] = {0x31};
	uint32_t plen = 99, slen = 99, needed = 99;
	Sv2FfiNewTemplate t;
	Sv2FfiSetCustomMiningJob job;
	int n;

	CHECK(f != NULL && bare != NULL);
	if (!f || !bare) return;
	memset(long_bytes, 'x', sizeof(long_bytes));
	CHECK(sv2_ffi_job_factory_new(true, (const uint8_t *)"\xff", 1, NULL, 0) == NULL);
	CHECK(sv2_ffi_job_factory_new(true, NULL, 0, (const uint8_t *)"\xff", 1) == NULL);
	CHECK(sv2_ffi_job_factory_new(true, NULL, 4, NULL, 0) == NULL);

	// the tag as it is pushed: one opcode, then Sv2/pool/miner/
	n = sv2_ffi_job_factory_pool_miner_tag(f, buf, sizeof(buf));
	CHECK_EQ(n, 1 + 15);
	CHECK(buf[0] == 15 && memcmp(buf + 1, "Sv2/pool/miner/", 15) == 0);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag_size(f), 16);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag(bare, buf, sizeof(buf)), 1 + 6);
	CHECK(memcmp(buf + 1, "Sv2///", 6) == 0);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag(f, buf, 4), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag(f, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag(NULL, buf, sizeof(buf)), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag_size(NULL), SV2_FFI_ERR_INVALID);
	// the scriptSig: the template's prefix, the tag push, the extranonce push
	CHECK_EQ(sv2_ffi_job_factory_script_sig_size(f, 2, 12), 2 + 16 + 1 + 12);
	CHECK_EQ(sv2_ffi_job_factory_script_sig_size(NULL, 2, 12), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_fits_script_sig_budget(f, 12), 1);
	CHECK_EQ(sv2_ffi_job_factory_fits_script_sig_budget(f, 90), 0);
	CHECK_EQ(sv2_ffi_job_factory_fits_script_sig_budget(NULL, 12), SV2_FFI_ERR_INVALID);
	{
		// tags too long for one push
		struct Sv2FfiJobFactory *big = sv2_ffi_job_factory_new(true, long_bytes, 80, NULL, 0);

		CHECK(big != NULL);
		CHECK_EQ(sv2_ffi_job_factory_pool_miner_tag(big, buf, sizeof(buf)), SV2_FFI_ERR_CH_COINBASE_TX_PREFIX);
		sv2_ffi_job_factory_free(big);
	}

	// the coinbase around the extranonce, for DeclareMiningJob
	a_template(&t, 1, true);
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, sizeof(reward_50btc), 12, prefix,
	                                                               sizeof(prefix), &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_OK);
	CHECK(plen > 0 && slen > 0);
	// the prefix ends where the extranonce starts: after its push opcode
	CHECK_EQ(prefix[plen - 1], 12);
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, sizeof(reward_50btc), 12, prefix, 4,
	                                                               &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_OVERFLOW);
	CHECK(plen > 4);
	t.coinbase_tx_value_remaining = 1;
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, sizeof(reward_50btc), 12, prefix,
	                                                               sizeof(prefix), &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_CH_OUTPUTS_SUM);
	CHECK(plen == 0 && slen == 0);
	a_template(&t, 1, true);
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, 5, 12, prefix, sizeof(prefix), &plen,
	                                                               suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	// an extranonce the scriptSig has no room for
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, sizeof(reward_50btc), 90, prefix,
	                                                               sizeof(prefix), &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_job_factory_script_sig_size(f, UINT32_MAX, UINT32_MAX), SV2_FFI_ERR_OVERFLOW);
	{
		// tags that fit the scriptSig and not one push
		struct Sv2FfiJobFactory *wide = sv2_ffi_job_factory_new(true, long_bytes, 70, NULL, 0);

		CHECK(wide != NULL);
		CHECK_EQ(sv2_ffi_job_factory_new_custom_job(wide, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
		                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_CH_COINBASE_TX_PREFIX);
		CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(wide, &t, reward_50btc, sizeof(reward_50btc), 12,
		                                                               prefix, sizeof(prefix), &plen, suffix,
		                                                               sizeof(suffix), &slen),
		         SV2_FFI_ERR_CH_COINBASE_TX_PREFIX);
		sv2_ffi_job_factory_free(wide);
	}
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(NULL, &t, reward_50btc, sizeof(reward_50btc), 12, prefix,
	                                                               sizeof(prefix), &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, NULL, reward_50btc, sizeof(reward_50btc), 12, prefix,
	                                                               sizeof(prefix), &plen, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(f, &t, reward_50btc, sizeof(reward_50btc), 12, prefix,
	                                                               sizeof(prefix), NULL, suffix, sizeof(suffix), &slen),
	         SV2_FFI_ERR_INVALID);

	// the SetCustomMiningJob for the template under a chain tip
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_OK);
	CHECK(job.channel_id == 7 && job.request_id == 3 && job.ntime_start == 1700000000 && job.nbits == 0x1d00ffff);
	CHECK(str_eq(job.token, "tok") && memcmp(job.prev_hash, tip, 32) == 0);
	// the template's prefix, the tag push, and the opcode for the extranonce
	CHECK_EQ(job.coinbase_prefix.len, sizeof(tpl_prefix) + 16 + 1);
	CHECK(memcmp(job.coinbase_prefix.data, tpl_prefix, sizeof(tpl_prefix)) == 0);
	CHECK_EQ(job.coinbase_prefix.data[job.coinbase_prefix.len - 1], 12);
	// the reward output first, then the template's: two outputs
	CHECK_EQ(job.coinbase_tx_outputs.data[0], 2);
	CHECK_EQ(needed, job.token.len + job.coinbase_prefix.len + job.coinbase_tx_outputs.len);
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, 4, &needed),
	         SV2_FFI_ERR_OVERFLOW);
	CHECK(needed > 4);
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 90, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	t.coinbase_tx_value_remaining = 1;
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_CH_OUTPUTS_SUM);
	a_template(&t, 1, true);
	// a token longer than its field
	{
		uint8_t token[256] = {0};

		CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, token, sizeof(token), tip, 0x1d00ffff, 1700000000, &t,
		                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
		         SV2_FFI_ERR_INVALID);
	}
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(NULL, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, NULL, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, NULL,
	                                            reward_50btc, sizeof(reward_50btc), 12, &job, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, NULL, buf, sizeof(buf), &needed),
	         SV2_FFI_ERR_INVALID);
	sv2_ffi_job_factory_free(f);
	sv2_ffi_job_factory_free(bare);
	sv2_ffi_job_factory_free(NULL);
}

// Jobs as objects: built by a factory outside any channel, put together
// from their parts, read, changed, and copied out of a channel.
static void test_job_objects(void) {
	static const uint8_t prefix4[4] = {0xaa, 0xbb, 0, 1}, other4[4] = {0xcc, 0xdd, 0, 2};
	static const uint8_t prefix12[12] = {0xaa, 0xbb, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
	struct Sv2FfiJobFactory *f = sv2_ffi_job_factory_new(true, (const uint8_t *)"pool", 4, NULL, 0);
	uint8_t tip[32] = {0x31}, buf[1024], buf2[1024], buf3[1024], zero[32] = {0};
	Sv2FfiNewTemplate t, t_out;
	Sv2FfiServerExtendedJob rec, rec2;
	Sv2FfiServerStandardJob srec, srec2;
	Sv2FfiSetCustomMiningJob cj, cj_out;
	Sv2FfiNewExtendedMiningJob msg;
	Sv2FfiNewMiningJob smsg;
	Sv2FfiPrebuiltJob pj;
	struct Sv2FfiExtendedJob *e, *e2;
	struct Sv2FfiStandardJob *sj, *sj2;
	int32_t status = 99;
	uint32_t needed = 99;

	CHECK(f != NULL);
	if (!f) return;

	// a future template gives a future job, with no chain tip
	a_template(&t, 5, true);
	e = sv2_ffi_job_factory_new_extended_job(f, 7, NULL, 0, 0, prefix4, 4, &t, reward_50btc, sizeof(reward_50btc), 12,
	                                         &status);
	CHECK(e != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!e) return;
	CHECK_EQ(sv2_ffi_extended_job_record(e, &rec, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(rec.channel_id == 7 && !rec.has_ntime_start && rec.version_rolling_allowed);
	CHECK(rec.origin == SV2_FFI_JOB_ORIGIN_TEMPLATE && rec.has_template_id && rec.template_id == 5);
	CHECK(bytes_eq(rec.extranonce_prefix, prefix4, 4));
	CHECK(rec.coinbase_tx_prefix_with_bip141.len == rec.coinbase_tx_prefix.len + 2);
	CHECK_EQ(sv2_ffi_extended_job_record(e, &rec2, buf2, 4, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK(needed > 4);
	CHECK_EQ(sv2_ffi_extended_job_record(e, NULL, buf2, sizeof(buf2), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_job_record(NULL, &rec2, buf2, sizeof(buf2), &needed), SV2_FFI_ERR_INVALID);
	// what it was built from
	CHECK_EQ(sv2_ffi_extended_job_origin_template(e, &t_out, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(t_out.template_id == 5 && t_out.future_template);
	CHECK_EQ(sv2_ffi_extended_job_origin_template(e, &t_out, buf2, 1, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_extended_job_origin_template(NULL, &t_out, buf2, sizeof(buf2), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_job_origin_custom_job(e, &cj_out, buf2, sizeof(buf2), &needed), SV2_FFI_ERR_CH_JOB_ORIGIN);
	CHECK_EQ(sv2_ffi_extended_job_origin_custom_job(NULL, &cj_out, buf2, sizeof(buf2), &needed), SV2_FFI_ERR_INVALID);
	// activated, and given another prefix
	CHECK_EQ(sv2_ffi_extended_job_activate(e, 1700000000), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_job_activate(NULL, 1700000000), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_job_set_extranonce_prefix(e, other4, 4), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_job_set_extranonce_prefix(e, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_job_set_extranonce_prefix(NULL, other4, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_job_record(e, &rec2, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(rec2.has_ntime_start && rec2.ntime_start == 1700000000 && rec2.job_id == rec.job_id);
	CHECK(bytes_eq(rec2.extranonce_prefix, other4, 4));

	// the same job put together from its parts
	memset(&msg, 0, sizeof(msg));
	msg.channel_id = rec.channel_id;
	msg.job_id = rec.job_id;
	msg.version = rec.version;
	msg.version_rolling_allowed = rec.version_rolling_allowed;
	msg.coinbase_tx_prefix = rec.coinbase_tx_prefix;
	msg.coinbase_tx_suffix = rec.coinbase_tx_suffix;
	e2 = sv2_ffi_extended_job_from_template(&t, prefix4, 4, reward_50btc, sizeof(reward_50btc),
	                                        rec.coinbase_tx_prefix_with_bip141.data, rec.coinbase_tx_prefix_with_bip141.len,
	                                        rec.coinbase_tx_suffix_with_bip141.data, rec.coinbase_tx_suffix_with_bip141.len,
	                                        &msg, &status);
	CHECK(e2 != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_job_record(e2, &rec2, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(rec2.job_id == rec.job_id && rec2.template_id == 5 && !rec2.has_ntime_start);
	CHECK(bytes_eq(rec2.coinbase_tx_prefix_with_bip141, rec.coinbase_tx_prefix_with_bip141.data,
	               rec.coinbase_tx_prefix_with_bip141.len));
	CHECK(bytes_eq(rec2.coinbase_outputs, rec.coinbase_outputs.data, rec.coinbase_outputs.len));
	sv2_ffi_extended_job_free(e2);
	// outputs that cannot be read: the added ones, then the template's
	CHECK(sv2_ffi_extended_job_from_template(&t, prefix4, 4, reward_50btc, 5, NULL, 0, NULL, 0, &msg, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	t.coinbase_tx_outputs_count = 3;
	CHECK(sv2_ffi_extended_job_from_template(&t, prefix4, 4, reward_50btc, sizeof(reward_50btc), NULL, 0, NULL, 0, &msg,
	                                         &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	a_template(&t, 5, true);
	CHECK(sv2_ffi_extended_job_from_template(NULL, prefix4, 4, reward_50btc, sizeof(reward_50btc), NULL, 0, NULL, 0, &msg,
	                                         &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extended_job_from_template(&t, prefix4, 4, reward_50btc, sizeof(reward_50btc), NULL, 0, NULL, 0, NULL,
	                                         &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	// bytes the crate did not build
	e2 = sv2_ffi_extended_job_from_prebuilt_job(prefix4, 4, &msg, &status);
	CHECK(e2 != NULL);
	CHECK_EQ(sv2_ffi_extended_job_record(e2, &rec2, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(rec2.origin == SV2_FFI_JOB_ORIGIN_PREBUILT && !rec2.has_template_id && rec2.coinbase_outputs.len == 1 && rec2.coinbase_outputs.data[0] == 0);
	CHECK(bytes_eq(rec2.coinbase_tx_prefix_with_bip141, rec.coinbase_tx_prefix.data, rec.coinbase_tx_prefix.len));
	CHECK_EQ(sv2_ffi_extended_job_origin_template(e2, &t_out, buf3, sizeof(buf3), &needed), SV2_FFI_ERR_CH_JOB_ORIGIN);
	sv2_ffi_extended_job_free(e2);
	CHECK(sv2_ffi_extended_job_from_prebuilt_job(prefix4, 4, NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_extended_job_from_prebuilt_job(NULL, 4, &msg, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);

	// a template that is no future one needs the chain tip, whose
	// ntime_start the job gets
	a_template(&t, 6, false);
	CHECK(sv2_ffi_job_factory_new_extended_job(f, 7, NULL, 0, 0, prefix4, 4, &t, reward_50btc, sizeof(reward_50btc), 12,
	                                           &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_CHAIN_TIP_REQUIRED);
	e2 = sv2_ffi_job_factory_new_extended_job(f, 7, tip, 0x1d00ffff, 1700000500, prefix4, 4, &t, reward_50btc,
	                                          sizeof(reward_50btc), 12, &status);
	CHECK(e2 != NULL);
	CHECK_EQ(sv2_ffi_extended_job_record(e2, &rec2, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(rec2.has_ntime_start && rec2.ntime_start == 1700000500 && rec2.template_id == 6);
	// each job has the factory's next id
	CHECK(rec2.job_id != rec.job_id);
	sv2_ffi_extended_job_free(e2);
	// outputs that do not add up, an extranonce the scriptSig cannot hold
	t.coinbase_tx_value_remaining = 1;
	CHECK(sv2_ffi_job_factory_new_extended_job(f, 7, tip, 0x1d00ffff, 1700000500, prefix4, 4, &t, reward_50btc,
	                                           sizeof(reward_50btc), 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_OUTPUTS_SUM);
	a_template(&t, 6, false);
	CHECK(sv2_ffi_job_factory_new_extended_job(f, 7, tip, 0x1d00ffff, 1700000500, prefix4, 4, &t, reward_50btc,
	                                           sizeof(reward_50btc), 90, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK(sv2_ffi_job_factory_new_extended_job(NULL, 7, tip, 0x1d00ffff, 1700000500, prefix4, 4, &t, reward_50btc,
	                                           sizeof(reward_50btc), 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_job_factory_new_extended_job(f, 7, tip, 0x1d00ffff, 1700000500, prefix4, 4, NULL, reward_50btc,
	                                           sizeof(reward_50btc), 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);

	// a standard job, with the merkle root for its whole extranonce
	sj = sv2_ffi_job_factory_new_standard_job(f, 9, tip, 0x1d00ffff, 1700000500, prefix12, 12, &t, reward_50btc,
	                                          sizeof(reward_50btc), &status);
	CHECK(sj != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!sj) return;
	CHECK_EQ(sv2_ffi_standard_job_record(sj, &srec, buf2, sizeof(buf2), &needed), SV2_FFI_OK);
	CHECK(srec.channel_id == 9 && srec.has_ntime_start && srec.ntime_start == 1700000500 && srec.template_id == 6);
	CHECK(memcmp(srec.merkle_root, zero, 32) != 0);
	CHECK(bytes_eq(srec.extranonce_prefix, prefix12, 12));
	CHECK_EQ(sv2_ffi_standard_job_record(sj, &srec2, buf3, 4, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_standard_job_record(NULL, &srec2, buf3, sizeof(buf3), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_job_origin_template(sj, &t_out, buf3, sizeof(buf3), &needed), SV2_FFI_OK);
	CHECK_EQ(t_out.template_id, 6);
	CHECK_EQ(sv2_ffi_standard_job_origin_template(NULL, &t_out, buf3, sizeof(buf3), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_job_activate(sj, 1700000900), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_job_activate(NULL, 1700000900), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_job_record(sj, &srec2, buf3, sizeof(buf3), &needed), SV2_FFI_OK);
	CHECK_EQ(srec2.ntime_start, 1700000900);
	CHECK(sv2_ffi_job_factory_new_standard_job(f, 9, NULL, 0, 0, prefix12, 12, &t, reward_50btc, sizeof(reward_50btc),
	                                           &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_CHAIN_TIP_REQUIRED);
	CHECK(sv2_ffi_job_factory_new_standard_job(NULL, 9, tip, 0x1d00ffff, 1700000500, prefix12, 12, &t, reward_50btc,
	                                           sizeof(reward_50btc), &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	// outputs that do not add up, an extranonce the scriptSig cannot hold
	t.coinbase_tx_value_remaining = 1;
	CHECK(sv2_ffi_job_factory_new_standard_job(f, 9, tip, 0x1d00ffff, 1700000500, prefix12, 12, &t, reward_50btc,
	                                           sizeof(reward_50btc), &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_OUTPUTS_SUM);
	a_template(&t, 6, false);
	{
		uint8_t wide[96] = {0};
		CHECK(sv2_ffi_job_factory_new_standard_job(f, 9, tip, 0x1d00ffff, 1700000500, wide, sizeof(wide), &t, reward_50btc,
		                                           sizeof(reward_50btc), &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
		// a NULL status is no obstacle, to a refusal or to a job
		CHECK(sv2_ffi_job_factory_new_standard_job(f, 9, tip, 0x1d00ffff, 1700000500, wide, sizeof(wide), &t, reward_50btc,
		                                           sizeof(reward_50btc), NULL) == NULL);
		sj2 = sv2_ffi_job_factory_new_standard_job(f, 9, tip, 0x1d00ffff, 1700000500, prefix12, 12, &t, reward_50btc,
		                                           sizeof(reward_50btc), NULL);
		CHECK(sj2 != NULL);
		sv2_ffi_standard_job_free(sj2);
	}
	// and the same one from its parts
	memset(&smsg, 0, sizeof(smsg));
	smsg.channel_id = srec.channel_id;
	smsg.job_id = srec.job_id;
	smsg.has_ntime_start = true;
	smsg.ntime_start = srec.ntime_start;
	smsg.version = srec.version;
	memcpy(smsg.merkle_root, srec.merkle_root, 32);
	sj2 = sv2_ffi_standard_job_from_template(&t, prefix12, 12, reward_50btc, sizeof(reward_50btc),
	                                         srec.coinbase_tx_prefix.data, srec.coinbase_tx_prefix.len,
	                                         srec.coinbase_tx_suffix.data, srec.coinbase_tx_suffix.len, &smsg, &status);
	CHECK(sj2 != NULL);
	CHECK_EQ(sv2_ffi_standard_job_record(sj2, &srec2, buf3, sizeof(buf3), &needed), SV2_FFI_OK);
	CHECK(srec2.job_id == srec.job_id && memcmp(srec2.merkle_root, srec.merkle_root, 32) == 0);
	CHECK(bytes_eq(srec2.coinbase_tx_prefix, srec.coinbase_tx_prefix.data, srec.coinbase_tx_prefix.len));
	sv2_ffi_standard_job_free(sj2);
	CHECK(sv2_ffi_standard_job_from_template(&t, prefix12, 12, reward_50btc, 5, NULL, 0, NULL, 0, &smsg, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK(sv2_ffi_standard_job_from_template(&t, prefix12, 12, reward_50btc, sizeof(reward_50btc), NULL, 0, NULL, 0, NULL,
	                                         &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	sv2_ffi_standard_job_free(sj);
	sv2_ffi_standard_job_free(NULL);

	// a job for a SetCustomMiningJob: active, on the message's channel
	CHECK_EQ(sv2_ffi_job_factory_new_custom_job(f, 7, 3, (const uint8_t *)"tok", 3, tip, 0x1d00ffff, 1700000000, &t,
	                                            reward_50btc, sizeof(reward_50btc), 12, &cj, buf2, sizeof(buf2), &needed),
	         SV2_FFI_OK);
	e2 = sv2_ffi_job_factory_new_extended_job_from_custom_job(f, &cj, prefix4, 4, 12, &status);
	CHECK(e2 != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!e2) return;
	CHECK_EQ(sv2_ffi_extended_job_record(e2, &rec2, buf3, sizeof(buf3), &needed), SV2_FFI_OK);
	CHECK(rec2.origin == SV2_FFI_JOB_ORIGIN_CUSTOM && rec2.channel_id == 7 && rec2.ntime_start == 1700000000);
	CHECK(!rec2.has_template_id);
	{
		uint8_t buf4[1024];
		struct Sv2FfiExtendedJob *e3;

		CHECK_EQ(sv2_ffi_extended_job_origin_custom_job(e2, &cj_out, buf4, sizeof(buf4), &needed), SV2_FFI_OK);
		CHECK(cj_out.request_id == 3 && str_eq(cj_out.token, "tok"));
		CHECK_EQ(sv2_ffi_extended_job_origin_template(e2, &t_out, buf4, sizeof(buf4), &needed), SV2_FFI_ERR_CH_JOB_ORIGIN);
		// from its parts
		memset(&msg, 0, sizeof(msg));
		msg.channel_id = 7;
		msg.job_id = rec2.job_id;
		msg.has_ntime_start = true;
		msg.ntime_start = 1700000000;
		msg.version = rec2.version;
		msg.coinbase_tx_prefix = rec2.coinbase_tx_prefix;
		msg.coinbase_tx_suffix = rec2.coinbase_tx_suffix;
		e3 = sv2_ffi_extended_job_from_custom_job(&cj, prefix4, 4, rec2.coinbase_outputs.data, rec2.coinbase_outputs.len,
		                                          rec2.coinbase_tx_prefix_with_bip141.data,
		                                          rec2.coinbase_tx_prefix_with_bip141.len,
		                                          rec2.coinbase_tx_suffix_with_bip141.data,
		                                          rec2.coinbase_tx_suffix_with_bip141.len, &msg, &status);
		CHECK(e3 != NULL);
		CHECK_EQ(sv2_ffi_extended_job_origin_custom_job(e3, &cj_out, buf4, sizeof(buf4), &needed), SV2_FFI_OK);
		CHECK_EQ(cj_out.request_id, 3);
		sv2_ffi_extended_job_free(e3);
		CHECK(sv2_ffi_extended_job_from_custom_job(NULL, prefix4, 4, NULL, 0, NULL, 0, NULL, 0, &msg, &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_INVALID);
		CHECK(sv2_ffi_extended_job_from_custom_job(&cj, prefix4, 4, rec2.coinbase_outputs.data, 3, NULL, 0, NULL, 0, &msg,
		                                           &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	}
	sv2_ffi_extended_job_free(e2);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_custom_job(f, &cj, prefix4, 4, 200, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_custom_job(f, NULL, prefix4, 4, 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_custom_job(NULL, &cj, prefix4, 4, 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);

	// a job from bytes handed over: future without an ntime_start
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(NULL, 0);
	e2 = sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(f, 7, prefix4, 4, &pj, 12, &status);
	CHECK(e2 != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_job_record(e2, &rec2, buf3, sizeof(buf3), &needed), SV2_FFI_OK);
	CHECK(rec2.origin == SV2_FFI_JOB_ORIGIN_PREBUILT && !rec2.has_ntime_start && rec2.version_rolling_allowed);
	CHECK(bytes_eq(rec2.coinbase_tx_prefix, cb_prefix, sizeof(cb_prefix)));
	sv2_ffi_extended_job_free(e2);
	pj.coinbase_tx_prefix = bytes(tip, 8);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(f, 7, prefix4, 4, &pj, 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_PREBUILT_COINBASE);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(f, 7, prefix4, 4, NULL, 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(NULL, 7, prefix4, 4, &pj, 12, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);

	sv2_ffi_extended_job_free(e);
	sv2_ffi_extended_job_free(NULL);
	sv2_ffi_job_factory_free(f);
}

// What the client channels refuse, what their share accounting can be
// asked, and a client channel whose prefix comes from an allocator.
static void test_client_refusals(void) {
	static const uint8_t prefix[4] = {0xaa, 0xbb, 0x00, 0x01};
	static const uint8_t upstream[3] = {1, 2, 3};
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], buf[512], long_bytes[130], tip[32] = {0x41}, tip2[32] = {0x42}, hash[32], pfx[32];
	uint8_t extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};
	char code[64];
	struct Sv2FfiClientExtendedChannel *ext, *jd, *sub;
	struct Sv2FfiClientStandardChannel *std, *sub_std;
	struct Sv2FfiExtranonceAllocator *up, *full;
	Sv2FfiClientChannelOpen o;
	Sv2FfiNewExtendedMiningJob mj;
	Sv2FfiNewMiningJob nmj;
	Sv2FfiSetNewPrevHashMining snp;
	Sv2FfiSubmitSharesExtended share;
	Sv2FfiSetCustomMiningJob custom;
	Sv2FfiSetCustomMiningJobSuccess success;
	Sv2FfiClientExtendedJob job;
	Sv2FfiClientStandardJob sjob;
	Sv2FfiBytes unknown = sv2_ffi_error_code(SV2_FFI_ERROR_CODE_UNKNOWN);
	uint32_t id = 99, n = 99, needed = 99, ids[4], total = 0, i;
	int32_t status = 99, r;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	memset(long_bytes, 'x', sizeof(long_bytes));
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.target = easy;
	cli_pfx = bytes(prefix, sizeof(prefix));
	o.extranonce_size = 8;
	ext = cli_ext_new(&o, &status);
	jd = cli_ext_new(&o, &status);
	o.channel_id = 9;
	std = cli_std_new(&o, &status);
	CHECK(ext != NULL && jd != NULL && std != NULL);
	if (!ext || !jd || !std) return;

	CHECK_EQ(sv2_ffi_client_extended_channel_id(ext, &id), SV2_FFI_OK);
	CHECK_EQ(id, 7);
	CHECK_EQ(sv2_ffi_client_standard_channel_id(std, &id), SV2_FFI_OK);
	CHECK_EQ(id, 9);
	CHECK_EQ(sv2_ffi_client_extended_channel_id(NULL, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_id(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_id(NULL, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_id(std, NULL), SV2_FFI_ERR_INVALID);

	// a job, its tip, and a share on it
	memset(&mj, 0, sizeof(mj));
	mj.channel_id = 7;
	mj.job_id = 1;
	mj.version = 0x20000000;
	mj.merkle_path = bytes(NULL, 0);
	mj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	mj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &mj), SV2_FFI_OK);
	memset(&snp, 0, sizeof(snp));
	snp.channel_id = 7;
	snp.job_id = 1;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.nbits = 0x207fffff;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	CHECK(job.job_id == 1 && job.channel_id == 7);
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.sequence_number = 1;
	share.job_id = 1;
	share.nonce = 1;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	r = sv2_ffi_client_extended_channel_validate_share(ext, &share, hash);
	CHECK(r == SV2_FFI_SHARE_VALID || r == SV2_FFI_SHARE_BLOCK);
	// a share it validated is one it has seen, acknowledged or not
	CHECK_EQ(sv2_ffi_client_extended_channel_is_share_seen(ext, hash), 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_is_share_seen(ext, easy), 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_is_share_seen(ext, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_is_share_seen(NULL, hash), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_is_share_seen(std, hash), 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_is_share_seen(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_is_share_seen(NULL, hash), SV2_FFI_ERR_INVALID);

	// rejections by code; a code the crate has no name for is "unknown"
	CHECK(str_eq(unknown, "unknown"));
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_rejection(ext, (const uint8_t *)"stale-share", 11), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_share_rejection(ext, (const uint8_t *)"weird-code", 10), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, (const uint8_t *)"stale-share", 11, &n),
	         SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, (const uint8_t *)"weird-code", 10, &n),
	         SV2_FFI_OK);
	CHECK_EQ(n, 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, unknown.data, unknown.len, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, (const uint8_t *)"\xff", 1, &n),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, NULL, 4, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(ext, unknown.data, unknown.len, NULL),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares_error_count(NULL, unknown.data, unknown.len, &n),
	         SV2_FFI_ERR_INVALID);
	for (i = 0; i < 2; i++) {
		r = sv2_ffi_client_extended_channel_rejected_shares(ext, i, (uint8_t *)code, sizeof(code), &n);
		CHECK(r == 11 || r == 7);
		CHECK_EQ(n, 1);
		total += n;
	}
	CHECK_EQ(total, 2);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares(ext, 0, (uint8_t *)code, 3, &n), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares(ext, 2, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares(ext, 0, (uint8_t *)code, sizeof(code), NULL),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_rejected_shares(NULL, 0, (uint8_t *)code, sizeof(code), &n),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_on_share_rejection(std, (const uint8_t *)"stale-share", 11), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares(std, 0, (uint8_t *)code, sizeof(code), &n), 11);
	CHECK(memcmp(code, "stale-share", 11) == 0 && n == 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares(std, 0, (uint8_t *)code, 3, &n), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares(std, 1, (uint8_t *)code, sizeof(code), &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares(NULL, 0, (uint8_t *)code, sizeof(code), &n),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares_error_count(std, (const uint8_t *)"stale-share", 11, &n),
	         SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares_error_count(std, (const uint8_t *)"\xff", 1, &n),
	         SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares_error_count(std, NULL, 4, &n), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_rejected_shares_error_count(NULL, unknown.data, unknown.len, &n),
	         SV2_FFI_ERR_INVALID);

	// more past and stale jobs than the caller has room for
	mj.job_id = 2;
	mj.has_ntime_start = true;
	mj.ntime_start = 1700000005;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &mj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job_ids(ext, ids, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job_ids(ext, ids, 4, NULL), SV2_FFI_OK);
	CHECK_EQ(ids[0], 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_past_job_ids(ext, NULL, 4, &needed), SV2_FFI_ERR_INVALID);
	mj.job_id = 3;
	mj.has_ntime_start = false;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &mj), SV2_FFI_OK);
	snp.job_id = 3;
	memcpy(snp.prev_hash, tip2, 32);
	snp.ntime_start = 1700000600;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job_ids(ext, ids, 1, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, 2);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_extended_channel_stale_job_ids(ext, NULL, 4, &needed), SV2_FFI_ERR_INVALID);

	// an accepted custom job the channel refuses
	memset(&custom, 0, sizeof(custom));
	custom.channel_id = 7;
	custom.request_id = 1;
	custom.token = bytes("t", 1);
	custom.version = 0x20000000;
	memcpy(custom.prev_hash, tip, 32);
	custom.ntime_start = 1700000000;
	custom.nbits = 0x1d00ffff;
	custom.coinbase_tx_version = 2;
	custom.coinbase_prefix = bytes(tpl_prefix, sizeof(tpl_prefix));
	custom.coinbase_tx_input_n_sequence = 0xffffffff;
	custom.coinbase_tx_outputs = bytes(reward_50btc, sizeof(reward_50btc));
	custom.merkle_path = bytes(NULL, 0);
	success.channel_id = 7;
	success.request_id = 1;
	success.job_id = 77;
	// no chain tip yet
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success),
	         SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_client_extended_channel_set_chain_tip(jd, tip, 0x1d00ffff, 1700000000), SV2_FFI_OK);
	// another channel's, another request's, another tip's
	success.channel_id = 8;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success), SV2_FFI_ERR_CH_CHANNEL_ID_MISMATCH);
	success.channel_id = 7;
	success.request_id = 2;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success), SV2_FFI_ERR_CH_REQUEST_ID_MISMATCH);
	success.request_id = 1;
	custom.ntime_start = 1700000001;
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success), SV2_FFI_ERR_CH_CHAIN_TIP_MISMATCH);
	custom.ntime_start = 1700000000;
	// a coinbase_prefix that leaves the scriptSig no room, and outputs
	// that are not outputs
	custom.coinbase_prefix = bytes(long_bytes, 95);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	custom.coinbase_prefix = bytes(tpl_prefix, sizeof(tpl_prefix));
	custom.coinbase_tx_outputs = bytes(reward_50btc, 5);
	CHECK_EQ(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(jd, &custom, &success),
	         SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK_EQ(sv2_ffi_client_extended_channel_active_job(jd, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);

	// the standard channel's getters, without what they need
	CHECK_EQ(sv2_ffi_client_standard_channel_user_identity(std, (uint8_t *)code, 2), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_client_standard_channel_user_identity(NULL, (uint8_t *)code, 6), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_upstream_prefix_len(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_nominal_hashrate(std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_nominal_hashrate(NULL, &f), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(std, long_bytes, 40),
	         SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(std, NULL, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(NULL, prefix, 4), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_jobs_count(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_jobs_count(NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_jobs_count(NULL), SV2_FFI_ERR_INVALID);
	memset(&nmj, 0, sizeof(nmj));
	nmj.channel_id = 9;
	nmj.job_id = 1;
	nmj.version = 0x20000000;
	CHECK_EQ(sv2_ffi_client_standard_channel_on_new_mining_job(std, &nmj), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job(std, 1, &sjob), SV2_FFI_OK);
	CHECK(sjob.job_id == 1 && sjob.channel_id == 9);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job_ids(std, ids, 0, &needed), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(needed, 1);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_future_job_ids(std, NULL, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job_ids(std, ids, 4, &needed), SV2_FFI_OK);
	CHECK_EQ(needed, 0);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_job_ids(std, ids, 4, &needed), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_stale_job_ids(NULL, ids, 4, &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job(std, 1, &sjob), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job(std, 1, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_client_standard_channel_past_job(NULL, 1, &sjob), SV2_FFI_ERR_INVALID);

	// a proxy's client channel, with a prefix its own allocator makes under
	// the one its upstream gave
	up = sv2_ffi_extranonce_allocator_new_from_upstream_prefix(upstream, sizeof(upstream), local, sizeof(local), 16, 1024, 1,
	                                                           seed, NULL);
	CHECK(up != NULL);
	if (!up) return;
	o.channel_id = 11;
	sub = cli_ext_sub(up, &o, &status);
	CHECK(sub != NULL);
	CHECK_EQ(status, SV2_FFI_OK);
	if (!sub) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_allocated_count(up, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_client_extended_channel_extranonce_prefix(sub, pfx, sizeof(pfx)), 8);
	CHECK(memcmp(pfx, upstream, 3) == 0 && memcmp(pfx + 3, local, 2) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_upstream_prefix_len(sub), 3);
	// a prefix given as bytes is its upstream's whole
	CHECK_EQ(sv2_ffi_client_extended_channel_upstream_prefix_len(ext), 4);
	// a new upstream part keeps what the allocator added
	CHECK_EQ(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(sub, long_bytes, 5), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_extranonce_prefix(sub, buf, sizeof(buf)), 10);
	CHECK(memcmp(buf, long_bytes, 5) == 0 && memcmp(buf + 5, pfx + 3, 5) == 0);
	CHECK_EQ(sv2_ffi_client_extended_channel_upstream_prefix_len(sub), 5);
	// another prefix from the allocator
	CHECK_EQ(cli_ext_rotate(sub, up), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_extended_channel_extranonce_prefix(sub, buf, sizeof(buf)), 8);
	CHECK(memcmp(buf, pfx, 8) != 0);
	CHECK_EQ(cli_ext_rotate(sub, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(cli_ext_rotate(NULL, up), SV2_FFI_ERR_INVALID);
	CHECK(cli_ext_sub(NULL, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(cli_ext_sub(up, NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	// more rollable bytes than the allocator leaves
	o.extranonce_size = 20;
	CHECK(cli_ext_sub(up, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_EXTRANONCE_SIZE);
	o.extranonce_size = 8;
	sub_std = cli_std_sub(up, &o, &status);
	CHECK(sub_std != NULL);
	if (!sub_std) return;
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(sub_std, pfx, sizeof(pfx)), 16);
	CHECK_EQ(sv2_ffi_client_standard_channel_upstream_prefix_len(sub_std), 3);
	CHECK_EQ(cli_std_rotate(sub_std, up), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_client_standard_channel_extranonce_prefix(sub_std, buf, sizeof(buf)), 16);
	CHECK(memcmp(buf, pfx, 16) != 0);
	CHECK_EQ(cli_std_rotate(sub_std, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(cli_std_rotate(NULL, up), SV2_FFI_ERR_INVALID);
	CHECK(cli_std_sub(NULL, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	CHECK(cli_std_sub(up, NULL, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_INVALID);
	{
		// a request the channel refuses has used a prefix all the same
		uint8_t zero[32] = {0};
		uint32_t before = 0, after = 0;

		CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(up, &before), SV2_FFI_OK);
		o.target = zero;
		CHECK(cli_ext_sub(up, &o, &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_TARGET);
		CHECK(cli_std_sub(up, &o, &status) == NULL);
		CHECK_EQ(status, SV2_FFI_ERR_CH_TARGET);
		o.target = easy;
		CHECK_EQ(sv2_ffi_extranonce_allocator_reserved_count(up, &after), SV2_FFI_OK);
		CHECK_EQ(after, before + 2);
	}
	// an allocator with nothing left
	full = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1, 0, seed, NULL);
	CHECK(full != NULL);
	if (!full) return;
	jd = (sv2_ffi_client_extended_channel_free(jd), cli_ext_sub(full, &o, &status));
	CHECK(jd != NULL);
	CHECK(cli_ext_sub(full, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_CAPACITY);
	CHECK(cli_std_sub(full, &o, &status) == NULL);
	CHECK_EQ(status, SV2_FFI_ERR_CH_CAPACITY);
	CHECK_EQ(cli_ext_rotate(sub, full), SV2_FFI_ERR_CH_CAPACITY);
	CHECK_EQ(cli_std_rotate(sub_std, full), SV2_FFI_ERR_CH_CAPACITY);

	sv2_ffi_client_extended_channel_free(sub);
	sv2_ffi_client_standard_channel_free(sub_std);
	sv2_ffi_client_extended_channel_free(jd);
	sv2_ffi_client_extended_channel_free(ext);
	sv2_ffi_client_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(full);
	sv2_ffi_extranonce_allocator_free(up);
}

// The rest of what the utilities and the protocol helpers refuse or hand
// out.
static void test_utility_refusals(void) {
	static const uint8_t upstream[3] = {1, 2, 3};
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], target[32], out[40], p[8] = {0}, q[8] = {0}, long_bytes[40] = {0};
	char name[64];
	Sv2FfiTxOut outs[2];
	struct Sv2FfiExtranonceAllocator *a;
	struct Sv2FfiVardiff *v;
	uint32_t n = 99, plen = 99, qlen = 99;
	double rate = 0;
	float f = 0;

	memset(easy, 0xff, sizeof(easy));
	CHECK_EQ(SV2_FFI_CERTIFICATE_VERSION, 0);

	// coinbase outputs, each with its value and its script
	memset(outs, 0, sizeof(outs));
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_50btc, sizeof(reward_50btc), outs, 2, &n), SV2_FFI_OK);
	CHECK_EQ(n, 1);
	CHECK(outs[0].value == 5000000000ull && outs[0].script_pubkey.len == 22);
	CHECK(outs[0].script_pubkey.data == reward_50btc + 10);
	n = 99;
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_50btc, sizeof(reward_50btc), outs, 0, &n), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(n, 1);
	CHECK_EQ(sv2_ffi_deserialize_outputs(reward_50btc, 5, outs, 2, &n), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);
	CHECK_EQ(n, 0);
	memset(outs, 0, sizeof(outs));
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(tpl_outputs, sizeof(tpl_outputs), 1, outs, 2), SV2_FFI_OK);
	CHECK(outs[0].value == 0 && outs[0].script_pubkey.len == 38);
	CHECK(outs[0].script_pubkey.data == tpl_outputs + 9);
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(tpl_outputs, sizeof(tpl_outputs), 1, outs, 0), SV2_FFI_ERR_OVERFLOW);
	CHECK_EQ(sv2_ffi_deserialize_template_outputs(tpl_outputs, sizeof(tpl_outputs), 2, outs, 2), SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS);

	// a prefix too short to be a coinbase's
	CHECK_EQ(sv2_ffi_try_strip_bip141(p, 4, q, 4, out, sizeof(out), &plen, out, sizeof(out), &qlen),
	         SV2_FFI_ERR_CH_BIP141_INPUTS);
	CHECK(plen == 0 && qlen == 0);
	{
		// version, marker, flag, input count; then a suffix of zeroes
		uint8_t bp[7] = {1, 0, 0, 0, 0, 2, 1}, bs[38] = {0};
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 7, bs, 38, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_FLAG);
		bp[5] = 1;
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 6, bs, 38, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_INPUTS);
		bp[6] = 2;
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 7, bs, 38, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_INPUT_COUNT);
		bp[6] = 1;
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 7, bs, 3, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_LOCK_TIME);
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 7, bs, 37, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_WITNESS);
		CHECK_EQ(sv2_ffi_try_strip_bip141(bp, 7, bs, 38, out, sizeof(out), &plen, out, sizeof(out), &qlen),
		         SV2_FFI_ERR_CH_BIP141_WITNESS_FRAMING);
		CHECK(plen == 0 && qlen == 0);
	}

	// hashrates and share rates that are no number
	CHECK_EQ(sv2_ffi_hash_rate_to_target(NAN, 6.0, target), SV2_FFI_ERR_CH_HASHRATE_NON_FINITE);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(INFINITY, 6.0, target), SV2_FFI_ERR_CH_HASHRATE_NON_FINITE);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, INFINITY, target), SV2_FFI_ERR_CH_HASHRATE_NON_FINITE);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, NAN, target), SV2_FFI_ERR_CH_HASHRATE_NON_FINITE);
	// the highest target there is has no hashrate
	CHECK_EQ(sv2_ffi_hash_rate_from_target(easy, 6.0, &rate), SV2_FFI_ERR_CH_HASHRATE_OVERFLOW);
	CHECK_EQ(sv2_ffi_hash_rate_to_target(1.0e12, 6.0, target), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_hash_rate_from_target(target, NAN, &rate), SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO);
	{
		// two outputs: the second starts where the first ends
		static const uint8_t two[] = {2, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x51, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0x51, 0x52};

		memset(outs, 0, sizeof(outs));
		CHECK_EQ(sv2_ffi_deserialize_outputs(two, sizeof(two), outs, 2, &n), SV2_FFI_OK);
		CHECK_EQ(n, 2);
		CHECK(outs[0].value == 1 && outs[0].script_pubkey.len == 1 && outs[0].script_pubkey.data == two + 10);
		CHECK(outs[1].value == 2 && outs[1].script_pubkey.len == 2 && outs[1].script_pubkey.data == two + 20);
		memset(outs, 0, sizeof(outs));
		CHECK_EQ(sv2_ffi_deserialize_template_outputs(two + 1, sizeof(two) - 1, 2, outs, 2), SV2_FFI_OK);
		CHECK(outs[1].value == 2 && outs[1].script_pubkey.data == two + 20);
		CHECK_EQ(sv2_ffi_deserialize_outputs(two, sizeof(two), outs, 1, &n), SV2_FFI_ERR_OVERFLOW);
		CHECK_EQ(n, 2);
	}

	// an allocator whose parts do not fit its extranonce
	CHECK(sv2_ffi_extranonce_allocator_new_from_upstream_prefix(long_bytes, 30, local, 2, 16, 1024, 1, seed, NULL) == NULL);
	a = sv2_ffi_extranonce_allocator_new_from_upstream_prefix(upstream, sizeof(upstream), local, sizeof(local), 16, 1024, 1,
	                                                          seed, NULL);
	CHECK(a != NULL);
	if (!a) return;
	CHECK_EQ(sv2_ffi_extranonce_allocator_upstream_prefix(a, out, 1), SV2_FFI_ERR_OVERFLOW);
	sv2_ffi_extranonce_allocator_free(a);

	// the floor of a vardiff state can be moved
	v = sv2_ffi_vardiff_new(100.0f);
	CHECK(v != NULL);
	if (!v) return;
	CHECK_EQ(sv2_ffi_vardiff_set_min_allowed_hashrate(v, 5.0f), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_min_allowed_hashrate(v, &f), SV2_FFI_OK);
	CHECK(f == 5.0f);
	CHECK_EQ(sv2_ffi_vardiff_set_min_allowed_hashrate(NULL, 5.0f), SV2_FFI_ERR_INVALID);
	// a floor that is none is stored as given
	CHECK_EQ(sv2_ffi_vardiff_set_min_allowed_hashrate(v, 0.0f), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_min_allowed_hashrate(v, &f), SV2_FFI_OK);
	CHECK(f == 0.0f);
	CHECK_EQ(sv2_ffi_vardiff_set_min_allowed_hashrate(v, NAN), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_vardiff_min_allowed_hashrate(v, &f), SV2_FFI_OK);
	CHECK(isnan(f));
	sv2_ffi_vardiff_free(v);

	// the flags of a job declaration SetupConnection: bit 0 of one side
	// needs bit 0 of the other
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_JOB_DECLARATION, 0, 0));
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_JOB_DECLARATION, 1, 1));
	CHECK(sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_JOB_DECLARATION, 0, 1));
	CHECK(!sv2_ffi_setup_connection_check_flags(SV2_FFI_PROTOCOL_JOB_DECLARATION, 1, 0));
	// a type with no name
	CHECK_EQ(sv2_ffi_message_type_name(0xee, (uint8_t *)name, sizeof(name)), 15);
	CHECK(memcmp(name, "Unknown Message", 15) == 0);
}

// A block on a job the crate built from a template, whose coinbase has
// the BIP141 data; and what the server channels refuse of the calls that
// had no refusal driven.
static void test_block_on_template_job(void) {
	static const uint8_t local[2] = {0xaa, 0xbb};
	uint8_t easy[32], mid[32], zero[32] = {0}, tip[32] = {0x51}, hash[32], buf[1024], coinbase[1024], p[512], q[512];
	uint8_t extranonce[8] = {1, 2, 3, 4, 5, 6, 7, 8}, long_bytes[130];
	struct Sv2FfiExtranonceAllocator *a, *narrow, *wide;
	struct Sv2FfiExtendedChannel *ext, *tagged;
	struct Sv2FfiStandardChannel *std;
	struct Sv2FfiGroupChannel *grp;
	Sv2FfiChannelOpen o;
	Sv2FfiNewTemplate t;
	Sv2FfiSetNewPrevHashTemplate snp;
	Sv2FfiServerExtendedJob job;
	Sv2FfiSubmitSharesExtended share;
	Sv2FfiPrebuiltJob pj;
	Sv2FfiBlockFound found = {false, 0};
	uint32_t needed = 99, coinbase_len = 99, plen = 99, qlen = 99, id = 99, nonce;
	int32_t status = 99, r = 0;

	memset(easy, 0xff, sizeof(easy));
	memset(mid, 0xff, sizeof(mid));
	mid[31] = 0;
	memset(long_bytes, 'x', sizeof(long_bytes));
	a = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 12, 1024, 0, seed, NULL);
	memset(&o, 0, sizeof(o));
	o.channel_id = 7;
	o.user_identity = bytes("worker", 6);
	o.nominal_hash_rate = 1.0e6f;
	o.max_target = mid;
	o.rollable_extranonce_size = 8;
	o.share_batch_size = 1;
	o.expected_shares_per_minute = 8.0f;
	o.pool_tag = bytes("pool", 4);
	ext = ext_new(a, &o, &status);
	o.channel_id = 9;
	std = std_new(a, &o, &status);
	CHECK(a != NULL && ext != NULL && std != NULL);
	if (!a || !ext || !std) return;

	// a target above the one the channel was opened with
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ext, easy), SV2_FFI_ERR_CH_TARGET);
	CHECK_EQ(sv2_ffi_standard_channel_set_target(std, easy), SV2_FFI_ERR_CH_TARGET);
	CHECK_EQ(sv2_ffi_extended_channel_set_target(ext, mid), SV2_FFI_OK);
	// an UpdateChannel the crate refuses
	CHECK_EQ(sv2_ffi_extended_channel_update(ext, NAN, mid), SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE);
	CHECK_EQ(sv2_ffi_extended_channel_update(ext, -1.0f, mid), SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE);
	CHECK_EQ(sv2_ffi_extended_channel_update(ext, 1.0e6f, zero), SV2_FFI_ERR_CH_UPDATE_MAX_TARGET);
	CHECK_EQ(sv2_ffi_standard_channel_update(std, NAN, mid), SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE);
	CHECK_EQ(sv2_ffi_standard_channel_update(std, 1.0e6f, zero), SV2_FFI_ERR_CH_UPDATE_MAX_TARGET);

	// a prebuilt job that is to be active needs the chain tip
	memset(&pj, 0, sizeof(pj));
	pj.version = 0x20000000;
	pj.has_ntime_start = true;
	pj.ntime_start = 1700000000;
	pj.coinbase_tx_prefix = bytes(cb_prefix, sizeof(cb_prefix));
	pj.coinbase_tx_suffix = bytes(cb_suffix, sizeof(cb_suffix));
	pj.merkle_path = bytes(NULL, 0);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &pj, &id), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(std_prebuilt(std, &pj, &id, hash), SV2_FFI_ERR_CH_CHAIN_TIP);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, NULL, &id), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &pj, NULL), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(NULL, &pj, &id), SV2_FFI_ERR_INVALID);
	// a job id the standard channel does not have
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(std, 77, tip, 0x207fffff, 1700000000), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(std, 77, NULL, 0x207fffff, 1700000000), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_standard_channel_activate_job(NULL, 77, tip, 0x207fffff, 1700000000), SV2_FFI_ERR_INVALID);

	// a template's job under a tip any other hash is a block on
	a_template(&t, 1, true);
	CHECK_EQ(sv2_ffi_extended_channel_on_new_template(ext, &t, reward_50btc, sizeof(reward_50btc)), SV2_FFI_OK);
	memset(&snp, 0, sizeof(snp));
	snp.template_id = 1;
	memcpy(snp.prev_hash, tip, 32);
	snp.ntime_start = 1700000000;
	snp.n_bits = 0x207fffff;
	memset(snp.target, 0xff, 32);
	CHECK_EQ(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &snp), SV2_FFI_OK);
	CHECK_EQ(sv2_ffi_extended_channel_active_job(ext, &job, buf, sizeof(buf), &needed), SV2_FFI_OK);
	// the template's outputs commit to a witness: the coinbase has the
	// marker and the flag, and a witness
	CHECK_EQ(job.coinbase_tx_prefix_with_bip141.len, job.coinbase_tx_prefix_without_bip141.len + 2);
	CHECK(job.coinbase_tx_suffix_with_bip141.len > job.coinbase_tx_suffix_without_bip141.len);
	memset(&share, 0, sizeof(share));
	share.channel_id = 7;
	share.job_id = job.job_id;
	share.ntime = 1700000001;
	share.version = 0x20000000;
	share.extranonce = bytes(extranonce, sizeof(extranonce));
	for (nonce = 0; nonce < 400 && r != SV2_FFI_SHARE_BLOCK; nonce++) {
		share.nonce = nonce;
		share.sequence_number = nonce + 1;
		r = sv2_ffi_extended_channel_validate_share(ext, &share, hash, coinbase, sizeof(coinbase), &coinbase_len, &found);
		// only a block names its template
		CHECK(found.has_template_id == (r == SV2_FFI_SHARE_BLOCK));
	}
	CHECK_EQ(r, SV2_FFI_SHARE_BLOCK);
	CHECK_EQ(found.template_id, 1);
	// a refused share names none
	found.has_template_id = true;
	share.job_id = 777;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(ext, &share, hash, NULL, 0, NULL, &found), SV2_FFI_ERR_SHARE_JOB_ID);
	CHECK(!found.has_template_id);
	found.has_template_id = true;
	CHECK_EQ(sv2_ffi_extended_channel_validate_share(NULL, &share, hash, NULL, 0, NULL, &found), SV2_FFI_ERR_INVALID);
	CHECK(!found.has_template_id);
	// the block's coinbase is the one with the BIP141 data
	CHECK_EQ(coinbase_len, job.coinbase_tx_prefix_with_bip141.len + 12 + job.coinbase_tx_suffix_with_bip141.len);
	CHECK(memcmp(coinbase, job.coinbase_tx_prefix_with_bip141.data, job.coinbase_tx_prefix_with_bip141.len) == 0);
	CHECK(memcmp(coinbase + coinbase_len - job.coinbase_tx_suffix_with_bip141.len, job.coinbase_tx_suffix_with_bip141.data,
	             job.coinbase_tx_suffix_with_bip141.len) == 0);
	// the template it was built from is in the job's record
	CHECK(job.has_template_id && job.template_id == 1);

	// that coinbase stripped in place
	memcpy(p, job.coinbase_tx_prefix_with_bip141.data, job.coinbase_tx_prefix_with_bip141.len);
	memcpy(q, job.coinbase_tx_suffix_with_bip141.data, job.coinbase_tx_suffix_with_bip141.len);
	CHECK_EQ(sv2_ffi_try_strip_bip141(p, job.coinbase_tx_prefix_with_bip141.len, q, job.coinbase_tx_suffix_with_bip141.len,
	                                  p, sizeof(p), &plen, q, sizeof(q), &qlen),
	         1);
	CHECK(bytes_eq(job.coinbase_tx_prefix_without_bip141, p, plen));
	CHECK(bytes_eq(job.coinbase_tx_suffix_without_bip141, q, qlen));

	// under a tip: a prebuilt job from before it, and bytes that are no coinbase
	pj.ntime_start = 1600000000;
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &pj, &id), SV2_FFI_ERR_CH_NTIME_START);
	CHECK_EQ(std_prebuilt(std, &pj, &id, hash), SV2_FFI_ERR_CH_NTIME_START);
	pj.ntime_start = 1700000000;
	pj.coinbase_tx_prefix = bytes(long_bytes, 8);
	CHECK_EQ(sv2_ffi_extended_channel_prebuilt_job(ext, &pj, &id), SV2_FFI_ERR_CH_PREBUILT_COINBASE);
	CHECK_EQ(std_prebuilt(std, &pj, &id, hash), SV2_FFI_ERR_CH_PREBUILT_COINBASE);
	// a past job the channel does not have
	CHECK_EQ(sv2_ffi_extended_channel_past_job(ext, 77, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_CH_JOB_ID);
	CHECK_EQ(sv2_ffi_extended_channel_past_job(ext, 77, NULL, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);
	CHECK_EQ(sv2_ffi_extended_channel_past_job(NULL, 77, &job, buf, sizeof(buf), &needed), SV2_FFI_ERR_INVALID);

	// a new prefix whose allocator leaves the miner fewer bytes to roll
	narrow = sv2_ffi_extranonce_allocator_new(local, sizeof(local), 6, 16, 0, seed, NULL);
	CHECK(narrow != NULL);
	CHECK_EQ(ext_rotate(ext, narrow), SV2_FFI_ERR_CH_EXTRANONCE_SIZE);
	// a channel whose tag leaves the scriptSig room for 12 bytes of
	// extranonce and no more
	o.channel_id = 11;
	o.pool_tag = bytes(long_bytes, 65);
	tagged = ext_new(a, &o, &status);
	CHECK(tagged != NULL);
	// a long local prefix: 20 bytes of it, and the 8 the miner rolls
	wide = sv2_ffi_extranonce_allocator_new(long_bytes, 20, 32, 16, 0, seed, NULL);
	CHECK(wide != NULL);
	if (!tagged || !wide || !narrow) return;
	CHECK_EQ(ext_rotate(tagged, wide), SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);
	CHECK_EQ(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(tagged, long_bytes, 10),
	         SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE);

	// a group for a Job Declaration Client without a pool tag: the tag is
	// not read
	grp = sv2_ffi_group_channel_new_for_job_declaration_client(5, 12, true, false, (const uint8_t *)"\xff", 1,
	                                                           (const uint8_t *)"m", 1, &status);
	CHECK(grp != NULL);
	CHECK_EQ(status, SV2_FFI_OK);

	sv2_ffi_group_channel_free(grp);
	sv2_ffi_extended_channel_free(tagged);
	sv2_ffi_extended_channel_free(ext);
	sv2_ffi_standard_channel_free(std);
	sv2_ffi_extranonce_allocator_free(wide);
	sv2_ffi_extranonce_allocator_free(narrow);
	sv2_ffi_extranonce_allocator_free(a);
}

int main(void) {
	test_keys();
	test_certificate();
	test_handshake();
	test_transport_and_messages();
	test_channels();
	test_freed_prefix_stays_reserved();
	test_partial_share_batch();
	test_tip_memory();
	test_seen_shares_bounds();
	test_template_jobs();
	test_server_job_refusals();
	test_job_factory();
	test_job_objects();
	test_block_on_template_job();
	test_client_refusals();
	test_utility_refusals();
	test_client_job_views();
	test_utilities();
	test_protocol();
	test_extranonce_prefix();
	test_plain_session();
	test_standard_channel();
	test_client_extended_channel();
	test_client_standard_channel();
	test_client_group_channel();
	if (failures) {
		fprintf(stderr, "capi_test: %d check(s) failed\n", failures);
		return 1;
	}
	printf("capi_test: all checks passed\n");
	return 0;
}
