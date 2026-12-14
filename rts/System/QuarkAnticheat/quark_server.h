/*
 * Server-side half of the attestation challenge (sdk/quark_attest.h).
 *
 * A game server links this (with OpenSSL's libcrypto) to challenge a
 * connecting client and verify its signed response, instead of trusting a
 * boolean the client computed itself.
 *
 * What the caller still owns:
 *  - keeping each challenge until its response arrives, using it once, and
 *    rejecting responses that take longer than its own deadline (measured on
 *    the server's clock, never the client's);
 *  - remembering which public key belongs to which player (trust on first
 *    use) and what the last accepted boot_id/counter was.
 *
 * What a valid signature proves, and what it doesn't: see
 * docs/obsidian-vault/quark-vault/02-Technical/Attestation-Challenge.md.
 * In short, it proves the response came from whoever holds the enrolled key
 * and answers this exact challenge; with today's per-machine key, root on the
 * client machine holds that key too.
 */
#ifndef QUARK_SERVER_H
#define QUARK_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "quark_attest.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Policy bits for quark_server_verify(). Default (0) is the production
 * policy: release build, BPF-LSM not required. */
#define QUARK_POLICY_ALLOW_TESTING_BUILD 0x01U
#define QUARK_POLICY_REQUIRE_BPF_LSM 0x02U

typedef enum {
  QUARK_VERIFY_OK = 0,
  QUARK_VERIFY_BAD_LENGTH,          /* response isn't QUARK_RESPONSE_SIZE */
  QUARK_VERIFY_BAD_FORMAT,          /* domain, reserved bytes or sig length */
  QUARK_VERIFY_CHALLENGE_MISMATCH,  /* server_id, session_id or nonce differ */
  QUARK_VERIFY_KEY_ID_MISMATCH,     /* key_id isn't SHA-256 of the pubkey */
  QUARK_VERIFY_KEY_NOT_ENROLLED,    /* signed by another key than enrolled */
  QUARK_VERIFY_BAD_SIGNATURE,
  QUARK_VERIFY_STALE_COUNTER,       /* same boot_id, counter not increasing */
  QUARK_VERIFY_NOT_PROTECTED,       /* kernel did not confirm the pid */
  QUARK_VERIFY_TESTING_BUILD,       /* testing build under production policy */
  QUARK_VERIFY_NO_BPF_LSM,          /* policy requires BPF-LSM, absent */
  QUARK_VERIFY_INTERNAL             /* bad arguments or OpenSSL failure */
} quark_verify_status;

/* Parsed report, filled once the signature checked out. */
struct quark_attest_report {
  uint8_t key_id[QUARK_ATTEST_ID_SIZE];
  uint8_t pubkey[QUARK_ATTEST_PUBKEY_SIZE];
  uint32_t game_pid;
  uint8_t flags;
  char module_version[QUARK_REPORT_VERSION_SIZE + 1];
  uint8_t boot_id[QUARK_REPORT_BOOT_ID_SIZE];
  uint64_t counter;
};

/* Last accepted report for this key, for the counter check. */
struct quark_attest_prev {
  uint8_t boot_id[QUARK_REPORT_BOOT_ID_SIZE];
  uint64_t counter;
};

/* server_id = SHA-256(name). Returns 0 on success, -1 otherwise. */
int quark_server_id_from_name(const char *name,
                              uint8_t out[QUARK_ATTEST_ID_SIZE]);

/* Builds a challenge with a fresh random nonce from OpenSSL's CSPRNG.
 * Returns 0 on success, -1 if no randomness was available. */
int quark_server_new_challenge(const uint8_t server_id[QUARK_ATTEST_ID_SIZE],
                               uint64_t session_id,
                               uint8_t out[QUARK_CHALLENGE_SIZE]);

/* Verifies `response` against the `challenge` this server sent.
 *  enrolled_pubkey: the key this player enrolled, or NULL on first use (the
 *                   caller then stores report->pubkey if it accepts).
 *  prev:            last accepted boot_id/counter for that key, or NULL.
 *  policy:          QUARK_POLICY_* bits.
 *  report:          filled from QUARK_VERIFY_STALE_COUNTER onwards, i.e.
 *                   whenever the signature is valid. May be NULL.
 * Checks run in this order: length, format, challenge, key_id, enrollment,
 * signature, counter, then policy -- nothing in the report is trusted before
 * the signature. */
quark_verify_status quark_server_verify(
    const uint8_t challenge[QUARK_CHALLENGE_SIZE], const uint8_t *response,
    size_t response_len, const uint8_t *enrolled_pubkey,
    const struct quark_attest_prev *prev, unsigned int policy,
    struct quark_attest_report *report);

/* Short English reason for logs and rejection messages. */
const char *quark_verify_status_str(quark_verify_status status);

#ifdef __cplusplus
}
#endif

#endif /* QUARK_SERVER_H */
