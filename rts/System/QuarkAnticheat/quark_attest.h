/*
 * Wire format of the server <-> client attestation challenge.
 *
 * A game server that requires Quark sends the client a challenge (a fresh
 * random nonce bound to that server and that connection). The client's game
 * passes it, uninterpreted, to quark_sdk_attest(); the daemon asks the kernel
 * module whether the game's pid is protected right now, builds a report that
 * copies the challenge, and quark_cli signs it with the machine's ECDSA P-256
 * key. The server checks the signature with quark_server_verify()
 * (sdk/quark_server.h) instead of trusting a boolean the client computed.
 *
 * Shared by the SDK, the server-side verifier, quark_cli and the tests. The
 * daemon (quark_daemon/src/attest.rs) mirrors the sizes by hand.
 *
 * Every multi-byte integer is little-endian on the wire, whatever the host:
 * client and server may be different machines.
 *
 * Design notes and threat model: docs/obsidian-vault/quark-vault/02-Technical/
 * Attestation-Challenge.md.
 */
#ifndef QUARK_ATTEST_H
#define QUARK_ATTEST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QUARK_ATTEST_VERSION 1

/* ---- Challenge (server -> client), 73 bytes ------------------------------
 * [0]       version (QUARK_ATTEST_VERSION)
 * [1..33)   server_id: SHA-256 of a stable server identifier
 * [33..41)  session_id: chosen by the server, one per connection (LE)
 * [41..73)  nonce: 32 random bytes, one per challenge, single use
 */
#define QUARK_ATTEST_ID_SIZE 32
#define QUARK_ATTEST_NONCE_SIZE 32
#define QUARK_CHALLENGE_OFF_VERSION 0
#define QUARK_CHALLENGE_OFF_SERVER_ID 1
#define QUARK_CHALLENGE_OFF_SESSION_ID 33
#define QUARK_CHALLENGE_OFF_NONCE 41
#define QUARK_CHALLENGE_SIZE 73

/* ---- Report (the signed bytes), 168 bytes --------------------------------
 * [0..16)    domain separator "QUARK-ATTEST-v1\0": a report signature can never
 *            be confused with a signed netlink command (13 bytes, no prefix)
 * [16..48)   server_id   } copied from the challenge
 * [48..56)   session_id  }
 * [56..88)   nonce       }
 * [88..120)  key_id: SHA-256 of the signer's 65-byte public key
 * [120..124) game_pid: the daemon's SO_PEERCRED view of the game (LE)
 * [124]      flags (QUARK_ATTEST_FLAG_*)
 * [125..128) reserved, zero
 * [128..144) module_version: kernel module version, NUL-padded
 * [144..160) boot_id: /proc/sys/kernel/random/boot_id as 16 raw bytes
 * [160..168) counter: CLOCK_BOOTTIME in ns when signed (LE); with boot_id,
 *            strictly increasing for one key on one machine
 */
#define QUARK_ATTEST_DOMAIN "QUARK-ATTEST-v1"
#define QUARK_ATTEST_DOMAIN_SIZE 16
#define QUARK_REPORT_OFF_DOMAIN 0
#define QUARK_REPORT_OFF_SERVER_ID 16
#define QUARK_REPORT_OFF_SESSION_ID 48
#define QUARK_REPORT_OFF_NONCE 56
#define QUARK_REPORT_OFF_KEY_ID 88
#define QUARK_REPORT_OFF_PID 120
#define QUARK_REPORT_OFF_FLAGS 124
#define QUARK_REPORT_OFF_VERSION 128
#define QUARK_REPORT_OFF_BOOT_ID 144
#define QUARK_REPORT_OFF_COUNTER 160
#define QUARK_REPORT_VERSION_SIZE 16
#define QUARK_REPORT_BOOT_ID_SIZE 16
#define QUARK_REPORT_SIZE 168

/* Kernel module confirmed, at signing time, that game_pid is protected. */
#define QUARK_ATTEST_FLAG_PID_PROTECTED 0x01U
/* The kernel module is a testing build (VM check bypassed). */
#define QUARK_ATTEST_FLAG_TESTING_BUILD 0x02U
/* The daemon's BPF-LSM hooks cover game_pid (reported by the daemon, not by
 * the kernel module). */
#define QUARK_ATTEST_FLAG_BPF_LSM 0x04U

/* ---- Response (client -> server), 307 bytes ------------------------------
 * [0..168)   report
 * [168..233) signer public key, SEC1 uncompressed (0x04 || X || Y)
 * [233..235) signature length (LE), at most QUARK_ATTEST_MAX_SIG_SIZE
 * [235..307) DER ECDSA signature over SHA-256(report), zero-padded
 */
#define QUARK_ATTEST_PUBKEY_SIZE 65
#define QUARK_ATTEST_MAX_SIG_SIZE 72
#define QUARK_RESPONSE_OFF_REPORT 0
#define QUARK_RESPONSE_OFF_PUBKEY 168
#define QUARK_RESPONSE_OFF_SIG_LEN 233
#define QUARK_RESPONSE_OFF_SIG 235
#define QUARK_RESPONSE_SIZE 307

/* Little-endian helpers, so every side encodes the same bytes. */
static inline void quark_put_le16(uint8_t *dst, uint16_t value) {
  dst[0] = (uint8_t)(value & 0xFFU);
  dst[1] = (uint8_t)((value >> 8U) & 0xFFU);
}

static inline void quark_put_le32(uint8_t *dst, uint32_t value) {
  for (unsigned int i = 0; i < 4U; i++) {
    dst[i] = (uint8_t)((value >> (8U * i)) & 0xFFU);
  }
}

static inline void quark_put_le64(uint8_t *dst, uint64_t value) {
  for (unsigned int i = 0; i < 8U; i++) {
    dst[i] = (uint8_t)((value >> (8U * i)) & 0xFFU);
  }
}

static inline uint16_t quark_get_le16(const uint8_t *src) {
  return (uint16_t)((uint16_t)src[0] | (uint16_t)((uint16_t)src[1] << 8U));
}

static inline uint32_t quark_get_le32(const uint8_t *src) {
  uint32_t value = 0;
  for (unsigned int i = 0; i < 4U; i++) {
    value |= (uint32_t)src[i] << (8U * i);
  }
  return value;
}

static inline uint64_t quark_get_le64(const uint8_t *src) {
  uint64_t value = 0;
  for (unsigned int i = 0; i < 8U; i++) {
    value |= (uint64_t)src[i] << (8U * i);
  }
  return value;
}

#ifdef __cplusplus
}
#endif

#endif /* QUARK_ATTEST_H */
