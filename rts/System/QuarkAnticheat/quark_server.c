#include "quark_server.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>

int quark_server_id_from_name(const char *name,
                              uint8_t out[QUARK_ATTEST_ID_SIZE]) {
  if (name == NULL || out == NULL) {
    return -1;
  }
  return SHA256((const unsigned char *)name, strlen(name), out) != NULL ? 0
                                                                        : -1;
}

int quark_server_new_challenge(const uint8_t server_id[QUARK_ATTEST_ID_SIZE],
                               uint64_t session_id,
                               uint8_t out[QUARK_CHALLENGE_SIZE]) {
  if (server_id == NULL || out == NULL) {
    return -1;
  }
  memset(out, 0, QUARK_CHALLENGE_SIZE);
  out[QUARK_CHALLENGE_OFF_VERSION] = QUARK_ATTEST_VERSION;
  memcpy(&out[QUARK_CHALLENGE_OFF_SERVER_ID], server_id, QUARK_ATTEST_ID_SIZE);
  quark_put_le64(&out[QUARK_CHALLENGE_OFF_SESSION_ID], session_id);
  if (RAND_bytes(&out[QUARK_CHALLENGE_OFF_NONCE], QUARK_ATTEST_NONCE_SIZE) !=
      1) {
    memset(out, 0, QUARK_CHALLENGE_SIZE);
    return -1;
  }
  return 0;
}

// Wraps a raw SEC1 point in an EVP_PKEY for P-256 (OpenSSL 3 API).
static EVP_PKEY *pubkey_from_point(const uint8_t point[QUARK_ATTEST_PUBKEY_SIZE]) {
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *pkey = NULL;
  char group[] = "prime256v1";
  OSSL_PARAM params[3];

  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                               group, 0);
  params[1] = OSSL_PARAM_construct_octet_string(
      OSSL_PKEY_PARAM_PUB_KEY, (void *)point, QUARK_ATTEST_PUBKEY_SIZE);
  params[2] = OSSL_PARAM_construct_end();

  ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  if (ctx == NULL) {
    return NULL;
  }
  if (EVP_PKEY_fromdata_init(ctx) != 1 ||
      EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static int signature_valid(const uint8_t *report, const uint8_t *pubkey,
                           const uint8_t *sig, size_t sig_len) {
  EVP_PKEY *pkey = pubkey_from_point(pubkey);
  EVP_MD_CTX *mdctx = NULL;
  int ok = 0;

  if (pkey == NULL) {
    return 0; // not a point on P-256: treated as a bad signature
  }
  mdctx = EVP_MD_CTX_new();
  if (mdctx != NULL &&
      EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL, pkey) == 1 &&
      EVP_DigestVerify(mdctx, sig, sig_len, report, QUARK_REPORT_SIZE) == 1) {
    ok = 1;
  }
  EVP_MD_CTX_free(mdctx);
  EVP_PKEY_free(pkey);
  return ok;
}

static void parse_report(const uint8_t *response,
                         struct quark_attest_report *out) {
  const uint8_t *report = &response[QUARK_RESPONSE_OFF_REPORT];

  memset(out, 0, sizeof(*out));
  memcpy(out->key_id, &report[QUARK_REPORT_OFF_KEY_ID], QUARK_ATTEST_ID_SIZE);
  memcpy(out->pubkey, &response[QUARK_RESPONSE_OFF_PUBKEY],
         QUARK_ATTEST_PUBKEY_SIZE);
  out->game_pid = quark_get_le32(&report[QUARK_REPORT_OFF_PID]);
  out->flags = report[QUARK_REPORT_OFF_FLAGS];
  memcpy(out->module_version, &report[QUARK_REPORT_OFF_VERSION],
         QUARK_REPORT_VERSION_SIZE);
  out->module_version[QUARK_REPORT_VERSION_SIZE] = '\0';
  memcpy(out->boot_id, &report[QUARK_REPORT_OFF_BOOT_ID],
         QUARK_REPORT_BOOT_ID_SIZE);
  out->counter = quark_get_le64(&report[QUARK_REPORT_OFF_COUNTER]);
}

quark_verify_status quark_server_verify(
    const uint8_t challenge[QUARK_CHALLENGE_SIZE], const uint8_t *response,
    size_t response_len, const uint8_t *enrolled_pubkey,
    const struct quark_attest_prev *prev, unsigned int policy,
    struct quark_attest_report *report) {
  const uint8_t *rep = NULL;
  uint8_t key_id[SHA256_DIGEST_LENGTH];
  struct quark_attest_report parsed;
  uint16_t sig_len = 0;
  static const uint8_t zeros[3] = {0, 0, 0};

  if (report != NULL) {
    memset(report, 0, sizeof(*report));
  }
  if (challenge == NULL ||
      challenge[QUARK_CHALLENGE_OFF_VERSION] != QUARK_ATTEST_VERSION) {
    return QUARK_VERIFY_INTERNAL;
  }
  if (response == NULL || response_len != QUARK_RESPONSE_SIZE) {
    return QUARK_VERIFY_BAD_LENGTH;
  }
  rep = &response[QUARK_RESPONSE_OFF_REPORT];

  sig_len = quark_get_le16(&response[QUARK_RESPONSE_OFF_SIG_LEN]);
  if (memcmp(&rep[QUARK_REPORT_OFF_DOMAIN], QUARK_ATTEST_DOMAIN,
             sizeof(QUARK_ATTEST_DOMAIN)) != 0 ||
      memcmp(&rep[QUARK_REPORT_OFF_FLAGS + 1], zeros, sizeof(zeros)) != 0 ||
      sig_len == 0 || sig_len > QUARK_ATTEST_MAX_SIG_SIZE) {
    return QUARK_VERIFY_BAD_FORMAT;
  }

  // Constant-time compares are not needed for secrecy here (nothing is
  // secret), but cost nothing.
  if (CRYPTO_memcmp(&rep[QUARK_REPORT_OFF_SERVER_ID],
                    &challenge[QUARK_CHALLENGE_OFF_SERVER_ID],
                    QUARK_ATTEST_ID_SIZE) != 0 ||
      CRYPTO_memcmp(&rep[QUARK_REPORT_OFF_SESSION_ID],
                    &challenge[QUARK_CHALLENGE_OFF_SESSION_ID], 8) != 0 ||
      CRYPTO_memcmp(&rep[QUARK_REPORT_OFF_NONCE],
                    &challenge[QUARK_CHALLENGE_OFF_NONCE],
                    QUARK_ATTEST_NONCE_SIZE) != 0) {
    return QUARK_VERIFY_CHALLENGE_MISMATCH;
  }

  if (SHA256(&response[QUARK_RESPONSE_OFF_PUBKEY], QUARK_ATTEST_PUBKEY_SIZE,
             key_id) == NULL) {
    return QUARK_VERIFY_INTERNAL;
  }
  if (CRYPTO_memcmp(key_id, &rep[QUARK_REPORT_OFF_KEY_ID],
                    sizeof(key_id)) != 0) {
    return QUARK_VERIFY_KEY_ID_MISMATCH;
  }

  if (enrolled_pubkey != NULL &&
      CRYPTO_memcmp(enrolled_pubkey, &response[QUARK_RESPONSE_OFF_PUBKEY],
                    QUARK_ATTEST_PUBKEY_SIZE) != 0) {
    return QUARK_VERIFY_KEY_NOT_ENROLLED;
  }

  if (!signature_valid(rep, &response[QUARK_RESPONSE_OFF_PUBKEY],
                       &response[QUARK_RESPONSE_OFF_SIG], sig_len)) {
    return QUARK_VERIFY_BAD_SIGNATURE;
  }

  // From here on the report's contents are vouched for by the key.
  parse_report(response, &parsed);
  if (report != NULL) {
    *report = parsed;
  }

  if (prev != NULL &&
      memcmp(prev->boot_id, parsed.boot_id, QUARK_REPORT_BOOT_ID_SIZE) == 0 &&
      parsed.counter <= prev->counter) {
    return QUARK_VERIFY_STALE_COUNTER;
  }

  if ((parsed.flags & QUARK_ATTEST_FLAG_PID_PROTECTED) == 0U) {
    return QUARK_VERIFY_NOT_PROTECTED;
  }
  if ((parsed.flags & QUARK_ATTEST_FLAG_TESTING_BUILD) != 0U &&
      (policy & QUARK_POLICY_ALLOW_TESTING_BUILD) == 0U) {
    return QUARK_VERIFY_TESTING_BUILD;
  }
  if ((policy & QUARK_POLICY_REQUIRE_BPF_LSM) != 0U &&
      (parsed.flags & QUARK_ATTEST_FLAG_BPF_LSM) == 0U) {
    return QUARK_VERIFY_NO_BPF_LSM;
  }
  return QUARK_VERIFY_OK;
}

const char *quark_verify_status_str(quark_verify_status status) {
  switch (status) {
  case QUARK_VERIFY_OK:
    return "ok";
  case QUARK_VERIFY_BAD_LENGTH:
    return "response has the wrong length";
  case QUARK_VERIFY_BAD_FORMAT:
    return "malformed response";
  case QUARK_VERIFY_CHALLENGE_MISMATCH:
    return "response does not answer this challenge";
  case QUARK_VERIFY_KEY_ID_MISMATCH:
    return "key id does not match the public key";
  case QUARK_VERIFY_KEY_NOT_ENROLLED:
    return "signed by a key other than the enrolled one";
  case QUARK_VERIFY_BAD_SIGNATURE:
    return "invalid signature";
  case QUARK_VERIFY_STALE_COUNTER:
    return "counter did not increase (replay or cloned key)";
  case QUARK_VERIFY_NOT_PROTECTED:
    return "kernel module did not confirm protection";
  case QUARK_VERIFY_TESTING_BUILD:
    return "testing build not allowed by policy";
  case QUARK_VERIFY_NO_BPF_LSM:
    return "BPF-LSM required by policy but not active";
  case QUARK_VERIFY_INTERNAL:
    return "internal error";
  }
  return "unknown status";
}
