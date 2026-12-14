/* This file is part of the Spring engine (GPL v2 or later), see LICENSE.html */

#ifndef _QUARK_ATTESTATION_H
#define _QUARK_ATTESTATION_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

/**
 * Server-side half of the Quark Anticheat attestation challenge.
 *
 * When a match requires Quark (GAME\ModOptions\RequireQuarkAnticheat), the
 * server no longer trusts the quarkActive byte a client puts in
 * NETMSG_ATTEMPTCONNECT. It sends NETMSG_QUARK_CHALLENGE (a fresh random
 * nonce) and only lets the player in once NETMSG_QUARK_RESPONSE carries a
 * report, signed with the client machine's Quark key, that answers that exact
 * challenge and says the kernel module protects the game process right now.
 *
 * The wire format and the verifier live in the Quark SDK
 * (rts/System/QuarkAnticheat/quark_attest.h and quark_server.{h,c}); this
 * class adds what the SDK leaves to the caller: a server id, session ids, and
 * remembering which key belongs to which player name for the lifetime of this
 * server (trust on first use within one match).
 *
 * Verification needs OpenSSL 3 (libcrypto), so it is only built on Linux when
 * CMake finds it (QUARK_ATTEST_SERVER). Without it, Available() is false and
 * the server falls back to the client-reported quarkActive byte.
 */
namespace quark {

// Sizes from quark_attest.h, repeated here so network code can use them
// without pulling in the C SDK; QuarkAttestation.cpp checks they match.
static constexpr size_t ATTEST_CHALLENGE_SIZE = 73;
static constexpr size_t ATTEST_RESPONSE_SIZE = 307;

class CServerAttestation {
public:
	/** True when this build can verify responses (Linux, OpenSSL 3 found). */
	static bool Available();

	/** @param serverName any stable text that names this server; hashed into
	 *  the server id every challenge (and so every signed report) carries. */
	explicit CServerAttestation(const std::string& serverName);

	/** A fresh challenge, or an empty vector if no randomness was available
	 *  or this build has no verifier. */
	std::vector<uint8_t> NewChallenge();

	struct Result {
		bool ok = false;
		/** On failure, why; on success, what was attested (for the server log). */
		std::string detail;
	};

	/**
	 * Checks a NETMSG_QUARK_RESPONSE payload against the challenge that was
	 * sent to this player. On success remembers the player's key and counter,
	 * so a later attempt under the same name must come from the same machine
	 * and must not replay an older report.
	 *
	 * @param allowTestingBuild accept reports from a Quark testing build (lab
	 *        matches only; GAME\ModOptions\QuarkAllowTestingBuild).
	 */
	Result Verify(
		const std::string& playerName,
		const std::vector<uint8_t>& challenge,
		const uint8_t* response,
		size_t responseLen,
		bool allowTestingBuild
	);

	/** True if this player name passed Verify() earlier on this server. Used
	 *  for reconnects, which the server never answers before binding them. */
	bool IsAttested(const std::string& playerName) const;

private:
	struct EnrolledKey {
		std::array<uint8_t, 65> pubkey;
		std::array<uint8_t, 16> bootId;
		uint64_t counter = 0;
	};

	std::array<uint8_t, 32> serverId = {};
	uint64_t nextSessionId = 1;
	std::unordered_map<std::string, EnrolledKey> enrolledKeys;
};

}

#endif // _QUARK_ATTESTATION_H
