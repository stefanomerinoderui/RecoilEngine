/* This file is part of the Spring engine (GPL v2 or later), see LICENSE.html */

#include "QuarkAttestation.h"

#include <cstring>

#include "System/SpringFormat.h"

#ifdef QUARK_ATTEST_SERVER
	#include "System/QuarkAnticheat/quark_server.h"

	static_assert(quark::ATTEST_CHALLENGE_SIZE == QUARK_CHALLENGE_SIZE, "challenge size out of sync with quark_attest.h");
	static_assert(quark::ATTEST_RESPONSE_SIZE == QUARK_RESPONSE_SIZE, "response size out of sync with quark_attest.h");
#endif

namespace quark {

bool CServerAttestation::Available()
{
#ifdef QUARK_ATTEST_SERVER
	return true;
#else
	return false;
#endif
}


CServerAttestation::CServerAttestation(const std::string& serverName)
{
#ifdef QUARK_ATTEST_SERVER
	// leaves serverId zeroed if hashing fails; challenges still carry a fresh
	// nonce, the id only keeps reports for one server from verifying on another
	quark_server_id_from_name(serverName.c_str(), serverId.data());
#else
	(void) serverName;
#endif
}


std::vector<uint8_t> CServerAttestation::NewChallenge()
{
#ifdef QUARK_ATTEST_SERVER
	std::vector<uint8_t> challenge(ATTEST_CHALLENGE_SIZE, 0);

	if (quark_server_new_challenge(serverId.data(), nextSessionId++, challenge.data()) != 0)
		return {};

	return challenge;
#else
	return {};
#endif
}


CServerAttestation::Result CServerAttestation::Verify(
	const std::string& playerName,
	const std::vector<uint8_t>& challenge,
	const uint8_t* response,
	size_t responseLen,
	bool allowTestingBuild
) {
#ifdef QUARK_ATTEST_SERVER
	if (challenge.size() != ATTEST_CHALLENGE_SIZE || response == nullptr)
		return {false, "internal error (no challenge on record)"};

	// trust on first use, scoped to this server: the first key that answers
	// for a name is the only key that may answer for it later in this match
	const auto it = enrolledKeys.find(playerName);
	const EnrolledKey* known = (it != enrolledKeys.end()) ? &it->second : nullptr;

	quark_attest_prev prev = {};
	if (known != nullptr) {
		std::memcpy(prev.boot_id, known->bootId.data(), known->bootId.size());
		prev.counter = known->counter;
	}

	// the engine itself refuses to run without BPF-LSM (System/Main.cpp), so
	// a report without it means the client is not running this engine as built
	unsigned int policy = QUARK_POLICY_REQUIRE_BPF_LSM;
	if (allowTestingBuild)
		policy |= QUARK_POLICY_ALLOW_TESTING_BUILD;

	quark_attest_report report = {};
	const quark_verify_status status = quark_server_verify(
		challenge.data(),
		response,
		responseLen,
		(known != nullptr) ? known->pubkey.data() : nullptr,
		(known != nullptr) ? &prev : nullptr,
		policy,
		&report
	);

	if (status != QUARK_VERIFY_OK)
		return {false, quark_verify_status_str(status)};

	EnrolledKey& entry = enrolledKeys[playerName];
	std::memcpy(entry.pubkey.data(), report.pubkey, entry.pubkey.size());
	std::memcpy(entry.bootId.data(), report.boot_id, entry.bootId.size());
	entry.counter = report.counter;

	// first 8 bytes of the key id are enough to tell machines apart in a log
	std::string keyId;
	for (size_t i = 0; i < 8; ++i)
		keyId += spring::format("%02x", report.key_id[i]);

	return {true, spring::format("key %s, module %s%s", keyId.c_str(), report.module_version, ((report.flags & QUARK_ATTEST_FLAG_TESTING_BUILD) != 0) ? " (testing build)" : "")};
#else
	(void) playerName;
	(void) challenge;
	(void) response;
	(void) responseLen;
	(void) allowTestingBuild;
	return {false, "this server was built without the Quark attestation verifier"};
#endif
}


bool CServerAttestation::IsAttested(const std::string& playerName) const
{
	return (enrolledKeys.find(playerName) != enrolledKeys.end());
}

}
