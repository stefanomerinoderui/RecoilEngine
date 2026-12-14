
make_global_var(sources_engine_NetServer
		"${CMAKE_CURRENT_SOURCE_DIR}/AutohostInterface.cpp"
		"${CMAKE_CURRENT_SOURCE_DIR}/GameServer.cpp"
		"${CMAKE_CURRENT_SOURCE_DIR}/GameParticipant.cpp"
		"${CMAKE_CURRENT_SOURCE_DIR}/Protocol/BaseNetProtocol.cpp"
		"${CMAKE_CURRENT_SOURCE_DIR}/QuarkAttestation.cpp"
	)
if    (QUARK_ATTEST_SERVER_ENABLED)
	make_global_var(sources_engine_NetServer
			${sources_engine_NetServer}
			"${CMAKE_CURRENT_SOURCE_DIR}/../System/QuarkAnticheat/quark_server.c"
		)
endif ()
set(sources_engine_NetClient
		"${CMAKE_CURRENT_SOURCE_DIR}/Protocol/NetProtocol.cpp"
		"${CMAKE_CURRENT_SOURCE_DIR}/NetCommands.cpp"
	)

make_global_var(sources_engine_Net
		${sources_engine_NetServer}
		${sources_engine_NetClient}
	)

