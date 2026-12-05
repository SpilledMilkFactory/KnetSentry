# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: BSD-2-Clause
add_library(knetsentry_agent_lifecycle STATIC lifecycle.cpp)
add_library(KnetSentry::AgentLifecycle ALIAS knetsentry_agent_lifecycle)
target_include_directories(knetsentry_agent_lifecycle PUBLIC "${PROJECT_SOURCE_DIR}/include")
knetsentry_apply_project_options(knetsentry_agent_lifecycle)

# M5.2: distro-provided shared systemd library; no downloaded or bundled dependencies.
find_package(PkgConfig REQUIRED)
pkg_check_modules(SYSTEMD REQUIRED IMPORTED_TARGET libsystemd)
add_library(knetsentry_agent_journal STATIC journal.cpp systemd_journal.cpp authentication.cpp)
add_library(KnetSentry::AgentJournal ALIAS knetsentry_agent_journal)
target_link_libraries(knetsentry_agent_journal PUBLIC KnetSentry::AgentLifecycle PRIVATE PkgConfig::SYSTEMD)
knetsentry_apply_project_options(knetsentry_agent_journal)

# LIVE2: dedicated Linux header filter and post-setup confinement.
add_library(knetsentry_live_packet STATIC live_packet.cpp)
add_library(KnetSentry::LivePacket ALIAS knetsentry_live_packet)
target_link_libraries(knetsentry_live_packet PUBLIC KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_live_packet)

# M5.5 delivery and LIVE6B.2 outbound owner; no deployed executable linkage.
add_library(knetsentry_agent_delivery STATIC authorized_transport.cpp delivery.cpp receipt.cpp ingestion.cpp normalization.cpp)
add_library(KnetSentry::AgentDelivery ALIAS knetsentry_agent_delivery)
target_link_libraries(knetsentry_agent_delivery PUBLIC KnetSentry::AgentJournal KnetSentry::Enrollment KnetSentry::Core KnetSentry::LivePacket)
knetsentry_apply_project_options(knetsentry_agent_delivery)

# M5.6: explicitly approved files, no network or persistent file contents.
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
add_library(knetsentry_agent_fim STATIC fim.cpp)
add_library(KnetSentry::AgentFIM ALIAS knetsentry_agent_fim)
target_link_libraries(knetsentry_agent_fim PUBLIC KnetSentry::AgentLifecycle PRIVATE OpenSSL::Crypto)
knetsentry_apply_project_options(knetsentry_agent_fim)

# M6.3: database-independent storage contract and volatile reference backend.
add_library(knetsentry_event_storage STATIC event_store.cpp)
add_library(KnetSentry::EventStorage ALIAS knetsentry_event_storage)
target_link_libraries(knetsentry_event_storage PUBLIC KnetSentry::AgentDelivery)
knetsentry_apply_project_options(knetsentry_event_storage)

# M6.4: distro SQLite, no download, amalgamation or extension loading.
find_package(SQLite3 3.37 REQUIRED)
add_library(knetsentry_sqlite_storage STATIC sqlite_event_store.cpp sqlite_receipt_sink.cpp)
add_library(KnetSentry::SqliteStorage ALIAS knetsentry_sqlite_storage)
target_link_libraries(knetsentry_sqlite_storage PUBLIC KnetSentry::EventStorage PRIVATE SQLite::SQLite3 OpenSSL::Crypto)
knetsentry_apply_project_options(knetsentry_sqlite_storage)

# M6.10: independently approved raw segments and bounded SQLite projection.
add_library(knetsentry_split_storage STATIC split_event_store.cpp direct_object_store.cpp)
add_library(KnetSentry::SplitStorage ALIAS knetsentry_split_storage)
target_link_libraries(knetsentry_split_storage PUBLIC KnetSentry::EventStorage PRIVATE SQLite::SQLite3 OpenSSL::Crypto)
knetsentry_apply_project_options(knetsentry_split_storage)

# M7.1: pure bounded rule evaluation; no manager, Qt or AI linkage.
add_library(knetsentry_detection STATIC detection_engine.cpp rule_schema.cpp authentication_patterns.cpp system_integrity.cpp scheduler.cpp alerts.cpp technique_mappings.cpp)
add_library(KnetSentry::Detection ALIAS knetsentry_detection)
target_link_libraries(knetsentry_detection PUBLIC KnetSentry::AgentJournal PRIVATE OpenSSL::Crypto)
knetsentry_apply_project_options(knetsentry_detection)

# M9.3: explicit local socket metadata; no operational agent integration yet.
add_library(knetsentry_connection_telemetry STATIC connection_telemetry.cpp)
add_library(KnetSentry::ConnectionTelemetry ALIAS knetsentry_connection_telemetry)
target_include_directories(knetsentry_connection_telemetry PUBLIC "${PROJECT_SOURCE_DIR}/include")
knetsentry_apply_project_options(knetsentry_connection_telemetry)

# M9.4 / LIVE6C: bounded IPv4 UDP ingress library; no executable activation.
add_library(knetsentry_syslog_ingestion STATIC syslog_ingestion.cpp device_ingress.cpp)
add_library(KnetSentry::SyslogIngestion ALIAS knetsentry_syslog_ingestion)
target_include_directories(knetsentry_syslog_ingestion PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(knetsentry_syslog_ingestion PUBLIC KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_syslog_ingestion)

# M9.5: unprivileged passive sensor metadata boundary; no capture broker enabled.
add_library(knetsentry_passive_sensor STATIC passive_sensor.cpp)
add_library(KnetSentry::PassiveSensor ALIAS knetsentry_passive_sensor)
target_include_directories(knetsentry_passive_sensor PUBLIC "${PROJECT_SOURCE_DIR}/include")
knetsentry_apply_project_options(knetsentry_passive_sensor)

# M9.7: bounded offline detection; no operational collector or alert integration.
add_library(knetsentry_network_activity STATIC network_activity.cpp)
add_library(KnetSentry::NetworkActivity ALIAS knetsentry_network_activity)
target_link_libraries(knetsentry_network_activity PUBLIC KnetSentry::PassiveSensor)
knetsentry_apply_project_options(knetsentry_network_activity)

# LIVE3: native typed aggregate evidence, separate from journal normalization.
find_package(Threads REQUIRED)
add_library(knetsentry_live_evidence STATIC live_evidence.cpp live_detection.cpp live_evidence_worker.cpp)
add_library(KnetSentry::LiveEvidence ALIAS knetsentry_live_evidence)
target_link_libraries(knetsentry_live_evidence PUBLIC KnetSentry::Core PRIVATE OpenSSL::Crypto Threads::Threads)
knetsentry_apply_project_options(knetsentry_live_evidence)
