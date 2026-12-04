# SPDX-FileCopyrightText: 2026 Chris Sutton
# SPDX-License-Identifier: BSD-2-Clause

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_executable(knetsentry_core_smoke core_smoke.cpp)
target_link_libraries(knetsentry_core_smoke PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_core_smoke)

add_test(NAME knetsentry_core_build_identity
    COMMAND knetsentry_core_smoke)
set_tests_properties(knetsentry_core_build_identity PROPERTIES LABELS "unit;smoke")

# M1.6: Qt-independent structured diagnostics, bounded JSONL formatting,
# redaction, sink failure and concurrent sequence verification. The Python
# wrapper must parse actual compiled output; zero emitted records is failure.
find_package(Threads REQUIRED)
add_executable(knetsentry_diagnostics_probe diagnostics_smoke.cpp)
target_link_libraries(knetsentry_diagnostics_probe PRIVATE
    KnetSentry::Core Threads::Threads)
knetsentry_apply_project_options(knetsentry_diagnostics_probe)
add_test(NAME knetsentry_structured_diagnostics
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/verify_m16_diagnostics.py"
        --probe "$<TARGET_FILE:knetsentry_diagnostics_probe>")
set_tests_properties(knetsentry_structured_diagnostics PROPERTIES
    LABELS "security;unit;privacy;regression" TIMEOUT 30)

# M1.7: validate actual configured test inventory; never allow zero-test PASS
# or a core-only CTest run to qualify the Qt desktop.
add_test(NAME knetsentry_configuration_contract
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/verify_m17_suites.py"
        --build-dir "${PROJECT_BINARY_DIR}")
set_tests_properties(knetsentry_configuration_contract PROPERTIES
    LABELS "configuration;security;regression" TIMEOUT 30)

# M1.7 independent first-party unit boundary and privacy regression.
add_executable(knetsentry_core_contract_m17 core_contract_m17.cpp)
target_link_libraries(knetsentry_core_contract_m17 PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_core_contract_m17)
add_test(NAME knetsentry_core_boundary_contract
    COMMAND $<TARGET_FILE:knetsentry_core_contract_m17>)
set_tests_properties(knetsentry_core_boundary_contract PROPERTIES
    LABELS "unit;security;privacy;regression" TIMEOUT 30)

# M3.1: pure network-scope preflight, no live IP communication.
add_executable(knetsentry_network_scope_test network_scope_m31.cpp)
target_link_libraries(knetsentry_network_scope_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_network_scope_test)
add_test(NAME knetsentry_network_scope_policy
    COMMAND $<TARGET_FILE:knetsentry_network_scope_test>)
set_tests_properties(knetsentry_network_scope_policy PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.2: dual-stack prefix validation on the same policy boundary.
add_executable(knetsentry_network_prefix_test network_scope_m32.cpp)
target_link_libraries(knetsentry_network_prefix_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_network_prefix_test)
add_test(NAME knetsentry_network_prefix_validation
    COMMAND $<TARGET_FILE:knetsentry_network_prefix_test>)
set_tests_properties(knetsentry_network_prefix_validation PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.3: read-only Linux topology, strict fixtures and actual kernel replies.
add_executable(knetsentry_network_topology_test network_topology_m33.cpp)
target_include_directories(knetsentry_network_topology_test PRIVATE "${PROJECT_SOURCE_DIR}/src/core")
target_link_libraries(knetsentry_network_topology_test PRIVATE KnetSentry::Core Threads::Threads)
knetsentry_apply_project_options(knetsentry_network_topology_test)
add_test(NAME knetsentry_network_topology_awareness
    COMMAND $<TARGET_FILE:knetsentry_network_topology_test>)
set_tests_properties(knetsentry_network_topology_awareness PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.4: fail-closed activation and topology-aware preflight lifecycle.
add_executable(knetsentry_network_authorization_test network_authorization_m34.cpp)
target_link_libraries(knetsentry_network_authorization_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_network_authorization_test)
add_test(NAME knetsentry_network_fail_closed_authorization
    COMMAND $<TARGET_FILE:knetsentry_network_authorization_test>)
set_tests_properties(knetsentry_network_fail_closed_authorization PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.5: unprivileged rule-generation and strict applied-policy fixtures.
add_test(NAME knetsentry_firewall_profile_contract
    COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/scripts/verify_m35_firewall.py")
set_tests_properties(knetsentry_firewall_profile_contract PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.6: mandatory offline policy fixture; privileged live fixture is explicit.
add_executable(knetsentry_network_isolation_test network_isolation_m36.cpp)
target_include_directories(knetsentry_network_isolation_test PRIVATE "${PROJECT_SOURCE_DIR}/src/core")
target_link_libraries(knetsentry_network_isolation_test PRIVATE KnetSentry::Core Threads::Threads)
knetsentry_apply_project_options(knetsentry_network_isolation_test)
add_test(NAME knetsentry_network_isolation_fixture
    COMMAND $<TARGET_FILE:knetsentry_network_isolation_test>)
set_tests_properties(knetsentry_network_isolation_fixture PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M3.7: offline adversarial policy matrix using the existing fixture binary.
add_test(NAME knetsentry_network_adversarial_boundary
    COMMAND $<TARGET_FILE:knetsentry_network_isolation_test> --adversarial)
set_tests_properties(knetsentry_network_adversarial_boundary PROPERTIES
    LABELS "unit;security;network;regression" TIMEOUT 15)

# M2.1 management process: test explicit state transitions and real POSIX
# shutdown from a separate process, including both supported stop signals.
add_executable(knetsentry_service_lifecycle_test service_lifecycle_m21.cpp)
target_link_libraries(knetsentry_service_lifecycle_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_service_lifecycle_test)
add_test(NAME knetsentry_manager_state_contract
    COMMAND $<TARGET_FILE:knetsentry_service_lifecycle_test>)
set_tests_properties(knetsentry_manager_state_contract PROPERTIES
    LABELS "unit;security;service;regression" TIMEOUT 15)

add_test(NAME knetsentry_manager_signal_lifecycle
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/check_m21_manager_runtime.py"
        --binary "$<TARGET_FILE:knetsentryd>")
set_tests_properties(knetsentry_manager_signal_lifecycle PROPERTIES
    LABELS "integration;security;service;regression" TIMEOUT 45)

# M2.2 strict versioned manager config: compiled schema tests and real process
# rejection of missing, unsafe, future-version and forbidden settings.
add_executable(knetsentry_service_configuration_test service_configuration_m22.cpp)
target_link_libraries(knetsentry_service_configuration_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_service_configuration_test)
add_test(NAME knetsentry_manager_configuration_contract
    COMMAND $<TARGET_FILE:knetsentry_service_configuration_test>)
set_tests_properties(knetsentry_manager_configuration_contract PROPERTIES
    LABELS "unit;security;service;configuration;regression" TIMEOUT 20)

add_test(NAME knetsentry_manager_configuration_runtime
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/check_m22_config_runtime.py"
        --binary "$<TARGET_FILE:knetsentryd>")
set_tests_properties(knetsentry_manager_configuration_runtime PROPERTIES
    LABELS "integration;security;service;configuration;regression" TIMEOUT 50)

# M2.3 I-01/TB-05: kernel peer credentials, deny-by-default role mapping,
# versioned framed protocol and real hostile AF_UNIX clients.
add_executable(knetsentry_service_ipc_test service_ipc_m23.cpp)
target_link_libraries(knetsentry_service_ipc_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_service_ipc_test)
add_test(NAME knetsentry_local_ipc_authorization_contract
    COMMAND $<TARGET_FILE:knetsentry_service_ipc_test>)
set_tests_properties(knetsentry_local_ipc_authorization_contract PROPERTIES
    LABELS "unit;security;ipc;service;regression" TIMEOUT 20)

add_test(NAME knetsentry_local_ipc_runtime
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/check_m23_ipc_runtime.py"
        --binary "$<TARGET_FILE:knetsentryd>")
set_tests_properties(knetsentry_local_ipc_runtime PROPERTIES
    LABELS "integration;security;ipc;service;regression" TIMEOUT 60)

# M2.4: bounded health encoding, measured resources and authorized live IPC.
add_executable(knetsentry_service_health_test service_health_m24.cpp)
target_link_libraries(knetsentry_service_health_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_service_health_test)
add_test(NAME knetsentry_service_health_contract
    COMMAND $<TARGET_FILE:knetsentry_service_health_test>)
set_tests_properties(knetsentry_service_health_contract PROPERTIES
    LABELS "unit;security;service;regression" TIMEOUT 20)
add_test(NAME knetsentry_service_health_runtime
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/check_m24_health_runtime.py"
        --binary "$<TARGET_FILE:knetsentryd>")
set_tests_properties(knetsentry_service_health_runtime PROPERTIES
    LABELS "integration;security;ipc;service;regression" TIMEOUT 60)

# M2.5: protected bounded audit sink and live fail-closed integration.
add_executable(knetsentry_service_audit_test service_audit_m25.cpp)
target_link_libraries(knetsentry_service_audit_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_service_audit_test)
add_test(NAME knetsentry_service_audit_contract
    COMMAND $<TARGET_FILE:knetsentry_service_audit_test>)
set_tests_properties(knetsentry_service_audit_contract PROPERTIES
    LABELS "unit;security;privacy;service;regression" TIMEOUT 60)
add_test(NAME knetsentry_service_audit_runtime
    COMMAND "${Python3_EXECUTABLE}"
        "${PROJECT_SOURCE_DIR}/scripts/check_m25_audit_runtime.py"
        --binary $<TARGET_FILE:knetsentryd>)
set_tests_properties(knetsentry_service_audit_runtime PROPERTIES
    LABELS "integration;security;privacy;ipc;service;regression" TIMEOUT 60)

# M2.6: native client remains independently testable without Qt.
add_executable(knetsentry_health_client_test service_health_client_m26.cpp)
target_link_libraries(knetsentry_health_client_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_health_client_test)
add_test(NAME knetsentry_health_client_contract COMMAND $<TARGET_FILE:knetsentry_health_client_test>)
set_tests_properties(knetsentry_health_client_contract PROPERTIES
    LABELS "unit;security;ipc;regression" TIMEOUT 15)
add_test(NAME knetsentry_health_client_runtime
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/scripts/check_m26_health_client.py"
        --probe $<TARGET_FILE:knetsentry_health_client_test> --manager $<TARGET_FILE:knetsentryd>)
set_tests_properties(knetsentry_health_client_runtime PROPERTIES
    LABELS "integration;security;ipc;regression" TIMEOUT 40)

# M2.7: portable policy regression; actual systemd sandbox requires a booted host.
add_test(NAME knetsentry_systemd_policy_contract
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/scripts/verify_m27_systemd.py")
set_tests_properties(knetsentry_systemd_policy_contract PROPERTIES
    LABELS "security;service;configuration;regression" TIMEOUT 15)

# M2.8: real foreground process transitions and authenticated IPC recovery.
add_test(NAME knetsentry_service_lifecycle_ipc_integration
    COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/scripts/check_m28_lifecycle_ipc.py"
        --manager $<TARGET_FILE:knetsentryd> --probe $<TARGET_FILE:knetsentry_health_client_test>)
set_tests_properties(knetsentry_service_lifecycle_ipc_integration PROPERTIES
    LABELS "integration;security;ipc;service;privacy;regression" TIMEOUT 90)

if(KNETSENTRY_BUILD_DESKTOP)
    # Qt Test is required for full desktop test qualification, not silently
    # skipped if unavailable. The core-only preset remains Qt-independent.
    find_package(Qt6 REQUIRED COMPONENTS Test)

    add_executable(knetsentry_qt_health_test qt/service_health_qtest.cpp
        ../apps/desktop/service_health_model.cpp ../apps/desktop/service_health_model.hpp)
    set_target_properties(knetsentry_qt_health_test PROPERTIES AUTOMOC ON)
    target_include_directories(knetsentry_qt_health_test PRIVATE "${PROJECT_SOURCE_DIR}/apps/desktop")
    target_link_libraries(knetsentry_qt_health_test PRIVATE KnetSentry::Service Qt6::Core Qt6::Qml Qt6::Test)
    knetsentry_apply_project_options(knetsentry_qt_health_test)
    add_test(NAME knetsentry_qt_health_model COMMAND $<TARGET_FILE:knetsentry_qt_health_test>)
    set_tests_properties(knetsentry_qt_health_model PROPERTIES
        LABELS "qt;model;security;regression" TIMEOUT 15)
    add_executable(knetsentry_qt_daemon_control_test qt/daemon_control_qtest.cpp
        ../apps/desktop/daemon_control.cpp ../apps/desktop/daemon_control.hpp
        ../apps/desktop/service_health_model.cpp ../apps/desktop/service_health_model.hpp)
    set_target_properties(knetsentry_qt_daemon_control_test PROPERTIES AUTOMOC ON)
    target_include_directories(knetsentry_qt_daemon_control_test PRIVATE "${PROJECT_SOURCE_DIR}/apps/desktop")
    target_compile_definitions(knetsentry_qt_daemon_control_test PRIVATE
        KNETSENTRY_MANAGER_EXECUTABLE="$<TARGET_FILE:knetsentryd>")
    target_link_libraries(knetsentry_qt_daemon_control_test PRIVATE KnetSentry::Service Qt6::Core Qt6::Qml Qt6::Test)
    knetsentry_apply_project_options(knetsentry_qt_daemon_control_test)
    add_dependencies(knetsentry_qt_daemon_control_test knetsentryd)
    add_test(NAME knetsentry_qt_daemon_control COMMAND $<TARGET_FILE:knetsentry_qt_daemon_control_test>)
    set_tests_properties(knetsentry_qt_daemon_control PROPERTIES
        LABELS "qt;model;security;integration;regression" TIMEOUT 35)
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_test(NAME knetsentry_gui_daemon_toolbar
            COMMAND $<TARGET_FILE:knetsentry> --self-test-daemon-controls)
        set_tests_properties(knetsentry_gui_daemon_toolbar PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
            LABELS "qt;desktop;qml;integration;security;regression" TIMEOUT 30)
    endif()

    # No new QML leak suppression: the model is always instrumented, and the
    # existing sanitized QML startup/navigation tests instantiate its bindings.
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_test(NAME knetsentry_gui_telemetry_runtime
            COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tests/telemetry_gui_m59.py" $<TARGET_FILE:knetsentry>)
        set_tests_properties(knetsentry_gui_telemetry_runtime PROPERTIES
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
            LABELS "qt;desktop;qml;integration;security;regression;privacy" TIMEOUT 30)
        add_test(NAME knetsentry_gui_health_runtime
            COMMAND "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/scripts/check_m26_gui_runtime.py"
                --desktop $<TARGET_FILE:knetsentry> --manager $<TARGET_FILE:knetsentryd>
                --admin $<TARGET_FILE:knetsentry-enrollment>)
        set_tests_properties(knetsentry_gui_health_runtime PROPERTIES
            LABELS "qt;desktop;qml;integration;ipc;regression" TIMEOUT 45)
    endif()

    add_executable(knetsentry_qt_model_test qt/section_catalog_qtest.cpp)
    set_target_properties(knetsentry_qt_model_test PROPERTIES AUTOMOC ON)
    target_include_directories(knetsentry_qt_model_test PRIVATE
        "${PROJECT_SOURCE_DIR}/apps/desktop")
    target_link_libraries(knetsentry_qt_model_test PRIVATE
        knetsentry_section_catalog Qt6::Core Qt6::Test)
    knetsentry_apply_project_options(knetsentry_qt_model_test)
    add_test(NAME knetsentry_qt_model_contract
        COMMAND $<TARGET_FILE:knetsentry_qt_model_test>)
    set_tests_properties(knetsentry_qt_model_contract PROPERTIES
        LABELS "qt;model;unit;regression;security" TIMEOUT 30)

    # QProcess-based Qt Test: verify the real GUI binary's headless CLI and
    # offscreen Kirigami initialization without any mocked application state.
    # Keep the extra QML-launching process out of sanitizer configs until its
    # third-party LSan behavior is separately qualified; the existing two
    # approved QML tests continue running with leak detection enabled.
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_executable(knetsentry_qt_application_test qt/application_qtest.cpp)
        set_target_properties(knetsentry_qt_application_test PROPERTIES AUTOMOC ON)
        target_compile_definitions(knetsentry_qt_application_test PRIVATE
            KNETSENTRY_DESKTOP_EXECUTABLE="$<TARGET_FILE:knetsentry>")
        target_link_libraries(knetsentry_qt_application_test PRIVATE
            Qt6::Core Qt6::Test)
        knetsentry_apply_project_options(knetsentry_qt_application_test)
        add_dependencies(knetsentry_qt_application_test knetsentry)
        add_test(NAME knetsentry_qt_application_lifecycle
            COMMAND $<TARGET_FILE:knetsentry_qt_application_test>)
        set_tests_properties(knetsentry_qt_application_lifecycle PROPERTIES
            LABELS "qt;desktop;qml;regression" TIMEOUT 80)
    endif()
    add_test(NAME knetsentry_desktop_version
        COMMAND $<TARGET_FILE:knetsentry> --version)
    set_tests_properties(knetsentry_desktop_version PROPERTIES LABELS "smoke;desktop")

    # A real import/instantiation test, independent of a physical display.
    # Missing Kirigami/QML runtime modules MUST fail rather than be skipped.
    add_test(NAME knetsentry_kirigami_qml_startup
        COMMAND $<TARGET_FILE:knetsentry> --self-test-qml)
    set_tests_properties(knetsentry_kirigami_qml_startup PROPERTIES
        LABELS "smoke;desktop;qml"
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        TIMEOUT 30)
    # M1.4: visit all seven pages through the actual QML router, reject an
    # invalid destination, and ensure top-level switches do not grow the stack.
    add_test(NAME knetsentry_primary_navigation
        COMMAND $<TARGET_FILE:knetsentry> --self-test-navigation)
    set_tests_properties(knetsentry_primary_navigation PROPERTIES
        LABELS "desktop;qml;navigation;regression"
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        TIMEOUT 30)
    # Verify real QML replacement no longer emits the Kirigami PageRow
    # "created graphical object was not placed" warning. This separate
    # process is only run in non-instrumented configurations: sanitized QML
    # startup/navigation are already covered by the two scoped LSan tests.
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_test(NAME knetsentry_navigation_qml_diagnostics
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/check_m14_runtime_diagnostics.py"
                --build-dir "${PROJECT_BINARY_DIR}")
        set_tests_properties(knetsentry_navigation_qml_diagnostics PROPERTIES
            LABELS "desktop;qml;navigation;regression"
            TIMEOUT 50)
    endif()
    # M1.5 visual integration executes the real Kirigami/QML module. Keep
    # this separate from LSan-scoped QML tests until its external leak budget
    # is independently qualified; the existing sanitized navigation test
    # still exercises every themed page and its lifetime.
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_test(NAME knetsentry_visual_system
            COMMAND $<TARGET_FILE:knetsentry> --self-test-visual)
        set_tests_properties(knetsentry_visual_system PROPERTIES
            LABELS "desktop;qml;visual;regression"
            ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
            TIMEOUT 30)
    endif()
    # M1.6: prove the real Qt application publishes the expected fixed-code
    # GUI lifecycle diagnostic records. The sanitizer QML startup test already
    # covers this path; do not introduce another unqualified LSan exception.
    if(NOT KNETSENTRY_ENABLE_SANITIZERS)
        add_test(NAME knetsentry_desktop_diagnostic_lifecycle
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/verify_m16_diagnostics.py"
                --desktop-binary "$<TARGET_FILE:knetsentry>")
        set_tests_properties(knetsentry_desktop_diagnostic_lifecycle PROPERTIES
            LABELS "desktop;qml;privacy;security;regression" TIMEOUT 40)
    endif()
    # The two observed third-party leak stacks are not KnetSentry leaks.
    # Scope LSan suppressions to this specific full-QML smoke test only;
    # keep detect_leaks=1 for the entire sanitizer preset. The negative
    # control below proves first-party leaks remain detectable.
    if(KNETSENTRY_ENABLE_SANITIZERS)
        set_property(TEST knetsentry_kirigami_qml_startup APPEND PROPERTY ENVIRONMENT
            "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tests/sanitizers/lsan_qml_third_party.supp:print_suppressions=1")
        set_property(TEST knetsentry_primary_navigation APPEND PROPERTY ENVIRONMENT
            "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tests/sanitizers/lsan_qml_third_party.supp:print_suppressions=1")
    endif()
endif()

# M1.2 actual build evidence: assert active compiler flags and (on Linux)
# release ELF properties, not only that options appear in CMake source.
add_test(NAME knetsentry_build_hardening
    COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify_m12_hardening.py"
            --build-dir "${PROJECT_BINARY_DIR}")
set_tests_properties(knetsentry_build_hardening PROPERTIES LABELS "security;build")

# Deliberately leak in a separate *test-only* process and require LSan to
# reject it, even with the same scoped QML third-party suppressions present.
# The fixture is never built into the GUI or manager, and only exists in
# instrumented configurations. The Python wrapper turns expected failure
# into a passing negative-control CTest without masking unexpected failures.
if(KNETSENTRY_ENABLE_SANITIZERS)
    add_executable(knetsentry_lsan_probe sanitizers/lsan_probe.cpp)
    knetsentry_apply_project_options(knetsentry_lsan_probe)
    add_test(NAME knetsentry_lsan_negative_control
        COMMAND "${Python3_EXECUTABLE}"
            "${PROJECT_SOURCE_DIR}/scripts/verify_m13_lsan.py"
            --probe "$<TARGET_FILE:knetsentry_lsan_probe>")
    set_tests_properties(knetsentry_lsan_negative_control PROPERTIES
        LABELS "security;sanitizer;regression"
        ENVIRONMENT "LSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tests/sanitizers/lsan_qml_third_party.supp:print_suppressions=1"
        TIMEOUT 30)
endif()

# M4.1: bounded agent wire codec and connection-local ordering (offline only).
add_executable(knetsentry_agent_protocol_test agent_protocol_m41.cpp)
target_link_libraries(knetsentry_agent_protocol_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_agent_protocol_test)
add_test(NAME knetsentry_agent_protocol_contract
    COMMAND $<TARGET_FILE:knetsentry_agent_protocol_test>)
set_tests_properties(knetsentry_agent_protocol_contract PROPERTIES
    LABELS "unit;security;regression" TIMEOUT 15)

# M4.2: ephemeral key-storage and explicit certificate trust regressions.
add_executable(knetsentry_identity_test identity_m42.cpp)
target_link_libraries(knetsentry_identity_test PRIVATE KnetSentry::Identity)
knetsentry_apply_project_options(knetsentry_identity_test)
add_test(NAME knetsentry_identity_contract COMMAND $<TARGET_FILE:knetsentry_identity_test>)
set_tests_properties(knetsentry_identity_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M4.3: real encrypted mutual TLS through bounded, in-memory wire endpoints.
add_executable(knetsentry_tls_test tls_m43.cpp)
target_link_libraries(knetsentry_tls_test PRIVATE KnetSentry::Tls KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_tls_test)
add_test(NAME knetsentry_tls_contract COMMAND $<TARGET_FILE:knetsentry_tls_test>)
set_tests_properties(knetsentry_tls_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M4.4: persistent approvals, genuine TLS admission, and offline admin CLI.
add_executable(knetsentry_enrollment_test enrollment_m44.cpp)
target_link_libraries(knetsentry_enrollment_test PRIVATE KnetSentry::AssetInventory KnetSentry::AgentHealth KnetSentry::AgentDelivery KnetSentry::SqliteStorage)
knetsentry_apply_project_options(knetsentry_enrollment_test)
add_test(NAME knetsentry_enrollment_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test>)
set_tests_properties(knetsentry_enrollment_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)
add_test(NAME knetsentry_enrollment_admin COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/enrollment_admin_m44.py" $<TARGET_FILE:knetsentry-enrollment>)
set_tests_properties(knetsentry_enrollment_admin PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M4.5: credential lifecycle and live TLS expiry regression.
add_test(NAME knetsentry_credential_lifecycle COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --lifecycle)
set_tests_properties(knetsentry_credential_lifecycle PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M4.6: actual encrypted heartbeat and bounded reconnect regression.
add_test(NAME knetsentry_agent_health_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --heartbeat)
set_tests_properties(knetsentry_agent_health_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M4.7 bounded read-only registry inspection, actual local manager and client.
add_executable(knetsentry_agent_roster_test agent_roster_m47.cpp)
target_link_libraries(knetsentry_agent_roster_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_agent_roster_test)
add_test(NAME knetsentry_agent_roster_contract COMMAND $<TARGET_FILE:knetsentry_agent_roster_test>)
set_tests_properties(knetsentry_agent_roster_contract PROPERTIES LABELS "unit;security;regression;ipc" TIMEOUT 15)
add_test(NAME knetsentry_agent_roster_runtime COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/agent_roster_m47.py" $<TARGET_FILE:knetsentryd>
    $<TARGET_FILE:knetsentry-enrollment> $<TARGET_FILE:knetsentry_agent_roster_test>)
set_tests_properties(knetsentry_agent_roster_runtime PROPERTIES LABELS "integration;security;regression;privacy;ipc" TIMEOUT 45)

# M4.8 composed authentication and transport regression.
add_test(NAME knetsentry_authentication_transport_regression COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --authentication-transport)
set_tests_properties(knetsentry_authentication_transport_regression PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M5.1: independent agent foundation, no deployed collectors or network.
add_executable(knetsentry_agent_lifecycle_test agent_lifecycle_m51.cpp)
target_link_libraries(knetsentry_agent_lifecycle_test PRIVATE KnetSentry::AgentLifecycle)
knetsentry_apply_project_options(knetsentry_agent_lifecycle_test)
add_test(NAME knetsentry_agent_lifecycle_contract COMMAND knetsentry_agent_lifecycle_test)
set_tests_properties(knetsentry_agent_lifecycle_contract PROPERTIES LABELS "unit;security;regression" TIMEOUT 15)
add_test(NAME knetsentry_agent_service_runtime
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/scripts/check_m51_agent_runtime.py"
        "$<TARGET_FILE:knetsentry-agent>")
set_tests_properties(knetsentry_agent_service_runtime PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 45)

# M5.2: isolated cursor/store and real empty/populated journal adapters.
add_executable(knetsentry_journal_test journal_m52.cpp)
target_link_libraries(knetsentry_journal_test PRIVATE KnetSentry::AgentJournal)
knetsentry_apply_project_options(knetsentry_journal_test)
add_test(NAME knetsentry_journal_collection_contract
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/journal_fixture_m52.py"
        $<TARGET_FILE:knetsentry_journal_test>)
set_tests_properties(knetsentry_journal_collection_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.3: classification and populated isolated native authentication sources.
add_executable(knetsentry_authentication_test authentication_m53.cpp)
target_link_libraries(knetsentry_authentication_test PRIVATE KnetSentry::AgentJournal)
knetsentry_apply_project_options(knetsentry_authentication_test)
add_test(NAME knetsentry_authentication_collection_contract
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/authentication_fixture_m53.py"
        $<TARGET_FILE:knetsentry_authentication_test>)
set_tests_properties(knetsentry_authentication_collection_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.4: native audit transport, structured metadata and unavailable source.
add_executable(knetsentry_audit_test audit_m54.cpp)
target_link_libraries(knetsentry_audit_test PRIVATE KnetSentry::AgentJournal)
knetsentry_apply_project_options(knetsentry_audit_test)
add_test(NAME knetsentry_audit_collection_contract
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/audit_fixture_m54.py"
        $<TARGET_FILE:knetsentry_audit_test>)
set_tests_properties(knetsentry_audit_collection_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.5: genuine TLS delivery and protected outbox regression, no sockets.
add_test(NAME knetsentry_telemetry_delivery_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --telemetry-delivery)
set_tests_properties(knetsentry_telemetry_delivery_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.6: actual agent, only synthetic explicitly approved filesystem paths.
add_test(NAME knetsentry_file_integrity_contract
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/fim_m56.py"
        $<TARGET_FILE:knetsentry-agent>)
set_tests_properties(knetsentry_file_integrity_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.7: actual agent policy rejection and redacted FIM output.
add_test(NAME knetsentry_privacy_policy_contract
    COMMAND "${Python3_EXECUTABLE}" -B "${PROJECT_SOURCE_DIR}/tests/privacy_m57.py"
        $<TARGET_FILE:knetsentry-agent>)
set_tests_properties(knetsentry_privacy_policy_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.8: composed policy-bound recovery and disconnected queue failures.
add_executable(knetsentry_collector_recovery_test collector_recovery_m58.cpp)
target_link_libraries(knetsentry_collector_recovery_test PRIVATE KnetSentry::AgentJournal)
knetsentry_apply_project_options(knetsentry_collector_recovery_test)
add_test(NAME knetsentry_collector_recovery_contract COMMAND $<TARGET_FILE:knetsentry_collector_recovery_test>)
set_tests_properties(knetsentry_collector_recovery_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M5.9: bounded local-only aggregate status stream and real agent producer.
add_executable(knetsentry_telemetry_status_test telemetry_status_m59.cpp)
target_link_libraries(knetsentry_telemetry_status_test PRIVATE KnetSentry::AgentLifecycle)
knetsentry_apply_project_options(knetsentry_telemetry_status_test)
add_test(NAME knetsentry_telemetry_status_contract COMMAND $<TARGET_FILE:knetsentry_telemetry_status_test>)
set_tests_properties(knetsentry_telemetry_status_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
add_test(NAME knetsentry_telemetry_status_runtime COMMAND "${Python3_EXECUTABLE}"
    "${PROJECT_SOURCE_DIR}/tests/telemetry_status_m59.py" $<TARGET_FILE:knetsentry-agent>)
set_tests_properties(knetsentry_telemetry_status_runtime PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 40)

# M6.1: bounded authenticated ingestion with genuine TLS and durable receipt sink.
add_test(NAME knetsentry_event_ingestion_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --ingestion)
set_tests_properties(knetsentry_event_ingestion_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.2: pinned OCSF-aligned typed normalization and provenance.
add_executable(knetsentry_normalization_test normalization_m62.cpp)
target_link_libraries(knetsentry_normalization_test PRIVATE KnetSentry::AgentDelivery)
knetsentry_apply_project_options(knetsentry_normalization_test)
add_test(NAME knetsentry_event_normalization_contract COMMAND $<TARGET_FILE:knetsentry_normalization_test>)
set_tests_properties(knetsentry_event_normalization_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M6.3: GUI-independent raw/index/search/retention storage contract.
add_executable(knetsentry_event_storage_test event_storage_m63.cpp)
target_link_libraries(knetsentry_event_storage_test PRIVATE KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_event_storage_test)
add_test(NAME knetsentry_event_storage_contract COMMAND $<TARGET_FILE:knetsentry_event_storage_test>)
set_tests_properties(knetsentry_event_storage_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M6.4: real SQLite restart, migration, transaction and validation regression.
find_package(SQLite3 3.37 REQUIRED)
find_package(OpenSSL 3.5 REQUIRED COMPONENTS Crypto)
add_executable(knetsentry_sqlite_storage_test sqlite_storage_m64.cpp)
target_link_libraries(knetsentry_sqlite_storage_test PRIVATE KnetSentry::SqliteStorage SQLite::SQLite3)
knetsentry_apply_project_options(knetsentry_sqlite_storage_test)
add_test(NAME knetsentry_sqlite_storage_contract COMMAND $<TARGET_FILE:knetsentry_sqlite_storage_test>)
set_tests_properties(knetsentry_sqlite_storage_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.5: original evidence cryptographic commitment and tamper rejection.
add_executable(knetsentry_evidence_integrity_test evidence_integrity_m65.cpp)
target_link_libraries(knetsentry_evidence_integrity_test PRIVATE KnetSentry::SqliteStorage SQLite::SQLite3)
knetsentry_apply_project_options(knetsentry_evidence_integrity_test)
add_test(NAME knetsentry_evidence_integrity_contract COMMAND $<TARGET_FILE:knetsentry_evidence_integrity_test>)
set_tests_properties(knetsentry_evidence_integrity_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.6: known-dataset search/filter parity, migration and integrity boundaries.
add_executable(knetsentry_event_search_test event_search_m66.cpp)
target_link_libraries(knetsentry_event_search_test PRIVATE KnetSentry::SqliteStorage SQLite::SQLite3)
knetsentry_apply_project_options(knetsentry_event_search_test)
add_test(NAME knetsentry_event_search_contract COMMAND $<TARGET_FILE:knetsentry_event_search_test>)
set_tests_properties(knetsentry_event_search_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.7: policy quotas, explicit retention, rollback and SQLite page reuse.
add_executable(knetsentry_storage_retention_test storage_retention_m67.cpp)
target_link_libraries(knetsentry_storage_retention_test PRIVATE KnetSentry::SqliteStorage SQLite::SQLite3)
knetsentry_apply_project_options(knetsentry_storage_retention_test)
add_test(NAME knetsentry_storage_retention_contract COMMAND $<TARGET_FILE:knetsentry_storage_retention_test>)
set_tests_properties(knetsentry_storage_retention_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.8: real bounded search IPC and persisted synthetic fixture.
add_executable(knetsentry_event_explorer_test event_explorer_m68.cpp)
target_link_libraries(knetsentry_event_explorer_test PRIVATE KnetSentry::Service KnetSentry::SqliteStorage Threads::Threads)
knetsentry_apply_project_options(knetsentry_event_explorer_test)
add_test(NAME knetsentry_event_explorer_contract COMMAND $<TARGET_FILE:knetsentry_event_explorer_test>)
set_tests_properties(knetsentry_event_explorer_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)
add_test(NAME knetsentry_event_explorer_runtime COMMAND "${Python3_EXECUTABLE}" -B
    "${PROJECT_SOURCE_DIR}/tests/event_explorer_runtime_m68.py" $<TARGET_FILE:knetsentryd> $<TARGET_FILE:knetsentry_event_explorer_test>)
set_tests_properties(knetsentry_event_explorer_runtime PROPERTIES LABELS "integration;ipc;security;regression;privacy" TIMEOUT 75)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_event_explorer_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/event_explorer_runtime_m68.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry_event_explorer_test> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_event_explorer_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy" TIMEOUT 75)
endif()

# M8.10: native preview policy in all desktop configurations; rendered fixture in non-sanitized lanes.
if(KNETSENTRY_BUILD_DESKTOP)
    add_executable(knetsentry_storage_preview_test storage_preview_m810.cpp ../apps/desktop/storage_preview.cpp)
    target_include_directories(knetsentry_storage_preview_test PRIVATE "${PROJECT_SOURCE_DIR}/apps/desktop" "${PROJECT_SOURCE_DIR}/include")
    knetsentry_apply_project_options(knetsentry_storage_preview_test)
    add_test(NAME knetsentry_storage_preview_contract COMMAND $<TARGET_FILE:knetsentry_storage_preview_test>)
    set_tests_properties(knetsentry_storage_preview_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 15)
endif()
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_storage_preview_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/storage_preview_m810.py" $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_storage_preview_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;security;regression;privacy" TIMEOUT 90)
endif()

# M8.9: full development-capacity evidence, bounded GUI work and render timing.
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_performance_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/gui_performance_m89.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry_event_explorer_test> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_performance_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic;QSG_RENDER_LOOP=basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy;performance" TIMEOUT 150)
endif()

# M6.9: actual SQLite recovery and authenticated test-only receipt composition.
add_executable(knetsentry_storage_recovery_test storage_recovery_m69.cpp)
target_link_libraries(knetsentry_storage_recovery_test PRIVATE KnetSentry::SqliteStorage SQLite::SQLite3)
knetsentry_apply_project_options(knetsentry_storage_recovery_test)
add_test(NAME knetsentry_storage_recovery_contract COMMAND $<TARGET_FILE:knetsentry_storage_recovery_test>)
set_tests_properties(knetsentry_storage_recovery_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)
add_test(NAME knetsentry_ingestion_recovery_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --ingestion-recovery)
set_tests_properties(knetsentry_ingestion_recovery_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M6.10: same-filesystem synthetic placement and real write failure regression.
add_executable(knetsentry_split_storage_test split_storage_m610.cpp)
target_link_libraries(knetsentry_split_storage_test PRIVATE KnetSentry::SplitStorage SQLite::SQLite3 OpenSSL::Crypto)
# Test-only deterministic capacity and linked publication faults; no production fault switch.
target_link_options(knetsentry_split_storage_test PRIVATE "LINKER:--wrap=write" "LINKER:--wrap=renameat" "LINKER:--wrap=fstatvfs" "LINKER:--wrap=openat" "LINKER:--wrap=fdopendir" "LINKER:--wrap=fstatfs" "LINKER:--wrap=fsync" "LINKER:--wrap=unlinkat")
knetsentry_apply_project_options(knetsentry_split_storage_test)
add_test(NAME knetsentry_split_storage_contract COMMAND $<TARGET_FILE:knetsentry_split_storage_test>)
# This aggregate contract now includes the full direct-object, paired, configured,
# historical catalog and receipt-trie regressions. Sanitizer instrumentation
# and synchronous filesystem operations need a separate bounded test ceiling.
# This is not a production latency budget and does not authorize retries.
set(split_storage_timeout 75)
if(KNETSENTRY_ENABLE_SANITIZERS)
    set(split_storage_timeout 150)
endif()
set_tests_properties(knetsentry_split_storage_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT ${split_storage_timeout})

# M7.1: deterministic typed rule evaluation and normalized storage composition.
add_executable(knetsentry_detection_test detection_m71.cpp)
target_link_libraries(knetsentry_detection_test PRIVATE KnetSentry::Detection KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_detection_test)
add_test(NAME knetsentry_detection_contract COMMAND $<TARGET_FILE:knetsentry_detection_test>)
set_tests_properties(knetsentry_detection_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M7.2: versioned rule validation and all-or-nothing compilation.
add_executable(knetsentry_rule_schema_test rule_schema_m72.cpp)
target_link_libraries(knetsentry_rule_schema_test PRIVATE KnetSentry::Detection KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_rule_schema_test)
add_test(NAME knetsentry_rule_schema_contract COMMAND $<TARGET_FILE:knetsentry_rule_schema_test>)
set_tests_properties(knetsentry_rule_schema_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M7.3: bounded snapshot authentication patterns and evidence linkage.
add_executable(knetsentry_authentication_patterns_test authentication_patterns_m73.cpp)
target_link_libraries(knetsentry_authentication_patterns_test PRIVATE KnetSentry::Detection KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_authentication_patterns_test)
add_test(NAME knetsentry_authentication_patterns_contract COMMAND $<TARGET_FILE:knetsentry_authentication_patterns_test>)
set_tests_properties(knetsentry_authentication_patterns_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M7.4: bounded Audit record-type detections and evidence linkage.
add_executable(knetsentry_system_integrity_test system_integrity_m74.cpp)
target_link_libraries(knetsentry_system_integrity_test PRIVATE KnetSentry::Detection KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_system_integrity_test)
add_test(NAME knetsentry_system_integrity_contract COMMAND $<TARGET_FILE:knetsentry_system_integrity_test>)
set_tests_properties(knetsentry_system_integrity_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M7.5: protected persistent scheduling state, suppression and restart replay.
add_executable(knetsentry_scheduler_test scheduler_m75.cpp)
target_link_libraries(knetsentry_scheduler_test PRIVATE KnetSentry::Detection KnetSentry::SqliteStorage)
knetsentry_apply_project_options(knetsentry_scheduler_test)
add_test(NAME knetsentry_scheduler_contract COMMAND $<TARGET_FILE:knetsentry_scheduler_test>)
set_tests_properties(knetsentry_scheduler_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M7.6: durable alert consumer and independent lifecycle ledger.
add_executable(knetsentry_alerts_test alerts_m76.cpp)
target_link_libraries(knetsentry_alerts_test PRIVATE KnetSentry::Detection KnetSentry::SqliteStorage)
knetsentry_apply_project_options(knetsentry_alerts_test)
add_test(NAME knetsentry_alerts_contract COMMAND $<TARGET_FILE:knetsentry_alerts_test>)
set_tests_properties(knetsentry_alerts_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M7.7: scoped persistent alerts, manager IPC and rendered desktop.
add_executable(knetsentry_alert_interface_test alert_interface_m77.cpp)
target_link_libraries(knetsentry_alert_interface_test PRIVATE KnetSentry::Service KnetSentry::Detection KnetSentry::SqliteStorage Threads::Threads)
knetsentry_apply_project_options(knetsentry_alert_interface_test)
add_test(NAME knetsentry_alert_interface_contract COMMAND $<TARGET_FILE:knetsentry_alert_interface_test>)
set_tests_properties(knetsentry_alert_interface_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)
add_test(NAME knetsentry_alert_interface_runtime COMMAND "${Python3_EXECUTABLE}" -B
    "${PROJECT_SOURCE_DIR}/tests/alert_interface_runtime_m77.py" $<TARGET_FILE:knetsentryd> $<TARGET_FILE:knetsentry_alert_interface_test>)
set_tests_properties(knetsentry_alert_interface_runtime PROPERTIES LABELS "integration;ipc;security;regression;privacy" TIMEOUT 120)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_alert_interface_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/alert_interface_runtime_m77.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry_alert_interface_test> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_alert_interface_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy" TIMEOUT 120)
endif()

# M7.8: independent golden fixtures and composed durable detection/alert replay.
add_executable(knetsentry_detection_recovery_test detection_recovery_m78.cpp)
target_link_libraries(knetsentry_detection_recovery_test PRIVATE KnetSentry::Detection KnetSentry::SqliteStorage)
knetsentry_apply_project_options(knetsentry_detection_recovery_test)
add_test(NAME knetsentry_detection_recovery_contract COMMAND $<TARGET_FILE:knetsentry_detection_recovery_test>)
set_tests_properties(knetsentry_detection_recovery_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 75)

# M7.9: conservative versioned technique mapping metadata.
add_executable(knetsentry_technique_mappings_test technique_mappings_m79.cpp)
target_link_libraries(knetsentry_technique_mappings_test PRIVATE KnetSentry::Detection KnetSentry::EventStorage)
knetsentry_apply_project_options(knetsentry_technique_mappings_test)
add_test(NAME knetsentry_technique_mappings_contract COMMAND $<TARGET_FILE:knetsentry_technique_mappings_test>)
set_tests_properties(knetsentry_technique_mappings_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# M8.1: bounded SOC dashboard projections and rendered read-only integration.
add_executable(knetsentry_dashboard_summary_test dashboard_summary_m81.cpp)
target_link_libraries(knetsentry_dashboard_summary_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_dashboard_summary_test)
add_test(NAME knetsentry_dashboard_summary_contract COMMAND $<TARGET_FILE:knetsentry_dashboard_summary_test>)
set_tests_properties(knetsentry_dashboard_summary_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_dashboard_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/dashboard_runtime_m81.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry_alert_interface_test> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_dashboard_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy" TIMEOUT 75)
endif()

# M8.3: native bounded workspace persistence and real desktop restart.
add_executable(knetsentry_workspace_preferences_test workspace_preferences_m83.cpp)
target_link_libraries(knetsentry_workspace_preferences_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_workspace_preferences_test)
add_test(NAME knetsentry_workspace_preferences_contract COMMAND $<TARGET_FILE:knetsentry_workspace_preferences_test>)
set_tests_properties(knetsentry_workspace_preferences_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_workspace_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/workspace_runtime_m83.py" $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_workspace_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;security;regression;privacy" TIMEOUT 100)
endif()

# M8.4: bounded investigation timeline and read-only evidence traversal.
add_executable(knetsentry_investigation_timeline_test investigation_timeline_m84.cpp)
target_link_libraries(knetsentry_investigation_timeline_test PRIVATE KnetSentry::Service)
knetsentry_apply_project_options(knetsentry_investigation_timeline_test)
add_test(NAME knetsentry_investigation_timeline_contract COMMAND $<TARGET_FILE:knetsentry_investigation_timeline_test>)
set_tests_properties(knetsentry_investigation_timeline_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_investigation_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/investigation_runtime_m84.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry_alert_interface_test> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_investigation_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy" TIMEOUT 75)
endif()

add_test(NAME knetsentry_asset_inventory_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --asset-inventory)
set_tests_properties(knetsentry_asset_inventory_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

add_test(NAME knetsentry_asset_correlation_contract COMMAND $<TARGET_FILE:knetsentry_enrollment_test> --asset-correlation)
set_tests_properties(knetsentry_asset_correlation_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M9.3: real loopback sockets; no remote traffic or privileged fixture required.
add_executable(knetsentry_connection_telemetry_test connection_telemetry_m93.cpp)
target_link_libraries(knetsentry_connection_telemetry_test PRIVATE KnetSentry::ConnectionTelemetry)
knetsentry_apply_project_options(knetsentry_connection_telemetry_test)
add_test(NAME knetsentry_connection_telemetry_contract COMMAND $<TARGET_FILE:knetsentry_connection_telemetry_test>)
set_tests_properties(knetsentry_connection_telemetry_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M9.4: actual local-only UDP datagrams and bounded source trust qualification.
add_executable(knetsentry_syslog_ingestion_test syslog_ingestion_m94.cpp)
target_link_libraries(knetsentry_syslog_ingestion_test PRIVATE KnetSentry::SyslogIngestion)
knetsentry_apply_project_options(knetsentry_syslog_ingestion_test)
add_test(NAME knetsentry_syslog_ingestion_contract COMMAND $<TARGET_FILE:knetsentry_syslog_ingestion_test>)
set_tests_properties(knetsentry_syslog_ingestion_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

add_executable(knetsentry_passive_sensor_test passive_sensor_m95.cpp)
target_link_libraries(knetsentry_passive_sensor_test PRIVATE KnetSentry::PassiveSensor)
knetsentry_apply_project_options(knetsentry_passive_sensor_test)
add_test(NAME knetsentry_passive_sensor_contract COMMAND $<TARGET_FILE:knetsentry_passive_sensor_test>)
set_tests_properties(knetsentry_passive_sensor_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# M9.6: rendered relationships with a disposable, pin-free registry view.
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_relationships_runtime COMMAND "${Python3_EXECUTABLE}" -B
        "${PROJECT_SOURCE_DIR}/tests/relationships_runtime_m96.py" $<TARGET_FILE:knetsentryd>
        $<TARGET_FILE:knetsentry-enrollment> $<TARGET_FILE:knetsentry>)
    set_tests_properties(knetsentry_gui_relationships_runtime PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;qml;integration;ipc;security;regression;privacy" TIMEOUT 75)
endif()

# M9.7: deterministic native metadata rules, no network or GUI dependencies.
add_executable(knetsentry_network_activity_test network_activity_m97.cpp)
target_link_libraries(knetsentry_network_activity_test PRIVATE KnetSentry::NetworkActivity)
knetsentry_apply_project_options(knetsentry_network_activity_test)
add_test(NAME knetsentry_network_activity_contract COMMAND $<TARGET_FILE:knetsentry_network_activity_test>)
set_tests_properties(knetsentry_network_activity_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 30)

# M9.8: composed network observation and attribution boundary regressions.
add_executable(knetsentry_network_intelligence_test network_intelligence_m98.cpp)
target_link_libraries(knetsentry_network_intelligence_test PRIVATE KnetSentry::AssetInventory
    KnetSentry::ConnectionTelemetry KnetSentry::SyslogIngestion KnetSentry::NetworkActivity)
knetsentry_apply_project_options(knetsentry_network_intelligence_test)
add_test(NAME knetsentry_network_intelligence_contract COMMAND $<TARGET_FILE:knetsentry_network_intelligence_test>)
set_tests_properties(knetsentry_network_intelligence_contract PROPERTIES LABELS "integration;security;regression;privacy" TIMEOUT 30)

# LIVE1: local-only kernel metadata parsers; no host traffic required.
add_executable(knetsentry_live_lan_test live_lan_contract.cpp)
target_link_libraries(knetsentry_live_lan_test PRIVATE KnetSentry::Core)
knetsentry_apply_project_options(knetsentry_live_lan_test)
add_test(NAME knetsentry_live_lan_contract COMMAND $<TARGET_FILE:knetsentry_live_lan_test>)
set_tests_properties(knetsentry_live_lan_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
if(KNETSENTRY_BUILD_DESKTOP AND NOT KNETSENTRY_ENABLE_SANITIZERS)
    add_test(NAME knetsentry_gui_live_lifecycle COMMAND $<TARGET_FILE:knetsentry> --self-test-live-lifecycle)
    set_tests_properties(knetsentry_gui_live_lifecycle PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;QT_QUICK_CONTROLS_STYLE=Basic"
        LABELS "qt;desktop;integration;security;regression" TIMEOUT 20)
endif()

add_executable(knetsentry_live_packet_test live_packet_contract.cpp)
target_link_libraries(knetsentry_live_packet_test PRIVATE KnetSentry::LivePacket)
knetsentry_apply_project_options(knetsentry_live_packet_test)
add_test(NAME knetsentry_live_packet_contract COMMAND $<TARGET_FILE:knetsentry_live_packet_test>)
set_tests_properties(knetsentry_live_packet_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

add_executable(knetsentry_live_evidence_test live_evidence_contract.cpp)
target_link_libraries(knetsentry_live_evidence_test PRIVATE KnetSentry::LiveEvidence)
knetsentry_apply_project_options(knetsentry_live_evidence_test)
add_test(NAME knetsentry_live_evidence_contract COMMAND $<TARGET_FILE:knetsentry_live_evidence_test>)
set_tests_properties(knetsentry_live_evidence_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)

# LIVE4: deterministic bounded current-session review findings.
add_executable(knetsentry_live_detection_test live_detection_contract.cpp)
target_link_libraries(knetsentry_live_detection_test PRIVATE KnetSentry::LiveEvidence)
knetsentry_apply_project_options(knetsentry_live_detection_test)
add_test(NAME knetsentry_live_detection_contract COMMAND $<TARGET_FILE:knetsentry_live_detection_test>)
set_tests_properties(knetsentry_live_detection_contract PROPERTIES LABELS "unit;security;regression;privacy" TIMEOUT 20)
