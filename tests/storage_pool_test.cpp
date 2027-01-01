// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage.hpp"
#include "portable_appearance.hpp"
#include "portable_config.hpp"
#include "hunt_explorer.hpp"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QDir>
#include <QFileInfo>
#include <QDateTime>
#include <QCryptographicHash>
#include <QThread>
#include <QUuid>
#include <QVariant>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <iostream>
namespace {
void check(bool value, const char* expression, int line) {
    if (!value) {
        throw std::runtime_error(std::string("storage_pool assertion at line ") +
                                 std::to_string(line) + ": " + expression);
    }
}
}
#define CHECK(expression) check((expression), #expression, __LINE__)
int main(int argc, char** argv) try {
    QCoreApplication app(argc, argv);
    QTemporaryDir temp; CHECK(temp.isValid()); QDir root(temp.path());
    CHECK(root.mkdir(QStringLiteral("provenance-fixture")));
    const auto provenance_ini=root.filePath(QStringLiteral("provenance-fixture/settings.ini"));
    {
        ks::Storage provenance(false,128,provenance_ini,true); provenance.reserve_mib=0;
        QString error; CHECK(provenance.capture_sessions(error).empty()&&error.isEmpty());
        CHECK(!QFileInfo::exists(provenance.alert_history_path()));
        CHECK(!provenance.alert_history_path(true).isEmpty());
        CHECK(QFileInfo::exists(provenance.alert_history_path()));
        CHECK(provenance.save_capture_provenance(QStringLiteral("session:fixture"),QByteArray("{\"state\":\"active\"}")));
        CHECK(provenance.save_capture_provenance(QStringLiteral("segment:fixture.pcap"),QByteArray("{\"session_id\":\"fixture\"}")));
        CHECK(provenance.save_capture_provenance(QStringLiteral("session:fixture"),QByteArray("{\"state\":\"stopped\"}")));
    }
    {
        ks::Storage provenance(false,128,provenance_ini,true); QString error;
        const auto rows=provenance.capture_sessions(error);
        CHECK(error.isEmpty()&&rows.size()==1&&rows.front().data=="{\"state\":\"stopped\"}");
        CHECK(root.rename(QStringLiteral("provenance-fixture"),QStringLiteral("provenance-offline")));
        CHECK(!provenance.save_capture_provenance(QStringLiteral("session:fixture"),QByteArray("{}")));
        CHECK(provenance.alert_history_path().isEmpty()&&provenance.alert_history_path(true).isEmpty());
        CHECK(!QFileInfo::exists(root.filePath(QStringLiteral("provenance-fixture"))));
    }
    std::cout << "Portable capture provenance persistence and unavailable root refusal: PASS\n";
    CHECK(root.mkdir(QStringLiteral("asset-fixture")));
    const auto asset_ini=root.filePath(QStringLiteral("asset-fixture/settings.ini"));
    {
        ks::Storage asset_store(false,128,asset_ini,true);asset_store.reserve_mib=0;
        const auto at=QDateTime::currentMSecsSinceEpoch();
        const ks::assets::Observation observation{"D:fixture","10.77.0.20","02:00:00:00:00:20",{},"cache-fixture",ks::assets::Kind::neighbor,0,0,0,at,at,0,0};
        CHECK(!asset_store.asset_history_requested&&!QFileInfo::exists(asset_store.asset_path()));
        CHECK(!asset_store.save_assets({observation})&&!QFileInfo::exists(asset_store.asset_path()));
        asset_store.asset_history_requested=true;CHECK(asset_store.save_assets({observation}));
        const ks::assets::Query filter{"D:fixture","10.77.0.20",0u,at,at,0,{}};
        const auto page=asset_store.asset_page(filter);CHECK(page.error.empty()&&page.rows.size()==1&&ks::assets::assess(page,filter)==ks::assets::Association::single_claim);
        CHECK(!asset_store.clear_assets());
        asset_store.persist();
    }
    {
        ks::Storage asset_store(false,128,asset_ini,true);asset_store.reserve_mib=0;
        CHECK(!asset_store.asset_history_requested);
        const auto at=QDateTime::currentMSecsSinceEpoch();const ks::assets::Query filter{{},{},{},at,at,0,{}};
        CHECK(asset_store.asset_page(filter).rows.size()==1);CHECK(asset_store.clear_assets());CHECK(asset_store.asset_page(filter).rows.empty());
        CHECK(root.rename(QStringLiteral("asset-fixture"),QStringLiteral("asset-offline")));
        CHECK(!asset_store.asset_page(filter).error.empty());
        CHECK(!QFileInfo::exists(root.filePath(QStringLiteral("asset-fixture"))));
    }
    std::cout<<"Asset history consent, persistent private store, restart default, explicit clear and offline refusal: PASS\n";
    // Physical file verification uses a synthetic completed file only.
    CHECK(root.mkdir(QStringLiteral("audit-fixture")));
    {
        ks::Storage audit_store(false,128,root.filePath(QStringLiteral("audit-fixture/settings.ini")),true);
        CHECK(audit_store.configuration_ok()&&audit_store.raw.size()==1);
        audit_store.reserve_mib=0;
        audit_store.audit_event(ks::audit::Kind::launch);
        const auto segment=QStringLiteral("capture-00000000-0000-4000-8000-000000000004.pcap");
        const auto raw_folder=audit_store.output_path(audit_store.raw.front(),true);CHECK(!raw_folder.isEmpty());
        const auto file_path=QDir(raw_folder).filePath(segment);
        QFile fixture(file_path);CHECK(fixture.open(QIODevice::WriteOnly|QIODevice::NewOnly));CHECK(fixture.write(QByteArray(128,'a'))==128);fixture.close();
        const std::atomic_bool stop{false};
        const auto hash=ks::hash_capture(file_path,true,stop);
        CHECK(hash.error.isEmpty()&&hash.value.digest==QCryptographicHash::hash(QByteArray(128,'a'),QCryptographicHash::Sha256).toHex().toStdString());
        CHECK(!ks::hash_capture(file_path+QStringLiteral(".partial"),false,stop).error.isEmpty());
        audit_store.queue_evidence(segment,true,true);
        for(int i=0;i<1000&&audit_store.evidence_busy();++i){audit_store.poll_evidence();QThread::msleep(5);}
        CHECK(!audit_store.evidence_busy());
        std::string audit_error;
        auto baselines=ks::audit::fingerprints(audit_store.audit_path().toStdString(),{},audit_error);
        CHECK(audit_error.empty()&&baselines.size()==1&&baselines[0].digest==hash.value.digest);
        CHECK(audit_store.change_protection(segment,true));
        CHECK(fixture.open(QIODevice::ReadWrite));CHECK(fixture.setFileTime(QDateTime::currentDateTimeUtc().addDays(-3),QFileDevice::FileModificationTime));fixture.close();
        audit_store.raw_days=1;audit_store.maintain();CHECK(QFileInfo::exists(file_path));
        CHECK(audit_store.change_protection(segment,false));audit_store.maintain();CHECK(!QFileInfo::exists(file_path));
        audit_store.queue_evidence(segment,false,false);audit_store.poll_evidence();
        baselines=ks::audit::fingerprints(audit_store.audit_path().toStdString(),{},audit_error);
        CHECK(audit_error.empty()&&baselines.size()==1&&baselines[0].check==ks::audit::Check::missing);
    }
    std::cout << "Asynchronous evidence fingerprint, raw retention protection and missing evidence: PASS\n";

    // Exercise real INI serialization (including empty and singleton pools),
    // legacy migration, refusal without overwrite and no identity regeneration.
    const auto config_dir=root.filePath(QStringLiteral("config-fixture"));
    CHECK(QDir().mkpath(config_dir));
    const auto config_ini=QDir(config_dir).filePath(QStringLiteral("settings.ini"));
    QString original_id;
    {
        ks::Storage first(false,128,config_ini,true);
        CHECK(first.configuration_ok() && !first.record && !first.full_packets);
        CHECK(first.raw.size()==1 && first.indexed.size()==1);
        QSettings ini(config_ini,QSettings::IniFormat);
        CHECK(ini.value(QStringLiteral("schemaVersion")).toInt()==ks::portable_config_version);
        original_id=ini.value(QStringLiteral("id")).toString();
        ini.remove(QStringLiteral("schemaVersion")); // Actual pre-v1 layout.
        ini.setValue(QStringLiteral("record"),true);
        ini.setValue(QStringLiteral("rawDays"),7);
        ini.setValue(QStringLiteral("cveSyncDays"),4);
        ini.setValue(QStringLiteral("cveSyncDaysEnabled"),true);
        ini.setValue(QStringLiteral("fixtureExtension"),QStringLiteral("preserve"));
        ini.sync();
    }
    CHECK(ks::inspect_config(config_ini).legacy);
    {
        ks::Storage migrated(false,128,config_ini,true);
        CHECK(migrated.configuration_ok() && migrated.record && migrated.raw_days==7 && !migrated.recording());
        CHECK(migrated.raw.size()==1 && migrated.indexed.size()==1);
        QSettings ini(config_ini,QSettings::IniFormat);
        CHECK(ini.value(QStringLiteral("schemaVersion")).toInt()==1);
        CHECK(ini.value(QStringLiteral("id")).toString()==original_id);
        CHECK(ini.value(QStringLiteral("fixtureExtension")).toString()==QStringLiteral("preserve"));
        CHECK(ini.value(QStringLiteral("cveSyncDaysEnabled")).toBool());
    }
    const auto bytes_of=[](const QString& path) {QFile input(path); CHECK(input.open(QIODevice::ReadOnly)); return input.readAll();};
    const auto valid_bytes=bytes_of(config_ini);
    unsigned case_number=0;
    const auto new_invalid_fixture=[&] {
        const auto dir=QDir(config_dir).filePath(QStringLiteral("invalid-%1").arg(++case_number));
        CHECK(QDir().mkpath(dir)); const auto path=QDir(dir).filePath(QStringLiteral("settings.ini"));
        CHECK(QFile::copy(config_ini,path)); return path;
    };
    const auto verify_refusal=[&](const QString& path,const QString& label) {
        try {
            const auto invalid=bytes_of(path);
            const auto first_error=ks::inspect_config(path).error;
            CHECK(!first_error.isEmpty());
            CHECK(ks::inspect_config(path).error==first_error);
            for (int attempt=0;attempt<2;++attempt) {
                ks::Storage rejected(false,128,path,true);
                CHECK(!rejected.configuration_ok() && !rejected.record && !rejected.auto_index && rejected.raw.empty() && rejected.indexed.empty());
                CHECK(rejected.intelligence_path().isEmpty() && rejected.alert_history_path(true).isEmpty());
                CHECK(!rejected.add(rejected.raw,config_dir));
                rejected.persist(); rejected.start_recording(); CHECK(!rejected.recording());
            }
            CHECK(bytes_of(path)==invalid);
            const QDir fixture(QFileInfo(path).absolutePath());
            CHECK(!QFileInfo(fixture.filePath(QStringLiteral("raw"))).exists());
            CHECK(!QFileInfo(fixture.filePath(QStringLiteral("indexed"))).exists());
            CHECK(fixture.entryList({QStringLiteral(".settings-check-*")},QDir::Files|QDir::Hidden).isEmpty());
        } catch (const std::exception& ex) {
            throw std::runtime_error("Configuration refusal case "+label.toStdString()+": "+ex.what());
        }
    };
    const auto refuse=[&](const QString& key,const QVariant& value) {
        const auto path=new_invalid_fixture();
        {QSettings ini(path,QSettings::IniFormat);ini.setValue(key,value);ini.sync();CHECK(ini.status()==QSettings::NoError);}
        verify_refusal(path,key);
    };
    refuse(QStringLiteral("schemaVersion"),2);
    refuse(QStringLiteral("schemaVersion"),QStringLiteral("one"));
    refuse(QStringLiteral("id"),QStringLiteral("not-an-id"));
    refuse(QStringLiteral("record"),QStringLiteral("perhaps"));
    refuse(QStringLiteral("fullPackets"),QStringLiteral("yes"));
    refuse(QStringLiteral("rawDays"),QStringLiteral("-1"));
    refuse(QStringLiteral("indexDays"),3651);
    refuse(QStringLiteral("reserve"),0);
    refuse(QStringLiteral("cveSyncDaysEnabled"),QStringLiteral("enabled"));
    refuse(QStringLiteral("cpeSyncDays"),0);
    refuse(QStringLiteral("uiMode"),2);
    refuse(QStringLiteral("uiMode"),QStringLiteral("simple"));
    refuse(QStringLiteral("uiMode"),-1);
    refuse(QStringLiteral("raw"),QStringLiteral("relative/path"));
    refuse(QStringLiteral("indexed"),QVariantList{QVariantMap{{QStringLiteral("portableDefault"),false}}});
    refuse(QStringLiteral("raw"),QVariantList{QVariantMap{{QStringLiteral("portableDefault"),true}},QVariantMap{{QStringLiteral("portableDefault"),true}}});
    {
        const auto missing_id=new_invalid_fixture();
        {QSettings ini(missing_id,QSettings::IniFormat);ini.remove(QStringLiteral("id"));ini.sync();}
        verify_refusal(missing_id,QStringLiteral("missing id"));
    }
    {
        const auto malformed_ini=new_invalid_fixture();
        QFile invalid(malformed_ini);CHECK(invalid.open(QIODevice::WriteOnly|QIODevice::Append));CHECK(invalid.write("\n[unterminated\n")>0);invalid.close();
        // The first Qt reader can populate the shared cache despite FormatError.
        { QSettings first_reader(malformed_ini,QSettings::IniFormat); CHECK(!first_reader.allKeys().isEmpty()); CHECK(first_reader.status()==QSettings::FormatError); }
        verify_refusal(malformed_ini,QStringLiteral("unterminated INI section after Qt pre-read"));
        // Correcting the bytes must invalidate the cached negative verdict.
        QFile restored(malformed_ini); CHECK(restored.open(QIODevice::WriteOnly|QIODevice::Truncate));
        CHECK(restored.write(valid_bytes)==valid_bytes.size()); restored.close();
        CHECK(ks::inspect_config(malformed_ini).error.isEmpty());
    }
    {
        const auto malformed_entry=new_invalid_fixture();
        QFile invalid(malformed_entry); CHECK(invalid.open(QIODevice::WriteOnly|QIODevice::Append));
        CHECK(invalid.write("\n[extension]\nmissing_equals\n")>0); invalid.close();
        { QSettings first_reader(malformed_entry,QSettings::IniFormat); CHECK(!first_reader.allKeys().isEmpty()); CHECK(first_reader.status()==QSettings::FormatError); }
        verify_refusal(malformed_entry,QStringLiteral("malformed INI entry after Qt pre-read"));
    }
    {
        const auto oversized_ini=new_invalid_fixture();
        QFile oversized(oversized_ini);CHECK(oversized.open(QIODevice::WriteOnly|QIODevice::Truncate));CHECK(oversized.resize(ks::portable_config_max_bytes+1));oversized.close();
        CHECK(!ks::inspect_config(oversized_ini).error.isEmpty());
    }
#ifdef Q_OS_UNIX
    {
        const auto redirected=QDir(config_dir).filePath(QStringLiteral("redirected.ini"));
        CHECK(QFile::link(config_ini,redirected)); CHECK(!ks::inspect_config(redirected).error.isEmpty());
    }
#endif
    // uiMode=1 (Simple) is a valid value; uiMode=0 (Advanced) is written by persist().
    {
        const auto simple_mode_ini=new_invalid_fixture();
        {QSettings ini(simple_mode_ini,QSettings::IniFormat);ini.setValue(QStringLiteral("uiMode"),1);ini.sync();CHECK(ini.status()==QSettings::NoError);}
        CHECK(ks::inspect_config(simple_mode_ini).error.isEmpty());
        ks::Storage simple_store(false,128,simple_mode_ini,true);
        CHECK(simple_store.configuration_ok()&&simple_store.ui_mode==ks::UiMode::simple);
    }
    CHECK(ks::inspect_config(config_ini).error.isEmpty() && bytes_of(config_ini)==valid_bytes);
    std::cout<<"Versioned portable configuration, legacy preservation and malformed settings refusal: PASS\n";

    // Regression: persist() must clear orphaned array entries when the array shrinks.
    // QSettings beginWriteArray with a smaller size does not remove old indexed keys.
    {
        const auto shrink_ini=root.filePath(QStringLiteral("shrink-fixture/settings.ini"));
        CHECK(QDir().mkpath(QFileInfo(shrink_ini).absolutePath()));
        {
            ks::Storage store(false,128,shrink_ini,true);
            CHECK(store.configuration_ok());
            // Add two saved searches, persist.
            ks::hunt::SavedSearch s1{"first",{}};
            ks::hunt::SavedSearch s2{"second",{}};
            store.saved_searches={s1,s2};
            store.persist();
            CHECK(store.settings_status.isEmpty());
        }
        // Verify both entries were written.
        {
            QSettings ini(shrink_ini,QSettings::IniFormat);
            CHECK(ini.value(QStringLiteral("huntSearches/size")).toInt()==2);
        }
        // Now clear all searches and persist again -- old entries must be removed.
        {
            ks::Storage store(false,128,shrink_ini,true);
            CHECK(store.configuration_ok());
            CHECK(store.saved_searches.size()==2);
            store.saved_searches.clear();
            store.persist();
            CHECK(store.settings_status.isEmpty());
        }
        // The INI must not contain orphaned indexed keys; validation must pass.
        {
            QSettings ini(shrink_ini,QSettings::IniFormat);
            CHECK(ini.value(QStringLiteral("huntSearches/size")).toInt()==0);
            CHECK(!ini.contains(QStringLiteral("huntSearches/1/name")));
            CHECK(!ini.contains(QStringLiteral("huntSearches/2/name")));
            CHECK(ks::inspect_config(shrink_ini).error.isEmpty());
        }
        // Same for annotations.
        {
            ks::Storage store(false,128,shrink_ini,true);
            CHECK(store.configuration_ok());
            ks::hunt::Annotation a1; a1.source="src"; a1.scope="sc"; a1.record="rec"; a1.text="note";
            store.hunt_annotations={a1};
            store.persist();
            CHECK(store.settings_status.isEmpty());
        }
        {
            ks::Storage store(false,128,shrink_ini,true);
            CHECK(store.configuration_ok());
            CHECK(store.hunt_annotations.size()==1);
            store.hunt_annotations.clear();
            store.persist();
            CHECK(store.settings_status.isEmpty());
        }
        {
            QSettings ini(shrink_ini,QSettings::IniFormat);
            CHECK(ini.value(QStringLiteral("huntAnnotations/size")).toInt()==0);
            CHECK(!ini.contains(QStringLiteral("huntAnnotations/1/text")));
            CHECK(ks::inspect_config(shrink_ini).error.isEmpty());
        }
    }
    std::cout<<"Array shrink cleanup: orphaned hunt search/annotation entries removed on persist: PASS\n";
    const auto alias_ini=root.filePath(QStringLiteral("alias-fixture.ini"));
    {
        ks::Storage aliases(false,128,alias_ini);
        CHECK(aliases.set_device_alias(QStringLiteral("scope-a/mac-a"),QStringLiteral("Reception workstation")));
        CHECK(!aliases.set_device_alias(QStringLiteral("scope-a/mac-a"),QStringLiteral("Bad\nlabel")));
        CHECK(!aliases.set_device_alias(QStringLiteral("scope-a/mac-a"),QStringLiteral("<b>Bad</b>")));
        CHECK(!aliases.set_device_alias(QStringLiteral("scope-a/mac-a"),QString(81,QLatin1Char('x'))));
        CHECK(aliases.device_alias(QStringLiteral("scope-a/mac-a"))==QStringLiteral("Reception workstation"));
        CHECK(aliases.device_alias(QStringLiteral("scope-a/mac-b")).isEmpty());
    }
    {
        ks::Storage aliases(false,128,alias_ini);
        CHECK(aliases.device_alias(QStringLiteral("scope-a/mac-a"))==QStringLiteral("Reception workstation"));
        CHECK(aliases.device_alias(QStringLiteral("scope-b/mac-a")).isEmpty());
        CHECK(aliases.set_device_alias(QStringLiteral("scope-a/mac-a"),QString{}));
    }
    {
        ks::Storage aliases(false,128,alias_ini);
        CHECK(aliases.device_alias(QStringLiteral("scope-a/mac-a")).isEmpty());
    }
    CHECK(root.mkdir(QStringLiteral("primary")) && root.mkdir(QStringLiteral("fallback")));
    const auto settings_file = root.filePath(QStringLiteral("fixture-storage.ini"));
    ks::Storage storage(true, 128, settings_file); storage.reserve_mib = 0;
    const auto primary = root.filePath(QStringLiteral("primary")), fallback = root.filePath(QStringLiteral("fallback"));
    CHECK(storage.add(storage.raw, primary) && storage.add(storage.raw, fallback));
    CHECK(!storage.add(storage.raw, primary));
    CHECK(storage.add(storage.indexed, primary) && storage.add(storage.indexed, fallback));
    CHECK(storage.save(QStringLiteral("scope"), QByteArray("first")));
    const ks::SoftwareRow history_first{QDateTime::currentMSecsSinceEpoch()-86400000*3LL,"fixture-a","10.77.0.2","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic evidence"};
    CHECK(storage.save_history(QStringLiteral("history-scope"),{history_first}));
    CHECK(storage.history(QStringLiteral("history-scope")).rows.size()==1);
    CHECK(storage.history(QStringLiteral("other-scope")).rows.empty());
    storage.record = true; storage.start_recording(); storage.packet(QByteArray(42, 'a'), 42, 1, 1); storage.flush();
    CHECK(storage.missed == 0);
    storage.packet(QByteArray(42, 'a'), 42, 1, 2); storage.flush(); storage.stop_recording();
    const auto primary_dirs = QDir(primary).entryList({QStringLiteral("KnetSentry-*-raw")}, QDir::Dirs | QDir::NoDotAndDotDot); CHECK(primary_dirs.size() == 1);
    QDir primary_raw(QDir(primary).filePath(primary_dirs.front())); CHECK(primary_raw.entryList({QStringLiteral("*.pcap")}, QDir::Files).size() == 2);
    CHECK(root.rename(QStringLiteral("primary"), QStringLiteral("disconnected")));
    CHECK(storage.save(QStringLiteral("scope"), QByteArray("second")));
    auto history_second=history_first;history_second.at=QDateTime::currentMSecsSinceEpoch();history_second.id="fixture-b";history_second.version="9.3p1";
    CHECK(storage.save_history(QStringLiteral("history-scope"),{history_second}));
    CHECK(storage.history(QStringLiteral("history-scope")).rows.size()==1);
    CHECK(!storage.history(QStringLiteral("history-scope")).error.empty());
    auto row = storage.load(QStringLiteral("scope")); CHECK(row && row->data == "second");
    storage.start_recording(); storage.packet(QByteArray(42, 'b'), 42, 2, 1); storage.flush(); CHECK(storage.missed == 0);
    storage.stop_recording();
    const auto subdirs = QDir(fallback).entryList({QStringLiteral("KnetSentry-*-raw")}, QDir::Dirs | QDir::NoDotAndDotDot); CHECK(subdirs.size() == 1);
    QDir raw_dir(QDir(fallback).filePath(subdirs.front())); const auto files = raw_dir.entryList({QStringLiteral("*.pcap")}, QDir::Files); CHECK(files.size() == 1);
    QFile file(raw_dir.filePath(files.front())); CHECK(file.open(QIODevice::ReadOnly)); const auto data = file.readAll(); file.close(); CHECK(data.size() == 24 + 16 + 42 && data.left(4).toHex() == "d4c3b2a1");
    CHECK(root.rename(QStringLiteral("fallback"), QStringLiteral("also-disconnected")));
    storage.start_recording(); storage.packet(QByteArray(42, 'c'), 42, 3, 1); storage.flush(); CHECK(storage.missed == 1); storage.stop_recording();
    CHECK(!storage.save_history(QStringLiteral("history-scope"),{history_second}));
    CHECK(!QFileInfo(primary).exists()); // do not recreate missing locations
    CHECK(root.rename(QStringLiteral("disconnected"), QStringLiteral("primary")));
    CHECK(storage.save(QStringLiteral("scope"), QByteArray("third")));
    CHECK(root.rename(QStringLiteral("also-disconnected"), QStringLiteral("fallback")));
    auto history_page=storage.history(QStringLiteral("history-scope"));CHECK(history_page.error.empty()&&history_page.rows.size()==2&&history_page.rows.front().version=="9.3p1");
    storage.index_days=1;storage.maintain();CHECK(storage.history(QStringLiteral("history-scope")).rows.size()==1);
    storage.index_days=0;CHECK(storage.history(QStringLiteral("history-scope")).rows.size()==1);
    CHECK(root.rename(QStringLiteral("fallback"), QStringLiteral("also-disconnected")));
    std::cout << "Software history primary, fallback, disconnection, reconnection and age retention: PASS\n";
    row = storage.load(QStringLiteral("scope")); CHECK(row && row->data == "third");
    storage.start_recording(); storage.packet(QByteArray(42, 'd'), 42, 4, 1); storage.flush(); CHECK(storage.missed == 0); storage.stop_recording();
    // Opt-in age policy removes only complete captures, not partials or unrelated files.
    const auto retained = primary_raw.entryList({QStringLiteral("*.pcap")}, QDir::Files); CHECK(!retained.isEmpty());
    const auto old = primary_raw.filePath(retained.front()); QFile old_file(old); CHECK(old_file.open(QIODevice::ReadWrite)); CHECK(old_file.setFileTime(QDateTime::currentDateTimeUtc().addDays(-3), QFileDevice::FileModificationTime)); old_file.close();
    const auto unrelated = primary_raw.filePath(QStringLiteral("unrelated.pcap")); QFile unrelated_file(unrelated); CHECK(unrelated_file.open(QIODevice::WriteOnly)); unrelated_file.close();
    storage.raw_days = 1; storage.maintain(); CHECK(!QFileInfo(old).exists() && QFileInfo(unrelated).exists());
    storage.reserve_mib = 2147483647; storage.start_recording(); storage.packet(QByteArray(42, 'e'), 42, 5, 1); storage.flush(); CHECK(storage.missed == 1); storage.stop_recording();
    // A session with recording disabled must not create a file. An explicitly
    // enabled idle session creates only a real PCAP header, not synthetic traffic.
    {
        CHECK(root.mkdir(QStringLiteral("idle-recording")));
        ks::Storage idle(true, 128, root.filePath(QStringLiteral("idle.ini")));
        idle.reserve_mib = 0;
        CHECK(idle.add(idle.raw, root.filePath(QStringLiteral("idle-recording"))));
        QDir output(idle.output_path(idle.raw.front(), true));
        idle.start_recording(); idle.stop_recording();
        CHECK(output.entryList(QDir::Files).isEmpty());
        idle.record = true;
        idle.start_recording();
        const auto partial = output.entryList({QStringLiteral("*.pcap.partial")}, QDir::Files);
        CHECK(partial.size() == 1);
        CHECK(QFileInfo(output.filePath(partial.front())).size() == 24);
        CHECK(idle.recording_summary().contains(output.filePath(partial.front())));
        CHECK(idle.written_packets == 0 && idle.missed == 0);
        idle.stop_recording();
        const auto complete = output.entryList({QStringLiteral("*.pcap")}, QDir::Files);
        CHECK(complete.size() == 1 && output.entryList({QStringLiteral("*.pcap.partial")}, QDir::Files).isEmpty());
        QFile empty_capture(output.filePath(complete.front()));
        CHECK(empty_capture.open(QIODevice::ReadOnly));
        CHECK(empty_capture.readAll().toHex() == "d4c3b2a10200040000000000000000006000000001000000");
        CHECK(idle.completed_segments == 1 && idle.written_packets == 0);
        CHECK(idle.recording_summary().contains(QStringLiteral("No packets written")));
        CHECK(idle.recording_summary().contains(empty_capture.fileName()));
        idle.start_recording(); idle.packet(QByteArray(42, 'x'), 42, 8, 1); idle.stop_recording();
        CHECK(idle.written_packets == 1 && idle.missed == 0 && idle.completed_segments == 1);
        CHECK(output.entryList({QStringLiteral("*.pcap")}, QDir::Files).size() == 2);
        idle.reserve_mib = 2147483647; idle.start_recording();
        CHECK(idle.raw_status.contains(QStringLiteral("no writable pool location")));
        CHECK(idle.completed_segments == 0 && idle.written_packets == 0);
        idle.stop_recording();
    }
    std::cout << "PCAP session start, empty header, disabled recording and storage refusal: PASS\n";
    {
        CHECK(root.mkdir(QStringLiteral("continuous-recording")));
        ks::Storage continuous(true, 1024*1024, root.filePath(QStringLiteral("continuous.ini")));
        continuous.reserve_mib = 0;
        CHECK(continuous.add(continuous.raw, root.filePath(QStringLiteral("continuous-recording"))));
        std::vector<QString> completed;
        continuous.completed_capture = [&](const QString& path) { completed.push_back(path); };
        continuous.record = true; continuous.start_recording();
        continuous.flush_monitoring(60000); CHECK(completed.empty()); // no idle churn
        continuous.packet(QByteArray(42, 'x'), 42, 1, 1);
        continuous.flush_monitoring(119999); CHECK(completed.empty());
        continuous.flush_monitoring(120000);
        CHECK(continuous.recording() && completed.size() == 1 && QFileInfo(completed.front()).size() == 82);
        continuous.flush_monitoring(180000); CHECK(completed.size() == 1);
        continuous.packet(QByteArray(42, 'y'), 42, 2, 1);
        continuous.flush_monitoring(179999); CHECK(completed.size() == 1); // no unsigned underflow
        continuous.flush_monitoring(240000);
        CHECK(completed.size() == 2 && completed[0] != completed[1] && continuous.written_packets == 2 && continuous.missed == 0);
        continuous.stop_recording(); CHECK(completed.size() == 2);
        continuous.start_recording(); continuous.packet(QByteArray(42, 'z'),42,3,1);
        continuous.flush_monitoring(60000); CHECK(completed.size() == 3 && continuous.recording());
        continuous.stop_recording();
    }
    std::cout << "Continuous capture time rotation, idle suppression, callback and session reset: PASS\n";
    // Round-trip against an explicit INI path, not global QSettings format/path
    // overrides: the organization/application constructor uses NativeFormat.
    CHECK(!QFileInfo::exists(settings_file)); // Temporary mode never persists.
    {
        ks::Storage persisted(false, 128, settings_file);
        CHECK(persisted.raw.empty());
        CHECK(persisted.indexed.empty());
        CHECK(persisted.add(persisted.raw, primary));
        CHECK(persisted.add(persisted.indexed, primary));
        persisted.workspace_layout={ks::workspace::Profile::investigation,true,false,35};
        persisted.record = true; persisted.raw_days = 7; persisted.reserve_mib=0; persisted.persist();
        CHECK(persisted.save_history(QStringLiteral("restart-scope"),{history_second}));
    }
    CHECK(QFileInfo::exists(settings_file));
    {
        QSettings settings(settings_file, QSettings::IniFormat);
        settings.setFallbacksEnabled(false);
        CHECK(settings.status() == QSettings::NoError);
        CHECK(!QUuid(settings.value(QStringLiteral("id")).toString()).isNull());
        CHECK(settings.value(QStringLiteral("raw")).toList().size() == 1);
        CHECK(settings.value(QStringLiteral("indexed")).toList().size() == 1);
    }
    {
        ks::Storage restored(false, 128, settings_file);
        CHECK(restored.raw.size() == 1);
        CHECK(restored.indexed.size() == 1);
        CHECK(restored.record);
        CHECK((restored.workspace_layout==ks::workspace::Layout{ks::workspace::Profile::investigation,true,false,35}));
        CHECK(restored.raw_days == 7);
        CHECK(restored.raw.front().path == QFileInfo(primary).canonicalFilePath());
        CHECK(restored.indexed.front().path == QFileInfo(primary).canonicalFilePath());
        CHECK(restored.raw.front().device == restored.indexed.front().device);
        const auto restored_history=restored.history(QStringLiteral("restart-scope"));
        CHECK(restored_history.error.empty()&&restored_history.rows.size()==1&&restored_history.rows.front().version=="9.3p1");
    }
    {
        QSettings malformed(settings_file,QSettings::IniFormat);
        malformed.setValue(QStringLiteral("workspaceProfile"),QStringLiteral("invalid"));
        malformed.setValue(QStringLiteral("workspaceOverview"),QStringLiteral("invalid"));
        malformed.setValue(QStringLiteral("workspaceDetails"),QStringLiteral("invalid"));
        malformed.setValue(QStringLiteral("workspaceResultShare"),1000);
        malformed.sync();
    }
    {
        ks::Storage restored(false,128,settings_file);
        CHECK(restored.configuration_ok()&&restored.workspace_layout==ks::workspace::Layout{});
        CHECK(restored.record&&restored.raw.size()==1&&restored.indexed.size()==1);
    }
    std::cout<<"Workspace presentation round trip and invalid-field fallback: PASS\n";
    // The built-in paths are portable, while an explicitly chosen fallback retains
    // its absolute path and mount identity. Moving the folder must retain the UUID.
    const auto portable = root.filePath(QStringLiteral("portable"));
    const auto portable_ini = QDir(portable).filePath(QStringLiteral("settings.ini"));
    QString old_raw_name, old_index_name;
    {
        ks::Storage local(false, 128, portable_ini, true);
        CHECK(local.settings_status.isEmpty());
        CHECK(local.settings_path() == portable_ini);
        CHECK(local.cpe_path() == QDir(portable).filePath(QStringLiteral("cpe.sqlite")));
        CHECK(local.match_path() == QDir(portable).filePath(QStringLiteral("cpe_match.sqlite")));
        CHECK(local.raw.size() == 1 && local.indexed.size() == 1);
        CHECK(local.raw.front().portable_default && local.indexed.front().portable_default);
        CHECK(local.raw.front().path == QDir(portable).filePath(QStringLiteral("raw")));
        CHECK(local.indexed.front().path == QDir(portable).filePath(QStringLiteral("indexed")));
        CHECK(local.add(local.raw, primary));
        CHECK(!local.raw.back().portable_default);
        local.reserve_mib = 0;
        local.theme = ks::Theme::dark; local.ui_scale=150; local.colorblind=true; local.record = true; local.discovery_minutes=7; local.repeat_discovery=false; local.persist();
        CHECK(local.settings_status.isEmpty());
        CHECK(local.save(QStringLiteral("portable-scope"), QByteArray("portable snapshot")));
        local.start_recording(); local.packet(QByteArray(42, 'p'), 42, 6, 1); local.stop_recording();
        CHECK(local.missed == 0);
        old_raw_name = QFileInfo(local.output_path(local.raw.front(), true)).fileName();
        old_index_name = QFileInfo(local.output_path(local.indexed.front(), false)).fileName();
        CHECK(!old_raw_name.isEmpty() && !old_index_name.isEmpty());
    }
    CHECK(root.rename(QStringLiteral("portable"), QStringLiteral("relocated")));
    const auto moved = root.filePath(QStringLiteral("relocated"));
    const auto moved_ini = QDir(moved).filePath(QStringLiteral("settings.ini"));
    {
        ks::Storage local(false, 128, moved_ini, true);
        CHECK(local.theme == ks::Theme::dark);
        CHECK(local.ui_scale==150&&local.colorblind);
        CHECK(ks::read_portable_ui_scale(moved)==150);
        CHECK(local.discovery_minutes==7&&!local.repeat_discovery);
        CHECK(local.raw.size() == 2 && local.indexed.size() == 1);
        CHECK(local.raw.front().path == QDir(moved).filePath(QStringLiteral("raw")));
        CHECK(local.indexed.front().path == QDir(moved).filePath(QStringLiteral("indexed")));
        CHECK(local.raw.back().path == QFileInfo(primary).canonicalFilePath());
        const auto raw_path = local.output_path(local.raw.front(), true);
        const auto index_path = local.output_path(local.indexed.front(), false);
        CHECK(QFileInfo(raw_path).fileName() == old_raw_name);
        CHECK(QFileInfo(index_path).fileName() == old_index_name);
        CHECK(QDir(raw_path).entryList({QStringLiteral("*.pcap")}, QDir::Files).size() == 1);
        const auto snapshot = local.load(QStringLiteral("portable-scope"));
        CHECK(snapshot && snapshot->data == "portable snapshot");
        local.theme = ks::Theme::light; local.ui_scale=125; local.colorblind=false; local.persist();
    }
    CHECK(QDir(moved).rename(QStringLiteral("raw"), QStringLiteral("raw-missing")));
    {
        ks::Storage local(false, 128, moved_ini, true);
        CHECK(local.theme == ks::Theme::light);
        CHECK(local.ui_scale==125&&!local.colorblind&&ks::read_portable_ui_scale(moved)==125);
        CHECK(local.raw.size() == 2 && local.output_path(local.raw.front(), true).isEmpty());
        CHECK(!QFileInfo(QDir(moved).filePath(QStringLiteral("raw"))).exists());
        CHECK(!local.output_path(local.raw.back(), true).isEmpty());
    }
    {
        QSettings malformed(moved_ini,QSettings::IniFormat);malformed.setValue(QStringLiteral("uiScalePercent"),999);malformed.sync();
        CHECK(ks::read_portable_ui_scale(moved)==100);
        ks::Storage local(false,128,moved_ini,true);CHECK(local.ui_scale==100);
        CHECK(ks::validated_ui_scale(100)==100&&ks::validated_ui_scale(125)==125&&ks::validated_ui_scale(150)==150&&ks::validated_ui_scale(-1)==100);
    }
    CHECK(ks::read_portable_ui_scale(root.filePath(QStringLiteral("missing-scale")))==100);
    std::cout<<"Portable accessibility preferences, startup scale validation and relocation: PASS\n";
    // A non-directory portable root must not fall back to home or temporary storage.
    const auto blocked = root.filePath(QStringLiteral("not-a-directory"));
    QFile blocker(blocked); CHECK(blocker.open(QIODevice::WriteOnly)); blocker.close();
    {
        ks::Storage local(false, 128, QDir(blocked).filePath(QStringLiteral("settings.ini")), true);
        CHECK(!local.settings_status.isEmpty());
        CHECK(local.raw.empty() && local.indexed.empty());
        local.persist(); CHECK(!local.settings_status.isEmpty());
    }
    // M10.5 hunt persistence: saved searches and annotations round-trip through the validated portable configuration.
    const auto hunt_dir=root.filePath(QStringLiteral("hunt-fixture"));
    CHECK(QDir().mkpath(hunt_dir));
    const auto hunt_ini=QDir(hunt_dir).filePath(QStringLiteral("settings.ini"));
    {
        ks::Storage hunt(false,128,hunt_ini,true);
        CHECK(hunt.configuration_ok());
        ks::explorer::Filter filter;
        filter.source=ks::events::Source::saved_packet;filter.from=1000000;filter.to=1060000;
        filter.address=*ks::parse_address("10.3.0.1");filter.vlan=20;filter.protocol=6;filter.port=443;
        filter.mac="02:00:00:00:00:01";filter.rule="net.tcp.ports";filter.scope="index-a";filter.reference="42";filter.level="Review";
        const auto fields=ks::hunt::fields_from(filter);
        CHECK(fields.has_value());
        hunt.saved_searches.push_back(ks::hunt::SavedSearch{"fanout review",*fields});
        const ks::explorer::Key event_key{1000000,ks::events::Source::saved_packet,"index-a","42"};
        hunt.hunt_annotations.push_back(ks::hunt::annotation_from(event_key,"reviewed constituent"));
        hunt.hunt_hypotheses.push_back(ks::hunt::Hypothesis{"session-only hypothesis",1000000});
        hunt.persist();
        CHECK(hunt.settings_status.isEmpty());
    }
    {
        ks::Storage reopened(false,128,hunt_ini,true);
        CHECK(reopened.configuration_ok());
        CHECK(reopened.saved_searches.size()==1u);
        CHECK(reopened.saved_searches[0].name=="fanout review");
        const auto loaded=ks::hunt::filter_from(reopened.saved_searches[0].fields);
        CHECK(loaded.has_value());
        CHECK(loaded->source==ks::events::Source::saved_packet&&loaded->from==1000000&&loaded->to==1060000);
        CHECK(loaded->address==ks::parse_address("10.3.0.1")&&loaded->vlan==20u&&loaded->protocol==6u&&loaded->port==443u);
        CHECK(loaded->mac=="02:00:00:00:00:01"&&loaded->rule=="net.tcp.ports"&&loaded->scope=="index-a"&&loaded->reference=="42"&&loaded->level=="Review");
        CHECK(reopened.hunt_annotations.size()==1u);
        CHECK(reopened.hunt_annotations[0].text=="reviewed constituent"&&reopened.hunt_annotations[0].has_time&&reopened.hunt_annotations[0].time_ms==1000000);
        CHECK(reopened.hunt_annotations[0].source=="saved_packet"&&reopened.hunt_annotations[0].scope=="index-a"&&reopened.hunt_annotations[0].record=="42");
        CHECK(reopened.hunt_hypotheses.empty()); // session-local, deliberately not persisted
    }
    // Tampered hunt keys are refused by portable configuration validation.
    const auto hunt_tamper=[&](const QString& key,const QVariant& value){
        const auto dir=QDir(hunt_dir).filePath(QStringLiteral("tamper-%1").arg(case_number++));
        CHECK(QDir().mkpath(dir));
        const auto path=QDir(dir).filePath(QStringLiteral("settings.ini"));
        CHECK(QFile::copy(hunt_ini,path));
        QSettings ini(path,QSettings::IniFormat);
        ini.setValue(key,value);ini.sync();
        CHECK(!ks::inspect_config(path).error.isEmpty());
        ks::Storage rejected(false,128,path,true);
        CHECK(!rejected.configuration_ok());
    };
    hunt_tamper(QStringLiteral("huntSearches/size"),999);
    hunt_tamper(QStringLiteral("huntSearches/1/name"),QStringLiteral("bad\nname"));
    hunt_tamper(QStringLiteral("huntSearches/1/vlan"),QStringLiteral("abc"));
    hunt_tamper(QStringLiteral("huntSearches/9/name"),QStringLiteral("orphan"));
    hunt_tamper(QStringLiteral("huntSearches/1/unknown"),QStringLiteral("x"));
    hunt_tamper(QStringLiteral("huntAnnotations/1/time"),QStringLiteral("12x"));
    hunt_tamper(QStringLiteral("huntAnnotations/1/text"),QString(600,QChar('x')));
    std::cout << "Hunt session saved searches and annotations portable persistence: PASS\n";
    std::cout << "Portable settings, default path relocation and missing-root refusal: PASS\n";
    std::cout << "Isolated storage settings round trip: PASS\n";
    std::cout << "Independent storage pools, PCAP rotation, fallback, all-unavailable and reconnect: PASS\n";
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return EXIT_FAILURE;
}
