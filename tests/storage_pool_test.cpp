// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "storage.hpp"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QDir>
#include <QFileInfo>
#include <QDateTime>
#include <QUuid>
#include <cstdlib>
#include <iostream>
namespace { void check(bool value) { if (!value) std::abort(); } }
int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    QTemporaryDir temp; check(temp.isValid()); QDir root(temp.path());
    check(root.mkdir(QStringLiteral("primary")) && root.mkdir(QStringLiteral("fallback")));
    ks::Storage storage(true, 128); storage.reserve_mib = 0;
    const auto primary = root.filePath(QStringLiteral("primary")), fallback = root.filePath(QStringLiteral("fallback"));
    check(storage.add(storage.raw, primary) && storage.add(storage.raw, fallback));
    check(!storage.add(storage.raw, primary));
    check(storage.add(storage.indexed, primary) && storage.add(storage.indexed, fallback));
    check(storage.save(QStringLiteral("scope"), QByteArray("first")));
    storage.record = true; storage.start_recording(); storage.packet(QByteArray(42, 'a'), 42, 1, 1); storage.flush();
    check(storage.missed == 0);
    storage.packet(QByteArray(42, 'a'), 42, 1, 2); storage.flush(); storage.stop_recording();
    const auto primary_dirs = QDir(primary).entryList({QStringLiteral("KnetSentry-*-raw")}, QDir::Dirs | QDir::NoDotAndDotDot); check(primary_dirs.size() == 1);
    QDir primary_raw(QDir(primary).filePath(primary_dirs.front())); check(primary_raw.entryList({QStringLiteral("*.pcap")}, QDir::Files).size() == 2);
    check(root.rename(QStringLiteral("primary"), QStringLiteral("disconnected")));
    check(storage.save(QStringLiteral("scope"), QByteArray("second")));
    auto row = storage.load(QStringLiteral("scope")); check(row && row->data == "second");
    storage.start_recording(); storage.packet(QByteArray(42, 'b'), 42, 2, 1); storage.flush(); check(storage.missed == 0);
    storage.stop_recording();
    const auto subdirs = QDir(fallback).entryList({QStringLiteral("KnetSentry-*-raw")}, QDir::Dirs | QDir::NoDotAndDotDot); check(subdirs.size() == 1);
    QDir raw_dir(QDir(fallback).filePath(subdirs.front())); const auto files = raw_dir.entryList({QStringLiteral("*.pcap")}, QDir::Files); check(files.size() == 1);
    QFile file(raw_dir.filePath(files.front())); check(file.open(QIODevice::ReadOnly)); const auto data = file.readAll(); file.close(); check(data.size() == 24 + 16 + 42 && data.left(4).toHex() == "d4c3b2a1");
    check(root.rename(QStringLiteral("fallback"), QStringLiteral("also-disconnected")));
    storage.start_recording(); storage.packet(QByteArray(42, 'c'), 42, 3, 1); storage.flush(); check(storage.missed == 1); storage.stop_recording();
    check(!QFileInfo(primary).exists()); // do not recreate missing locations
    check(root.rename(QStringLiteral("disconnected"), QStringLiteral("primary")));
    check(storage.save(QStringLiteral("scope"), QByteArray("third")));
    row = storage.load(QStringLiteral("scope")); check(row && row->data == "third");
    storage.start_recording(); storage.packet(QByteArray(42, 'd'), 42, 4, 1); storage.flush(); check(storage.missed == 0); storage.stop_recording();
    // Opt-in age policy removes only complete captures, not partials or unrelated files.
    const auto retained = primary_raw.entryList({QStringLiteral("*.pcap")}, QDir::Files); check(!retained.isEmpty());
    const auto old = primary_raw.filePath(retained.front()); QFile old_file(old); check(old_file.open(QIODevice::ReadWrite)); check(old_file.setFileTime(QDateTime::currentDateTimeUtc().addDays(-3), QFileDevice::FileModificationTime)); old_file.close();
    const auto unrelated = primary_raw.filePath(QStringLiteral("unrelated.pcap")); QFile unrelated_file(unrelated); check(unrelated_file.open(QIODevice::WriteOnly)); unrelated_file.close();
    storage.raw_days = 1; storage.maintain(); check(!QFileInfo(old).exists() && QFileInfo(unrelated).exists());
    storage.reserve_mib = 2147483647; storage.start_recording(); storage.packet(QByteArray(42, 'e'), 42, 5, 1); storage.flush(); check(storage.missed == 1); storage.stop_recording();
    // QSettings round-trip is isolated from any real user's settings.
    QSettings::setDefaultFormat(QSettings::IniFormat); QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, temp.path());
    { QSettings settings(QStringLiteral("KnetSentry"), QStringLiteral("Storage")); settings.setFallbacksEnabled(false); settings.setValue(QStringLiteral("id"), QUuid::createUuid().toString(QUuid::WithoutBraces)); settings.sync(); }
    { ks::Storage persisted; check(persisted.add(persisted.raw, primary)); check(persisted.add(persisted.indexed, primary)); persisted.record = true; persisted.raw_days = 7; persisted.persist(); }
    { ks::Storage restored; check(restored.raw.size() == 1 && restored.indexed.size() == 1 && restored.record && restored.raw_days == 7 && restored.raw.front().path == QFileInfo(primary).canonicalFilePath()); }
    std::cout << "Independent storage pools, PCAP rotation, fallback, all-unavailable and reconnect: PASS\n";
}
