// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "discovery.hpp"
#include <QMainWindow>
#include <QDateTime>
#include <QGraphicsView>
#include <QGraphicsItem>
#include <QComboBox>
#include <QCheckBox>
#include <QLabel>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <map>
#include <optional>

namespace ks {
class MapView final : public QGraphicsView {
public:
    explicit MapView(QGraphicsScene* scene, QWidget* parent = nullptr);
protected:
    void wheelEvent(QWheelEvent* event) override;
};
struct Device {
    bool local{}, responded{}, cached{};
    QString mac;
    QDateTime last_response;
    std::map<quint16, Outcome> ports;
};
class DeviceNode final : public QGraphicsItem {
public:
    explicit DeviceNode(Ip address);
    QRectF boundingRect() const override;
    void paint(QPainter* painter, const QStyleOptionGraphicsItem*, QWidget*) override;
    void update_device(const Device& device);
    Ip address() const { return address_; }
private:
    Ip address_;
    QString state_;
    bool confirmed_{};
};
class Window final : public QMainWindow {
public:
    Window();
    ~Window() override;
    bool empty_on_start() const;
private:
    void reload_lans();
    void approve();
    void start_scan();
    void cancel();
    void reset_map();
    Device& ensure(Ip address);
    void update_device(Ip address);
    void select(Ip address);
    void update_inspector();
    void update_summary();
    Scanner scanner_;
    QTimer repeat_;
    std::vector<Lan> lans_;
    std::optional<Lan> approved_;
    std::map<Ip, Device> devices_;
    std::map<Ip, DeviceNode*> nodes_;
    QComboBox* interfaces_{};
    QPushButton *scan_{}, *stop_{};
    QCheckBox* auto_scan_{};
    QLabel *status_{}, *summary_{}, *scope_label_{};
    QProgressBar* progress_{};
    QGraphicsScene* scene_{};
    MapView* view_{};
    QListWidget* list_{};
    QPlainTextEdit* inspector_{};
    std::optional<Ip> selected_;
    bool changing_selection_{};
};
}
