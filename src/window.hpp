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
#include <deque>

namespace ks {
class MapView final : public QGraphicsView {
public:
    explicit MapView(QGraphicsScene* scene, QWidget* parent = nullptr);
    std::function<void()> reset_layout;
    void reset_camera();
protected:
    void wheelEvent(QWheelEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
};
struct Device {
    bool local{}, gateway{}, responded{}, cached{}, ever_tcp{};
    RefreshMark mark{RefreshMark::normal};
    QString mac, hostname, manufacturer;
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
    QString state_, hostname_, manufacturer_, mac_;
    DeviceKind kind_{DeviceKind::unknown};
    unsigned open_ports_{};
    RefreshMark mark_{RefreshMark::normal};
    bool confirmed_{};
};
class Window final : public QMainWindow {
public:
    Window();
    ~Window() override;
    bool empty_on_start() const;
private:
    friend struct WindowTest;
    void reload_lans();
    void begin_refresh();
    void complete_refresh();
    void layout_map(bool reset_camera);
    void refresh_gateway();
    void set_mac(Ip address, const QString& mac);
    void load_manufacturers(const QString& path);
    void queue_hostname(Ip address);
    void pump_hostnames();
    void stop_hostnames();
    void approve();
    void start_scan();
    void cancel();
    void reset_map();
    Device& ensure(Ip address);
    void sync_device(Ip address);
    void update_device(Ip address);
    void select(Ip address);
    void update_inspector();
    void update_summary();
    Scanner scanner_;
    QTimer repeat_;
    std::vector<Lan> lans_;
    std::optional<Lan> approved_, displayed_lan_;
    Manufacturers manufacturers_;
    std::set<Ip> before_sweep_, requested_names_;
    std::deque<Ip> name_queue_;
    std::map<Ip, int> name_lookups_;
    std::uint64_t name_epoch_{};
    bool completed_sweep_{}, approved_names_{};
    std::map<Ip, Device> devices_;
    std::map<Ip, DeviceNode*> nodes_;
    std::map<Ip, QListWidgetItem*> rows_;
    QComboBox *interfaces_{}, *map_layout_{};
    QPushButton *scan_{}, *stop_{};
    QCheckBox *auto_scan_{}, *resolve_names_{};
    QLabel *status_{}, *summary_{}, *scope_label_{}, *vendor_status_{}, *gateway_status_{};
    QProgressBar* progress_{};
    QGraphicsScene* scene_{};
    MapView* view_{};
    QListWidget* list_{};
    QPlainTextEdit* inspector_{};
    std::optional<Ip> selected_;
    bool changing_selection_{};
};
}
