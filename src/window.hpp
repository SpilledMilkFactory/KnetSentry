// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "status_message.hpp"
#include "soc_dashboard.hpp"
#include "discovery.hpp"
#include "identity_network.hpp"
#include "capture.hpp"
#include <QJsonObject>
#include "storage.hpp"
#include "dhcp.hpp"
#include <QGraphicsLineItem>
#include <QMainWindow>
#include <QMenu>
#include <QDateTime>
#include <QJsonArray>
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
#include <tuple>

namespace ks {
class TrafficPage;
class AlertsPage;
class PlaybooksPage;
class ReportsPage;
class EventsPage;
class CvePage;
class NoticeCenter;
class MapView final : public QGraphicsView {
public:
    explicit MapView(QGraphicsScene* scene, QWidget* parent = nullptr);
    std::function<void()> reset_layout;
    std::function<void(QMenu&, Ip)> populate_device_menu;
    void reset_camera();
protected:
    void wheelEvent(QWheelEvent* event) override;
    void contextMenuEvent(QContextMenuEvent* event) override;
};
struct Device {
    bool local{}, gateway{}, responded{}, cached{}, ever_tcp{}, passive{}, passive_source{}, historical{};
    RefreshMark mark{RefreshMark::normal};
    QString mac, hostname, manufacturer, hostname_source, alias, dhcp_name;
    std::map<quint16,ServiceObservation> services;
    QDateTime services_at;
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
    std::function<void()> moved;
protected:
    QVariant itemChange(GraphicsItemChange change, const QVariant& value) override;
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
    explicit Window(bool temporary = false);
    ~Window() override;
    bool empty_on_start() const;
    QString configuration_error() const { return storage_.configuration_ok()?QString{}:storage_.settings_status; }
    bool simple_mode() const { return storage_.ui_mode==UiMode::simple; }
protected:
    void changeEvent(QEvent* event) override;
    void closeEvent(QCloseEvent* event) override;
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
    void cancel(bool stop_traffic = true);
    static std::optional<QString> additional_monitor_scope_dialog(QWidget* parent);
    QString capture_queue_status() const;
    void start_capture();
    void stop_capture(const QString& reason,StatusTone tone=StatusTone::notice);
    void poll_capture();
    void checkpoint_capture(const QString& state, const QString& reason = {});
    void save_capture_segment(const QString& path);
    QString capture_provenance_status() const;
    void set_capture_status(StatusTone tone, const QString& text, bool detailed = true);
    void render_traffic(const Traffic& traffic, std::uint64_t now);
    void clear_links();
    void update_links();
    void reset_map();
    Device& ensure(Ip address);
    void sync_device(Ip address, bool mark_dirty = true);
    void update_device(Ip address);
    void select(Ip address);
    void update_inspector();
    QString inspect_services(Ip address);
    void device_menu(QMenu& menu, Ip address);
    void edit_alias(Ip address, const QString& key);
    void import_dhcp();
    void clear_dhcp();
    void refresh_dhcp();
    void show_dhcp();
    bool apply_dhcp(std::string_view bytes);
    void observe_asset(Ip address,assets::Kind kind,const QString& mac={});
    void flush_assets();
    void checkpoint_assets();
    std::vector<assets::Observation> asset_pending_;
    std::set<std::tuple<Ip,assets::Kind,std::string>> asset_seen_;
    QString asset_sweep_,asset_capture_scope_;
    std::int64_t asset_capture_start_{};
    bool asset_discovery_{},asset_capture_{};
    QLabel* asset_status_{};
    dhcp::Snapshot dhcp_;
    std::optional<Lan> dhcp_lan_;
    QDateTime dhcp_at_;
    QTimer dhcp_tick_;
    QLabel* dhcp_status_{};
    QPushButton *dhcp_import_{}, *dhcp_view_{}, *dhcp_clear_{};
    QString alias_key_for(const Device& device) const;
    void update_summary();
    void save_inventory();
    void restore_inventory();
    void update_dashboard();
    void update_mode_button();
    void update_simple_dashboard(const dashboard::Snapshot& s);
    QPushButton* mode_button_{};
    QWidget* simple_dashboard_{};
    QLabel* simple_now_{};
    QLabel* simple_devices_status_{};
    QLabel* simple_problems_status_{};
    QLabel* simple_investigate_status_{};
    QLabel* simple_storage_status_{};
    void refresh_soc(bool force=false);
    void show_soc_wallboard();
    dashboard::Panel* soc_panel_{};
    QPointer<QDialog> soc_wallboard_;
    QPointer<dashboard::Panel> soc_wall_panel_;
    NoticeCenter* notice_center_{};
    QTimer soc_tick_;
    QElapsedTimer soc_sample_clock_,soc_store_clock_;
    dashboard::Series soc_series_;
    dashboard::Stored soc_stored_;
    QString soc_volume_health_;
    bool soc_volume_warning_{};
    std::future<dashboard::Stored> soc_job_;
    using SocKey=std::tuple<QString,QString,QString,int>;
    SocKey soc_key_,soc_job_key_;

    void apply_theme();
    void refresh_map_palette();
    QString system_style_;
    QComboBox* theme_selector_{};
    Storage storage_;
    TrafficPage* traffic_page_{};
    AlertsPage* alerts_page_{};
    PlaybooksPage* playbooks_page_{};
    ReportsPage* reports_page_{};
    EventsPage* events_page_{};
    void update_alert_scope();
    QTimer save_tick_, audit_tick_;
    QLabel* dashboard_audit_{};
    bool recording_fault_reported_{};
    bool dirty_{}, restoring_{};
    QJsonArray last_traffic_;
    QLabel *dashboard_summary_{}, *dashboard_capture_{}, *dashboard_storage_{}, *dashboard_discovery_{};
    Scanner scanner_;
    CaptureWorker capture_;
    QTimer capture_tick_;
    std::map<Link, QGraphicsLineItem*> links_;
    std::uint64_t last_render_ms_{};
    QTimer repeat_;
    std::vector<Lan> lans_;
    std::optional<Lan> approved_, displayed_lan_;
    Manufacturers manufacturers_;
    std::set<Ip> before_sweep_, requested_names_;
    std::deque<Ip> name_queue_;
    std::map<Ip, int> name_lookups_;
    std::map<Ip, LocalNameProbe*> name_probes_;
    std::uint64_t name_epoch_{};
    bool completed_sweep_{}, approved_names_{};
    std::map<Ip, Device> devices_;
    std::map<Ip, DeviceNode*> nodes_;
    std::map<Ip, QListWidgetItem*> rows_;
    QComboBox *interfaces_{}, *map_layout_{};
    QPushButton *scan_{}, *stop_{}, *capture_start_{}, *capture_stop_{};
    QCheckBox *auto_scan_{}, *resolve_names_{}, *promiscuous_{};
    QLabel *status_{}, *summary_{}, *scope_label_{}, *vendor_status_{}, *gateway_status_{}, *capture_status_{};
    QLabel* capture_idle_status_{};
    QString capture_status_text_, capture_source_text_;
    QString capture_session_id_;
    QJsonObject capture_session_metadata_;
    quint64 capture_checkpoint_ms_{};
    bool capture_provenance_gap_{};
    QProgressBar* progress_{};
    QGraphicsScene* scene_{};
    MapView* view_{};
    QListWidget* list_{};
    QPlainTextEdit* inspector_{};
    std::function<void(const QString&)> open_cve_;
    std::function<void(Ip)> open_saved_traffic_;
    std::optional<Ip> selected_;
    bool changing_selection_{};
};
}
