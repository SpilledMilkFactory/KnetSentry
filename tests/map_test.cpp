// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include <QApplication>
#include <QVariant>
#include <QImage>
#include <QPainter>
#include <QPalette>
#include <QStyle>
#include <QTabWidget>
#include <QGraphicsScene>
#include <cstdint>
#include <cstdlib>
#include <iostream>

namespace ks {
struct WindowTest {
    static void check(bool value) { if (!value) std::abort(); }
    static void run() {
        const auto system_base = QApplication::palette().color(QPalette::Base);
        Window w(true);
        auto* tabs = qobject_cast<QTabWidget*>(w.centralWidget());
        check(tabs && tabs->count() == 3 && tabs->tabText(0) == QStringLiteral("Dashboard") && tabs->tabText(1) == QStringLiteral("Network") && tabs->tabText(2) == QStringLiteral("Settings"));
        tabs->setCurrentIndex(1);
        const auto a = *parse_ipv4("192.168.1.2");
        const auto b = *parse_ipv4("192.168.1.10");
        const auto c = *parse_ipv4("192.168.1.100");
        w.begin_refresh();
        for (auto address : {c, a, b}) {
            auto& d = w.ensure(address); d.responded = d.ever_tcp = true; w.update_device(address);
        }
        w.complete_refresh();
        check(w.list_->item(0)->data(Qt::UserRole).toUInt() == a);
        check(w.list_->item(1)->data(Qt::UserRole).toUInt() == b);
        check(w.list_->item(2)->data(Qt::UserRole).toUInt() == c);
        check(w.nodes_.at(a)->pos().x() < w.nodes_.at(b)->pos().x());
        check(w.nodes_.at(b)->pos().x() < w.nodes_.at(c)->pos().x());
        check(w.devices_.at(a).mark == RefreshMark::normal);
        w.select(b);
        w.nodes_.at(a)->setPos(900, 300); w.view_->scale(1.5, 1.5);
        w.view_->reset_layout();
        check(w.nodes_.at(a)->pos() == QPointF(14, 14));
        check(w.view_->transform().isIdentity());
        check(w.selected_ == b);
        const auto d = *parse_ipv4("192.168.1.3");
        w.begin_refresh();
        check(w.devices_.at(b).mark == RefreshMark::normal); // no premature missing result
        w.ensure(a).responded = true;
        w.ensure(c).cached = true; // stale cache does not confirm a previously responsive device
        w.ensure(d).responded = true;
        check(w.devices_.at(d).mark == RefreshMark::added);
        w.complete_refresh();
        check(w.devices_.at(d).mark == RefreshMark::added);
        check(w.devices_.at(b).mark == RefreshMark::missing);
        check(w.devices_.at(c).mark == RefreshMark::missing);
        check(w.list_->item(1)->data(Qt::UserRole).toUInt() == d);
        check(w.list_->item(2)->data(Qt::UserRole).toUInt() == b);
        check(w.selected_ == b);
        w.begin_refresh();
        w.ensure(b).responded = true;
        w.complete_refresh();
        check(w.devices_.at(b).mark == RefreshMark::normal);
        // A configured gateway is route evidence, not a TCP response.
        w.devices_.at(b).gateway = true;
        w.devices_.at(a).hostname = QStringLiteral("Office-Printer.local");
        w.devices_.at(a).ports[std::uint16_t{631}] = Outcome::open;
        w.update_device(a); w.update_device(b);
        check(w.nodes_.at(a)->toolTip().contains(QStringLiteral("Printer hint")));
        check(w.nodes_.at(b)->toolTip().contains(QStringLiteral("Default gateway")));
        w.map_layout_->setCurrentIndex(1);
        check(w.nodes_.at(b)->pos().y() < w.nodes_.at(a)->pos().y());
        check(w.nodes_.at(a)->pos().x() < w.nodes_.at(d)->pos().x());
        check(w.list_->item(0)->data(Qt::UserRole).toUInt() == a);
        w.select(b);
        check(w.inspector_->toPlainText().contains(QStringLiteral("not proof of physical topology")));
        w.view_->scale(1.5, 1.5); w.nodes_.at(b)->setPos(500, 500);
        w.view_->reset_layout();
        check(w.nodes_.at(b)->pos().y() == 14 && w.view_->transform().isIdentity());
        check(w.selected_ == b);
        w.map_layout_->setCurrentIndex(0);
        check(w.nodes_.at(a)->pos() == QPointF(14, 14));
        QImage image(730, 450, QImage::Format_ARGB32_Premultiplied);
        image.fill(Qt::transparent);
        QPainter painter(&image); w.scene_->render(&painter); painter.end();
        const auto gateway_only = *parse_ipv4("192.168.1.1");
        w.begin_refresh(); w.devices_.at(b).gateway = false; w.ensure(gateway_only).gateway = true;
        w.update_device(gateway_only); w.complete_refresh();
        check(!w.devices_.at(gateway_only).responded && !w.devices_.at(gateway_only).cached);
        check(w.devices_.at(gateway_only).mark == RefreshMark::normal);
        check(w.summary_->text().contains(QStringLiteral("1 route-only")));
        w.select(gateway_only);
        check(w.inspector_->toPlainText().contains(QStringLiteral("Configured route only; not confirmed")));
        Traffic traffic; traffic.reset(*Scope::create(a, 24));
        const auto passive_address = *parse_ipv4("192.168.1.101");
        const auto outside = *parse_ipv4("203.0.113.1");
        check(traffic.observe({a, passive_address, 40, 6}, 100));
        check(traffic.observe({a, outside, 60, 17}, 100));
        w.render_traffic(traffic, 100);
        check(w.nodes_.contains(passive_address) && !w.nodes_.contains(outside));
        check(w.devices_.at(a).passive_source && w.devices_.at(passive_address).passive && !w.devices_.at(passive_address).passive_source);
        check(w.links_.size() == 1);
        const Link key{a, passive_address};
        // Theme controls repaint the existing map and edges without altering selection or layout.
        tabs->setCurrentIndex(2);
        auto* theme = w.findChild<QComboBox*>(QStringLiteral("themeSelector"));
        check(theme && theme->count() == 3 && theme->currentText() == QStringLiteral("System Default"));
        const auto saved_position = w.nodes_.at(a)->pos();
        const auto saved_selection = w.selected_;
        theme->setCurrentIndex(2);
        check(w.storage_.theme == Theme::dark);
        check(QApplication::palette().color(QPalette::Base).lightness() < 80);
        check(QApplication::palette().color(QPalette::Text).lightness() > 180);
        check(w.view_->backgroundBrush().color() == QApplication::palette().color(QPalette::Base));
        check(w.links_.at(key)->pen().color() == QApplication::palette().color(QPalette::Highlight));
        theme->setCurrentIndex(1);
        check(w.storage_.theme == Theme::light);
        check(QApplication::palette().color(QPalette::Base).lightness() > 220);
        check(QApplication::palette().color(QPalette::Text).lightness() < 80);
        check(w.view_->backgroundBrush().color() == QApplication::palette().color(QPalette::Base));
        check(w.links_.at(key)->pen().color() == QApplication::palette().color(QPalette::Highlight));
        theme->setCurrentIndex(0);
        check(w.storage_.theme == Theme::system);
        check(QApplication::palette().color(QPalette::Base) == system_base);
        check(w.view_->backgroundBrush().color() == system_base);
        check(w.nodes_.at(a)->pos() == saved_position && w.selected_ == saved_selection);
        tabs->setCurrentIndex(1);
        w.nodes_.at(a)->setPos(910, 420);
        check(w.links_.at(key)->line().p1() == w.nodes_.at(a)->sceneBoundingRect().center());
        w.view_->reset_layout();
        check(w.links_.at(key)->line().p1() == w.nodes_.at(a)->sceneBoundingRect().center());
        w.render_traffic(traffic, 10101); check(w.links_.empty());
        w.render_traffic(traffic, 100); check(w.links_.size() == 1);
        w.stop_capture(QStringLiteral("Test stopped"));
        check(w.links_.empty() && !w.devices_.at(a).passive);
        w.reset_map();
        check(w.empty_on_start());
        check(w.gateway_status_->text() == QStringLiteral("Gateway: unknown"));
    }
};
}
int main(int argc, char** argv) {
    QApplication app(argc, argv);
    ks::WindowTest::run();
    std::cout << "Numeric map ordering, reset, gateway layout and completed sweep changes: PASS\n";
}
