// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include <QApplication>
#include <QVariant>
#include <cstdlib>
#include <iostream>

namespace ks {
struct WindowTest {
    static void check(bool value) { if (!value) std::abort(); }
    static void run() {
        Window w;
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
        w.reset_map();
        check(w.empty_on_start());
    }
};
}
int main(int argc, char** argv) {
    QApplication app(argc, argv);
    ks::WindowTest::run();
    std::cout << "Numeric map ordering, reset and completed sweep changes: PASS\n";
}
