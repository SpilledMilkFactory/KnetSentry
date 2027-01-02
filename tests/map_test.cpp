// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "window.hpp"
#include "traffic_page.hpp"
#include "alerts_page.hpp"
#include "alert_history.hpp"
#include "playbook_registry.hpp"
#include "response_actions.hpp"
#include "incident_report.hpp"
#include "incident_report_dialog.hpp"
#include "security_report.hpp"
#include "operational_audit.hpp"
#include "identity_network.hpp"
#include "service_dialog.hpp"
#include "cve_page.hpp"
#include "attack_page.hpp"
#include "table_copy_menu.hpp"
#include "portable_appearance.hpp"
#include "normalized_dialog.hpp"
#include "asset_scope.hpp"
#include "timeline_plot.hpp"
#include "event_dialog.hpp"
#include <QSplitter>
#include <QJsonDocument>
#include <QJsonObject>
#include <QShortcut>
#include <QGroupBox>
#include <QScrollArea>
#include <QDialog>
#include <QApplication>
#include <QMessageBox>
#include <QAbstractButton>
#include <QCheckBox>
#include <QVariant>
#include <QImage>
#include <QPainter>
#include <QPalette>
#include <QStyle>
#include <QTabWidget>
#include <QStackedWidget>
#include <QComboBox>
#include <QKeySequence>
#include <QSpinBox>
#include <QLabel>
#include <QTableWidget>
#include <QItemSelectionModel>
#include <QTemporaryDir>
#include <QDir>
#include <QElapsedTimer>
#include <QThread>
#include <QEventLoop>
#include <QFileInfo>
#include <QFile>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QScreen>
#include <QGraphicsScene>
#include <QContextMenuEvent>
#include <QInputDialog>
#include <QScrollBar>
#include <QSplitter>
#include <QWheelEvent>
#include <QMenu>
#include <QAction>
#include <QLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QSizePolicy>
#include <QGridLayout>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <source_location>

namespace ks {
struct WindowTest {
    static void check(bool value, const std::source_location where = std::source_location::current()) {
        if (!value) {
            std::cerr << "map_refresh assertion failed at " << where.file_name() << ':' << where.line()
                      << " (" << where.function_name() << ")" << std::endl;
            std::abort();
        }
    }
    static void shortcut(QWidget* owner,const QString& key) {
        const auto matches=owner->findChildren<QShortcut*>(QStringLiteral("keyboard:")+QKeySequence(key).toString(QKeySequence::PortableText),Qt::FindDirectChildrenOnly);
        check(matches.size()==1);matches.front()->activated();
    }
    static void run() {
        // Large work areas must retain the same baseline client dimensions;
        // constrained work areas must retain the same baseline decoration margins.
        for(int percent:{100,125,150}) {
            const auto logical=[percent](int units){return window_logical_units(units,percent);};
            const auto width=[percent](int available){return startup_window_extent(available,1920,24,320,percent);};
            const auto height=[percent](int available){return startup_window_extent(available,1080,64,240,percent);};
            check(width(logical(3840))==logical(1920)&&height(logical(2160))==logical(1080));
            check(std::abs(width(logical(1920))*percent-1896*100)<=150);
            check(std::abs(height(logical(1080))*percent-1016*100)<=150);
            check(std::abs(width(logical(1280))*percent-1256*100)<=150);
            check(std::abs(height(logical(720))*percent-656*100)<=150);
            check(width(100)==100&&height(80)==80);
        }
        check(startup_window_extent(3840,1920,24,320,999)==1920);
        // Exercise actual enlarged-page minimum sizes and the startup resize path
        // in Qt logical units, without changing the running test process's DPI.
        for(int percent:{125,150}) {
            qApp->setProperty("ksStartupScale",percent);
            Window scaled(true);
            const auto available=scaled.screen()->availableGeometry().size();
            const QSize expected(startup_window_extent(available.width(),1920,24,320,percent),
                                 startup_window_extent(available.height(),1080,64,240,percent));
            scaled.show(); QApplication::processEvents();
            check(scaled.size()==expected);
            check(!scaled.approved_&&!scaled.capture_.active());
        }
        qApp->setProperty("ksStartupScale",100);
        std::cout<<"Scale-compensated startup window geometry and enlarged layout constraints: PASS\n";
        const auto system_base = QApplication::palette().color(QPalette::Base);
        Window w(true);
        auto* asset_consent=w.findChild<QCheckBox*>(QStringLiteral("assetHistoryConsent"));
        auto* asset_button=w.findChild<QPushButton*>(QStringLiteral("assetHistoryButton"));
        check(asset_consent&&asset_button&&!asset_consent->isChecked()&&!asset_consent->isEnabled());
        QTimer::singleShot(0,&w,[&]{
            auto* history=w.findChild<QDialog*>(QStringLiteral("assetHistoryDialog"));check(history);
            auto* table=history->findChild<QTableWidget*>(QStringLiteral("assetHistoryTable"));check(table&&table->rowCount()==0);
            check(history->findChild<QLineEdit*>(QStringLiteral("assetScopeFilter"))&&history->findChild<QLineEdit*>(QStringLiteral("assetMacFilter")));
            history->reject();
        });
        asset_button->click();check(!w.storage_.asset_history_requested&&!w.approved_&&!w.capture_.active());
        std::cout<<"Asset history offline dialog, temporary-store refusal and default consent: PASS\n";
        auto* log_button=w.findChild<QPushButton*>(QStringLiteral("localLogButton"));check(log_button);
        QTimer::singleShot(0,&w,[&]{
            auto* dialog=w.findChild<QDialog*>(QStringLiteral("localLogDialog"));check(dialog);
            auto* table=dialog->findChild<QTableWidget*>(QStringLiteral("localLogTable"));check(table&&table->rowCount()==0);
            dialog->reject();
        });
        log_button->click();check(w.storage_.local_log_path().isEmpty()&&!w.approved_&&!w.capture_.active());
        std::cout<<"Local log offline dialog and temporary-store refusal: PASS\n";
        auto* rule_button=w.findChild<QPushButton*>(QStringLiteral("viewRuleRegistry"));check(rule_button);
        QTimer::singleShot(0,&w,[&]{
            auto* rule_dialog=w.findChild<QDialog*>(QStringLiteral("ruleRegistryDialog"));check(rule_dialog);
            auto* registry_table=rule_dialog->findChild<QTableWidget*>(QStringLiteral("ruleRegistryTable"));check(registry_table&&registry_table->rowCount()==static_cast<int>(rule_registry.size()));
            rule_dialog->reject();
        });
        rule_button->click();check(w.storage_.rule_policy.enabled(RuleId::tcp_ports)&&!w.approved_&&!w.capture_.active());
        auto* imported_button=w.findChild<QPushButton*>(QStringLiteral("reviewImportedRules"));check(imported_button);
        QTimer::singleShot(0,&w,[&]{
            auto* imported_dialog=w.findChild<QDialog*>(QStringLiteral("importedRuleDialog"));check(imported_dialog);
            auto* imported_table=imported_dialog->findChild<QTableWidget*>(QStringLiteral("importedRuleTable"));check(imported_table&&imported_table->rowCount()==0);
            imported_dialog->reject();
        });
        imported_button->click();check(w.storage_.local_log_path().isEmpty());
        const auto* portable_policy=w.findChild<QLabel*>(QStringLiteral("portablePolicySummary"));
        check(portable_policy&&portable_policy->text().contains(QStringLiteral("schema v1"))&&portable_policy->text().contains(QStringLiteral("native desktop qualification pending")));
        QTimer::singleShot(0,&w,[&] {
            auto* dialog=w.findChild<QDialog*>(QStringLiteral("additionalMonitorScopeDialog"));
            check(dialog && dialog->width()<=680 && dialog->width()>=320);
            auto* input=dialog->findChild<QLineEdit*>(QStringLiteral("additionalMonitorScopeInput"));
            check(input); input->setText(QStringLiteral("30@fd30::/64")); dialog->accept();
        });
        const auto scope_text=Window::additional_monitor_scope_dialog(&w);
        check(scope_text && *scope_text==QStringLiteral("30@fd30::/64"));
        QTimer::singleShot(0,&w,[&] { auto* dialog=w.findChild<QDialog*>(QStringLiteral("additionalMonitorScopeDialog")); check(dialog); dialog->reject(); });
        check(!Window::additional_monitor_scope_dialog(&w));
        std::cout<<"Compact additional monitoring scope dialog, exact input and cancel: PASS\n";
        check(w.findChild<QPushButton*>(QStringLiteral("captureSessionsButton")) != nullptr);
        check(w.findChild<QPushButton*>(QStringLiteral("eventExplorerButton")) == nullptr);
        check(w.findChild<QPushButton*>(QStringLiteral("investigativeTimelineButton")) == nullptr);
        check(w.findChild<QComboBox*>(QStringLiteral("eventsModeCombo")) != nullptr);
        auto* notice_button=w.findChild<QPushButton*>(QStringLiteral("notificationCenterButton"));
        check(notice_button&&notice_button->text().contains(QStringLiteral("0 unread")));
        w.storage_.audit_event(audit::Kind::catalog_completed);
        check(notice_button->text().contains(QStringLiteral("1 unread")));
        w.storage_.audit_event(audit::Kind::catalog_completed);
        check(notice_button->text().contains(QStringLiteral("1 unread")));
        check(w.findChild<QLabel*>(QStringLiteral("noticeBanner"))->text().contains(QStringLiteral("Catalog operation completed")));
        QTimer::singleShot(0,&w,[&]{
            auto* dialog=w.findChild<QDialog*>(QStringLiteral("notificationCenterDialog"));check(dialog);
            auto* table=dialog->findChild<QTableWidget*>(QStringLiteral("notificationHistory"));check(table&&table->rowCount()==1&&table->item(0,3)->text()==QStringLiteral("2"));
            auto* attention=dialog->findChild<QCheckBox*>(QStringLiteral("desktopNoticeAttention"));check(attention&&!attention->isChecked());
            table->selectRow(0);dialog->findChild<QPushButton*>(QStringLiteral("markNoticeRead"))->click();
            check(table->item(0,5)->text()==QStringLiteral("Yes")&&table->item(0,6)->text()==QStringLiteral("No"));
            dialog->findChild<QPushButton*>(QStringLiteral("acknowledgeNotice"))->click();check(table->item(0,6)->text()==QStringLiteral("Yes"));dialog->reject();
        });
        notice_button->click();check(notice_button->text().contains(QStringLiteral("0 unread")));
        {
            auto* pause=w.findChild<QCheckBox*>(QStringLiteral("socPause"));auto* stamp=w.findChild<QLabel*>(QStringLiteral("socStamp"));
            auto* capture_card=w.findChild<QLabel*>(QStringLiteral("socHeadline0"));auto* wall=w.findChild<QPushButton*>(QStringLiteral("socWallboard"));
            check(pause&&stamp&&capture_card&&wall&&!pause->isChecked()&&capture_card->text().contains(QStringLiteral("Stopped")));
            dashboard::Snapshot first;first.at=1000;first.source=QStringLiteral("private-interface-test");first.scope=QStringLiteral("private-scope-test");first.inventory=QStringLiteral("3 known addresses");
            w.soc_panel_->present(first);check(w.findChild<QLabel*>(QStringLiteral("socCard0"))->text().contains(first.source));pause->setChecked(true);
            auto changed=first;changed.inventory=QStringLiteral("4 known addresses");changed.at=2000;w.soc_panel_->present(changed);
            check(stamp->text().contains(QStringLiteral("PAUSED"))&&w.findChild<QLabel*>(QStringLiteral("socHeadline1"))->text()==first.inventory);
            pause->setChecked(false);w.soc_panel_->present(changed);check(w.findChild<QLabel*>(QStringLiteral("socHeadline1"))->text()==changed.inventory);
            QDialog redacted;dashboard::Panel aggregate(&redacted,true);aggregate.present(first);
            check(!aggregate.findChild<QLabel*>(QStringLiteral("socCard0"))->text().contains(first.source)&&!aggregate.findChild<QLabel*>(QStringLiteral("socCard0"))->text().contains(first.scope));
            auto* rule_source=w.findChild<QComboBox*>(QStringLiteral("socRuleSource"));check(rule_source&&rule_source->count()==3);rule_source->setCurrentIndex(2);rule_source->setCurrentIndex(0);
            w.refresh_soc(true);check(!w.capture_.active()&&!w.approved_);
        }
        std::cout<<"SOC pause, redacted wallboard projection, filters and no implicit acquisition: PASS\n";
        {
            auto* profile=w.findChild<QComboBox*>(QStringLiteral("workspaceProfile"));
            auto* overview=w.findChild<QCheckBox*>(QStringLiteral("workspaceOverview"));
            auto* operational=w.findChild<QCheckBox*>(QStringLiteral("workspaceDetails"));
            auto* panel=w.findChild<QWidget*>(QStringLiteral("workspaceOperationalPanel"));
            auto* reset=w.findChild<QPushButton*>(QStringLiteral("workspaceReset"));
            check(profile&&overview&&operational&&panel&&reset);
            profile->setCurrentIndex(1);check(w.soc_panel_->isHidden()&&!panel->isHidden());
            profile->setCurrentIndex(2);check(!w.soc_panel_->isHidden()&&panel->isHidden()&&!w.soc_wallboard_);
            overview->setChecked(false);check(w.soc_panel_->isHidden()&&panel->isHidden());
            operational->setChecked(true);check(!panel->isHidden());
            reset->click();check(w.storage_.workspace_layout==workspace::Layout{}&&!panel->isHidden()&&!w.soc_panel_->isHidden());
            check(!w.capture_.active()&&!w.approved_&&!w.storage_.asset_history_requested);
        }
        {
            TimelinePlot fixture(nullptr);fixture.resize(860,fixture.minimumSizeHint().height());
            auto font=fixture.font();font.setPointSize(18);fixture.setFont(font);
            fixture.resize(860,fixture.minimumSizeHint().height());
            timeline::Markers markers;markers[7][0]={1,2};fixture.present(markers,{2});
            QImage image(fixture.size(),QImage::Format_ARGB32_Premultiplied);image.fill(Qt::transparent);
            QElapsedTimer elapsed;elapsed.start();fixture.render(&image);
            std::cout<<"Workspace populated timeline render: "<<elapsed.nsecsElapsed()/1000<<" us (offscreen fixture, not physical throughput)\n";
            check(!image.isNull()&&fixture.height()>=fixture.minimumSizeHint().height());
            check(qAlpha(image.pixel(0,fixture.height()-2))!=0);
        }
        std::cout<<"Workspace presets, panel recovery, reset and populated timeline render: PASS\n";

        auto* communication_button=w.findChild<QPushButton*>(QStringLiteral("communicationGraphButton"));check(communication_button);
        QTimer::singleShot(0,&w,[&]{auto* dialog=w.findChild<QDialog*>(QStringLiteral("communicationGraphDialog"));check(dialog);auto* edges=dialog->findChild<QTableWidget*>(QStringLiteral("communicationEdges"));check(edges&&edges->rowCount()==0);check(dialog->findChild<QPushButton*>(QStringLiteral("communicationRefresh")));check(!w.capture_.active()&&!w.approved_);dialog->reject();});
        communication_button->click();check(!w.capture_.active()&&!w.approved_);
        std::cout<<"Communication graph opens independently without acquisition: PASS\n";
        {
            auto* events_mode=w.findChild<QComboBox*>(QStringLiteral("eventsModeCombo"));check(events_mode&&events_mode->count()==2);
            auto* events_stack=w.findChild<QStackedWidget*>(QStringLiteral("eventsModeStack"));check(events_stack&&events_stack->count()==2);
            auto* unified=events_stack->widget(0);auto* timeline_view=events_stack->widget(1);
            check(unified&&timeline_view&&unified!=timeline_view);
            check(unified->findChild<QTableWidget*>(QStringLiteral("eventExplorerResults"))&&unified->findChild<QTableWidget*>(QStringLiteral("eventCorrelationResults"))&&unified->findChild<QTableWidget*>(QStringLiteral("eventAssetAssociations")));
            check(unified->findChild<QPushButton*>(QStringLiteral("eventSearchButton"))&&unified->findChild<QPushButton*>(QStringLiteral("eventHuntButton"))&&unified->findChild<QPushButton*>(QStringLiteral("eventRiskReviewButton")));
            auto* embedded_close=unified->findChild<QPushButton*>(QStringLiteral("eventCloseButton"));check(embedded_close&&embedded_close->isHidden());
            events_mode->setCurrentIndex(1);
            check(events_stack->currentWidget()==timeline_view);
            auto* clock=timeline_view->findChild<QComboBox*>(QStringLiteral("timelineClock"));check(clock&&clock->count()==3);
            auto* plot=timeline_view->findChild<QWidget*>(QStringLiteral("investigativeTimelinePlot"));
            auto* result_split=timeline_view->findChild<QSplitter*>(QStringLiteral("investigationResultsSplit"));
            check(plot&&result_split&&result_split->count()==2&&!result_split->childrenCollapsible());
            auto* hidden_corr=timeline_view->findChild<QTableWidget*>(QStringLiteral("eventCorrelationResults"));check(hidden_corr&&hidden_corr->isHidden());
            clock->setCurrentIndex(1);clock->setCurrentIndex(2);
            events_mode->setCurrentIndex(0);
            check(events_stack->currentWidget()==unified);
            check(!w.capture_.active()&&!w.approved_);
        }
        std::cout<<"Events tab hosts unified explorer and investigative timeline without implicit acquisition: PASS\n";
        QTimer::singleShot(0,&w,[&]{auto* dialog=w.findChild<QDialog*>(QStringLiteral("eventExplorerDialog"));check(dialog);check(dialog->findChild<QTableWidget*>(QStringLiteral("eventExplorerResults")));check(dialog->findChild<QScrollArea*>());auto* close_button=dialog->findChild<QPushButton*>(QStringLiteral("eventCloseButton"));check(close_button&&!close_button->isHidden());dialog->reject();});
        show_event_explorer(&w,w.storage_,*w.traffic_page_,*w.alerts_page_,{});
        check(!w.capture_.active()&&!w.approved_);
        std::cout<<"Communication-graph event explorer dialog form preserved: PASS\n";
        check(w.capture_session_id_.isEmpty() && w.capture_provenance_status().isEmpty());
        check(w.width() <= 1920 && w.height() <= 1080);
        if (w.screen() && w.screen()->availableGeometry().width() >= 1944 && w.screen()->availableGeometry().height() >= 1144) check(w.size() == QSize(1920, 1080));
        auto* tabs = qobject_cast<QTabWidget*>(w.centralWidget());
        check(tabs && tabs->count() == 9 && tabs->tabText(0) == QStringLiteral("Dashboard") && tabs->tabText(1) == QStringLiteral("Network") && tabs->tabText(2) == QStringLiteral("Traffic") && tabs->tabText(3) == QStringLiteral("Events") && tabs->tabText(4) == QStringLiteral("Alerts") && tabs->tabText(5) == QStringLiteral("Intelligence") && tabs->tabText(6) == QStringLiteral("Playbooks") && tabs->tabText(7) == QStringLiteral("Reports") && tabs->tabText(8) == QStringLiteral("Settings"));
        check(w.capture_status_->isHidden() && !w.capture_idle_status_->isHidden());
        check(w.capture_idle_status_->text()==QStringLiteral("Capture stopped · no traffic measured"));
        auto* discovery_interval=w.findChild<QSpinBox*>(QStringLiteral("discoveryRepeatMinutes"));
        check(discovery_interval&&discovery_interval->value()==2&&w.repeat_.interval()==120000&&!w.repeat_.isActive());
        discovery_interval->setValue(7);check(w.repeat_.interval()==420000&&!w.repeat_.isActive());
        w.auto_scan_->setChecked(false);check(!w.repeat_.isActive());w.auto_scan_->setChecked(true);
        check(!w.repeat_.isActive());discovery_interval->setValue(2);
        std::cout<<"Configurable LAN discovery interval without implicit approval: PASS\n";
        auto* intel_tabs = qobject_cast<QTabWidget*>(tabs->widget(5));
        check(intel_tabs && intel_tabs->count() == 4 && intel_tabs->tabText(1) == QStringLiteral("CPE") && intel_tabs->tabText(2) == QStringLiteral("Match Criteria") && intel_tabs->tabText(3) == QStringLiteral("MITRE ATT&&CK"));
        check(QKeySequence::mnemonic(intel_tabs->tabText(3)).isEmpty());
        auto* playbook_incident=w.findChild<QComboBox*>(QStringLiteral("playbookIncidentCombo"));
        auto* playbook_definition=w.findChild<QComboBox*>(QStringLiteral("playbookDefinitionCombo"));
        auto* playbook_steps=w.findChild<QTableWidget*>(QStringLiteral("playbookStepTable"));
        auto* playbook_start=w.findChild<QPushButton*>(QStringLiteral("playbookStart"));
        check(playbook_incident&&playbook_definition&&playbook_steps&&playbook_start);
        check(playbook_incident->count()==0); // temporary mode: no retained incidents, honest empty state
        check(playbook_definition->count()==static_cast<int>(ks::playbook_registry.size()));
        check(playbook_steps->rowCount()>0&&!playbook_start->isEnabled());
        auto* response_segment=w.findChild<QComboBox*>(QStringLiteral("responseSegmentCombo"));
        auto* response_action=w.findChild<QComboBox*>(QStringLiteral("responseActionCombo"));
        auto* response_request=w.findChild<QPushButton*>(QStringLiteral("responseActionRequest"));
        auto* response_log=w.findChild<QTableWidget*>(QStringLiteral("responseLogTable"));
        auto* response_toggle=w.findChild<QCheckBox*>(QStringLiteral("responseActionsToggle"));
        check(response_segment&&response_action&&response_request&&response_log&&response_toggle);
        check(response_action->count()==static_cast<int>(ks::response_action_registry.size()));
        check(!response_toggle->isChecked()); // framework disabled by default
        check(!response_request->isEnabled()&&response_log->rowCount()==0);
        auto* playbook_export=w.findChild<QPushButton*>(QStringLiteral("playbookExportReport"));
        check(playbook_export&&!playbook_export->isEnabled()); // temporary mode: no retained incidents
        auto* report_refresh=w.findChild<QPushButton*>(QStringLiteral("securityReportRefresh"));
        auto* report_export=w.findChild<QPushButton*>(QStringLiteral("securityReportExport"));
        auto* report_rules=w.findChild<QTableWidget*>(QStringLiteral("securityReportRulesTable"));
        auto* report_catalog=w.findChild<QTableWidget*>(QStringLiteral("securityReportCatalogTable"));
        auto* report_assets=w.findChild<QTableWidget*>(QStringLiteral("securityReportAssetsTable"));
        auto* report_trends=w.findChild<QTableWidget*>(QStringLiteral("securityReportTrendsTable"));
        auto* report_volumes=w.findChild<QTableWidget*>(QStringLiteral("securityReportVolumesTable"));
        auto* report_activity=w.findChild<QTableWidget*>(QStringLiteral("securityReportActivityTable"));
        auto* report_status=w.findChild<QLabel*>(QStringLiteral("securityReportStatus"));
        auto* report_session=w.findChild<QLabel*>(QStringLiteral("securityReportSessionNote"));
        check(report_refresh&&report_export&&report_rules&&report_catalog&&report_assets&&report_trends&&report_volumes&&report_activity&&report_status&&report_session);
        // Await the initial async gather (temporary mode: no stores, all honestly labeled unavailable).
        {
            QElapsedTimer budget;budget.start();
            while(!report_export->isEnabled()&&budget.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,10);QThread::msleep(5);}
            check(report_export->isEnabled());
        }
        check(report_status->text().contains(QStringLiteral("Metrics gathered")));
        check(report_rules->rowCount()==static_cast<int>(ks::rule_registry.size())); // registry inventory renders without stores
        check(report_catalog->rowCount()==6); // CVE, CPE, match criteria + three ATT&CK domains
        check(report_volumes->rowCount()==3);
        check(report_activity->rowCount()==17);
        check(report_assets->rowCount()>=2);
        check(report_session->text().contains(QStringLiteral("never persisted")));
        auto* scale=w.findChild<QComboBox*>(QStringLiteral("uiScaleSelector"));
        auto* mode=w.findChild<QCheckBox*>(QStringLiteral("colorblindMode"));
        auto* guide=w.findChild<QGroupBox*>(QStringLiteral("keyboardGuide"));
        auto* scale_status=w.findChild<QLabel*>(QStringLiteral("uiScaleStatus"));
        check(scale&&mode&&guide&&scale_status&&scale->count()==3&&scale->currentData().toInt()==100&&!mode->isChecked());
        check(scale->itemData(1).toInt()==125&&scale->itemData(2).toInt()==150);
        scale->setCurrentIndex(2);check(w.storage_.ui_scale==150&&scale_status->text().contains(QStringLiteral("Close and reopen")));
        scale->setCurrentIndex(0);check(w.storage_.ui_scale==100);
        shortcut(&w,QStringLiteral("Ctrl+4"));check(tabs->currentIndex()==3);
        shortcut(&w,QStringLiteral("Ctrl+5"));check(tabs->currentIndex()==4);
        shortcut(&w,QStringLiteral("Ctrl+6"));check(tabs->currentIndex()==5);
        shortcut(&w,QStringLiteral("Ctrl+7"));check(tabs->currentIndex()==6);
        shortcut(&w,QStringLiteral("Ctrl+8"));check(tabs->currentIndex()==7);
        shortcut(&w,QStringLiteral("Ctrl+9"));check(tabs->currentIndex()==8);
        shortcut(&w,QStringLiteral("Ctrl+Shift+3"));check(tabs->currentIndex()==5&&intel_tabs->currentIndex()==2);
        shortcut(&w,QStringLiteral("Ctrl+Shift+1"));check(intel_tabs->currentIndex()==0);
        shortcut(&w,QStringLiteral("Ctrl+2"));check(tabs->currentIndex()==1);
        shortcut(&w,QStringLiteral("Shift+F6"));shortcut(&w,QStringLiteral("F6"));
        check(!w.approved_&&!w.capture_.active());
        {
            qApp->setProperty("ksStartupScale",150);
            QWidget wrapper_parent;auto* content=new QWidget;
            auto* wrapped=scrollable_page(content,&wrapper_parent);
            check(qobject_cast<QScrollArea*>(wrapped)&&qobject_cast<QScrollArea*>(wrapped)->widget()==content);
            QDialog fixture;auto* fixture_layout=new QVBoxLayout(&fixture);auto* fixture_button=new QPushButton(QStringLiteral("Fixture"),&fixture);fixture_layout->addWidget(fixture_button);
            prepare_accessible_dialog(&fixture);check(fixture.findChild<QScrollArea*>()&&fixture.isAncestorOf(fixture_button));
            qApp->setProperty("ksStartupScale",100);
        }
        std::cout<<"Accessibility scale controls, keyboard navigation shortcuts and enlarged scrolling containers: PASS\n";

        // UI mode foundation: default Advanced, global status-bar toggle, persistence.
        {
            check(w.storage_.ui_mode==UiMode::advanced&&!w.simple_mode());
            auto* mode_button=w.findChild<QPushButton*>(QStringLiteral("uiModeToggleButton"));
            check(mode_button);
            check(mode_button->text()==QStringLiteral("Advanced"));
            check(mode_button->toolTip().contains(QStringLiteral("Click to switch")));
            // Global toggle: switch to Simplified.
            mode_button->click();
            check(w.storage_.ui_mode==UiMode::simple&&w.simple_mode());
            check(mode_button->text()==QStringLiteral("Simplified"));
            // Toggle back to Advanced.
            mode_button->click();
            check(w.storage_.ui_mode==UiMode::advanced&&!w.simple_mode());
            check(mode_button->text()==QStringLiteral("Advanced"));
            // Toggle to Simplified again, then reset to Advanced for subsequent tests.
            mode_button->click();
            check(w.storage_.ui_mode==UiMode::simple&&w.simple_mode());
            check(mode_button->text()==QStringLiteral("Simplified"));
            mode_button->click();
            check(w.storage_.ui_mode==UiMode::advanced);
            // Verify no leftover Settings/Dashboard mode controls exist.
            check(!w.findChild<QComboBox*>(QStringLiteral("uiModeSelector")));
            check(!w.findChild<QPushButton*>(QStringLiteral("uiModeDashboardLink")));
        }
        std::cout<<"UI mode foundation: default Advanced, global status-bar toggle: PASS\n";

        // Phase 2: Simple-mode dashboard front door visibility and navigation.
        {
            auto* simple_dash=w.findChild<QWidget*>(QStringLiteral("simpleDashboard"));
            auto* mode_button=w.findChild<QPushButton*>(QStringLiteral("uiModeToggleButton"));
            check(simple_dash&&mode_button);
            // Advanced mode (current): simple dashboard explicitly hidden.
            check(simple_dash->isHidden());
            // Switch to Simple mode.
            mode_button->click();
            check(w.simple_mode());
            check(!simple_dash->isHidden());
            // Task card status labels exist.
            auto* now_status=w.findChild<QLabel*>(QStringLiteral("simpleNowStatus"));
            check(now_status&&!now_status->text().isEmpty());
            // Task card buttons navigate to correct tabs.
            const std::pair<const char*,int> nav[]={
                {"Open Network",1},{"Open Alerts",4},{"Open Events",3},{"Open Reports",7}};
            for(const auto& [label,index]:nav){
                QPushButton* target=nullptr;
                for(auto* b:simple_dash->findChildren<QPushButton*>())if(b->text()==QString::fromLatin1(label)){target=b;break;}
                check(target);
                if(!target)continue;
                target->click();
                check(tabs->currentIndex()==index);
                tabs->setCurrentIndex(0); // back to Dashboard
            }
            // Switch back to Advanced: simple dashboard hidden again.
            mode_button->click();
            check(!w.simple_mode());
            check(simple_dash->isHidden());
        }
        std::cout<<"Simple-mode dashboard: visibility toggle, task card navigation, status labels: PASS\n";

        // UI mode persistence across restart (Storage-level, explicit settings file).
        {
            QTemporaryDir mode_fixture;check(mode_fixture.isValid());
            const auto mode_settings=QDir(mode_fixture.path()).filePath(QStringLiteral("settings.ini"));
            {
                Storage mode_storage(false,128,mode_settings,true);
                check(mode_storage.configuration_ok());
                check(mode_storage.ui_mode==UiMode::advanced); // default
                mode_storage.ui_mode=UiMode::simple;
                mode_storage.persist();
                check(mode_storage.settings_status.isEmpty());
            }
            {
                Storage restored_mode(false,128,mode_settings,true);
                check(restored_mode.configuration_ok());
                check(restored_mode.ui_mode==UiMode::simple); // persisted
            }
            // Old settings file without uiMode key still loads (backward compatibility).
            {
                QSettings ini(mode_settings,QSettings::IniFormat);
                ini.remove(QStringLiteral("uiMode"));
                ini.sync();
            }
            {
                Storage legacy_mode(false,128,mode_settings,true);
                check(legacy_mode.configuration_ok());
                check(legacy_mode.ui_mode==UiMode::advanced); // defaults to Advanced
            }
        }
        std::cout<<"UI mode persistence across restart and old-settings backward compatibility: PASS\n";

        auto* history = w.findChild<QTableWidget*>(QStringLiteral("packetHistory"));
        check(history && history->rowCount() == 0 && history->columnCount() == 11);
        auto* traffic_title=w.findChild<QLabel*>(QStringLiteral("trafficTitle"));
        auto* traffic_description=w.findChild<QLabel*>(QStringLiteral("trafficDescription"));
        auto* traffic_layout=tabs->widget(2)->layout();
        auto* traffic_heading=traffic_layout&&traffic_layout->itemAt(0) ? traffic_layout->itemAt(0)->layout() : nullptr;
        check(traffic_title&&traffic_description&&traffic_heading&&traffic_heading->indexOf(traffic_title)==0&&traffic_heading->indexOf(traffic_description)==1);
        check(traffic_title->text()==QStringLiteral("Saved Network Traffic:")&&traffic_description->wordWrap());
        const auto main_tables=w.findChildren<QTableWidget*>();
        check(main_tables.size()==20);
        for(auto* table:main_tables) check(table->contextMenuPolicy()==Qt::CustomContextMenu&&table->selectionBehavior()==QAbstractItemView::SelectRows);
        {
            QTableWidget copy_table(2,4);
            copy_table.setSelectionBehavior(QAbstractItemView::SelectRows);
            install_table_copy_menu(&copy_table);
            copy_table.setItem(0,0,new QTableWidgetItem(QStringLiteral("previous selection")));
            copy_table.setItem(1,0,new QTableWidgetItem(QStringLiteral("192.0.2.1")));
            auto* value=new QTableWidgetItem(QStringLiteral("full\tvalue\n\"quoted\""));
            value->setData(Qt::UserRole,QStringLiteral("private role"));
            value->setToolTip(QStringLiteral("different tooltip"));
            copy_table.setItem(1,1,value);
            copy_table.setItem(1,2,new QTableWidgetItem(QStringLiteral("hidden column")));
            copy_table.setColumnHidden(2,true);
            copy_table.horizontalHeader()->moveSection(1,0);
            copy_table.resize(640,220);copy_table.show();
            QCoreApplication::processEvents();
            copy_table.selectRow(0);
            auto* clipboard=QApplication::clipboard();
            clipboard->setText(QStringLiteral("unchanged"));
            const QPoint cell_pos=copy_table.visualItemRect(value).center();
            copy_table.customContextMenuRequested(QPoint(-1,-1));
            check(!copy_table.findChild<QMenu*>(QStringLiteral("tableCopyMenu"))&&clipboard->text()==QStringLiteral("unchanged"));
            auto open_copy=[&] {
                QContextMenuEvent context(QContextMenuEvent::Mouse,cell_pos,copy_table.viewport()->mapToGlobal(cell_pos));
                QCoreApplication::sendEvent(copy_table.viewport(),&context);
                auto* menu=copy_table.findChild<QMenu*>(QStringLiteral("tableCopyMenu"));
                check(menu&&menu->actions().size()==2);
                check(menu->actions().at(0)->text()==QStringLiteral("Copy row data to clipboard")&&menu->actions().at(1)->text()==QStringLiteral("Copy cell data to clipboard"));
                return menu;
            };
            auto close_copy=[](QMenu* menu) {menu->close();QCoreApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);};
            auto* menu=open_copy();
            check(clipboard->text()==QStringLiteral("unchanged"));
            menu->actions().at(1)->trigger();
            check(clipboard->text()==QStringLiteral("full\tvalue\n\"quoted\""));
            close_copy(menu);
            menu=open_copy();
            // Simulate a refresh while the menu is open; retain the clicked data.
            value->setText(QStringLiteral("replacement"));
            menu->actions().at(0)->trigger();
            check(clipboard->text()==QStringLiteral("\"full\tvalue\n\"\"quoted\"\"\"\t192.0.2.1\t"));
            close_copy(menu);
            check(copy_table.selectionModel()->isRowSelected(0,QModelIndex()));
            menu=open_copy();close_copy(menu);
            check(clipboard->text()==QStringLiteral("\"full\tvalue\n\"\"quoted\"\"\"\t192.0.2.1\t"));
            copy_table.setCurrentCell(1,1);
            shortcut(&copy_table,QStringLiteral("Shift+F10"));
            auto* keyboard_menu=copy_table.findChild<QMenu*>(QStringLiteral("tableCopyMenu"));
            check(keyboard_menu&&keyboard_menu->actions().size()==2);
            keyboard_menu->actions().at(1)->trigger();check(clipboard->text()==QStringLiteral("replacement"));close_copy(keyboard_menu);
        }
        std::cout<<"Traffic inline heading and table clipboard cell/row snapshots: PASS\n";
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
        shortcut(w.list_,QStringLiteral("Ctrl+="));check(w.view_->transform().m11()>1.0);
        shortcut(w.list_,QStringLiteral("Ctrl+0"));check(w.view_->transform().isIdentity());
        const auto card_before=w.nodes_.at(b)->pos();shortcut(w.view_,QStringLiteral("Shift+Right"));check(w.nodes_.at(b)->pos()==card_before+QPointF(16,0));
        shortcut(w.view_,QStringLiteral("Ctrl+0"));check(w.nodes_.at(b)->pos()==card_before);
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
        tabs->setCurrentIndex(8); // Settings: theme controls live there
        auto* theme = w.findChild<QComboBox*>(QStringLiteral("themeSelector"));
        check(theme && theme->count() == 3 && theme->currentText() == QStringLiteral("System Default"));
        const auto saved_position = w.nodes_.at(a)->pos();
        const auto saved_selection = w.selected_;
        theme->setCurrentIndex(2);
        check(w.storage_.theme == Theme::dark);
        QLabel tone_probe(&w); status_message(&tone_probe,StatusTone::warning,QStringLiteral("Synthetic status"));
        const auto dark_warning=tone_probe.palette().color(QPalette::WindowText);
        check(status_tone(&tone_probe)==StatusTone::warning&&status_contrast(dark_warning,QApplication::palette().color(QPalette::Window))>=4.5);
        check(QApplication::palette().color(QPalette::Base).lightness() < 80);
        check(QApplication::palette().color(QPalette::Text).lightness() > 180);
        check(w.view_->backgroundBrush().color() == QApplication::palette().color(QPalette::Base));
        check(w.links_.at(key)->pen().color() == QApplication::palette().color(QPalette::Highlight));
        theme->setCurrentIndex(1);
        check(w.storage_.theme == Theme::light);
        QCoreApplication::processEvents();
        check(tone_probe.palette().color(QPalette::WindowText)!=dark_warning&&status_contrast(tone_probe.palette().color(QPalette::WindowText),QApplication::palette().color(QPalette::Window))>=4.5);
        for(auto tone:{StatusTone::success,StatusTone::notice,StatusTone::warning,StatusTone::error}){
            status_message(&tone_probe,tone,QStringLiteral("Same text, explicit state"));
            check(status_tone(&tone_probe)==tone&&status_contrast(tone_probe.palette().color(QPalette::WindowText),QApplication::palette().color(QPalette::Window))>=4.5);
        }
        std::cout<<"Theme-aware explicit status tones and contrast: PASS\n";
        mode->setChecked(true);check(w.storage_.colorblind&&colorblind_mode());
        for(int theme_index:{1,2}){
            theme->setCurrentIndex(theme_index);
            for(auto tone:{StatusTone::success,StatusTone::notice,StatusTone::warning,StatusTone::error}){
                status_message(&tone_probe,tone,QStringLiteral("Synthetic status"));
                check(tone_probe.text()==tone_name(tone)+QStringLiteral(": Synthetic status"));
                check(status_contrast(tone_probe.palette().color(QPalette::WindowText),QApplication::palette().color(QPalette::Window))>=4.5);
            }
        }
        check(w.findChild<QLabel*>(QStringLiteral("networkMapLegend"))->text().contains(QStringLiteral("Dashed grey")));
        mode->setChecked(false);check(!w.storage_.colorblind&&!colorblind_mode()&&tone_probe.text()==QStringLiteral("Synthetic status"));
        theme->setCurrentIndex(1);
        std::cout<<"Colorblind semantic palette, textual status labels and theme restoration: PASS\n";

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
        // Six-column IP layout, including wrap at the seventh address and reset.
        const auto base=*parse_ipv4("192.168.1.40");
        for(unsigned offset=7;offset>0;--offset) w.ensure(base+offset-1);
        w.layout_map(true);
        for(unsigned offset=0;offset<6;++offset) {
            check(w.nodes_.at(base+offset)->pos()==QPointF(14+228*offset,14));
        }
        check(w.nodes_.at(base+6)->pos()==QPointF(14,182));
        w.nodes_.at(base+5)->setPos(0,500); w.view_->scale(1.5,1.5); w.view_->reset_layout();
        check(w.nodes_.at(base+5)->pos()==QPointF(1154,14)&&w.view_->transform().isIdentity());
        w.reset_map(); check(w.empty_on_start());
        // Exercise production snapshot application without actual LAN input.
        w.displayed_lan_ = Lan{QStringLiteral("fixture"), QStringLiteral("fixture"), QStringLiteral("02:00:00:00:00:01"), 1, *Scope::create(a,24)};
        w.ensure(a); w.set_mac(a,QStringLiteral("02:00:00:00:00:02")); w.update_device(a);
        // Verify actual wheel and context-menu routing with a disposable scrollable scene.
        auto* splitter=w.findChild<QSplitter*>(QStringLiteral("networkMapSplitter"));
        check(splitter&&splitter->count()==2&&splitter->handleWidth()==9);
        check(splitter->widget(0)->layout()->contentsMargins().right()==8&&splitter->widget(1)->layout()->contentsMargins().left()==8);
        check(!w.findChild<QPushButton*>(QStringLiteral("editDeviceAlias")));
        check(!w.findChild<QPushButton*>(QStringLiteral("inspectDeviceServices")));
        auto* network=tabs->widget(1);
        auto* network_layout=static_cast<QVBoxLayout*>(network->layout());
        check(network_layout->count()==5&&network_layout->itemAt(4)->widget()==splitter);
        auto* heading_layout=network_layout->itemAt(0)->layout();
        check(heading_layout&&heading_layout->count()==4);
        check(heading_layout->itemAt(0)->widget()==network->findChild<QLabel*>(QStringLiteral("networkMapTitle")));
        check(heading_layout->itemAt(1)->widget()==network->findChild<QLabel*>(QStringLiteral("networkMapDescription")));
        check(heading_layout->itemAt(2)->widget()==w.scope_label_&&w.scope_label_->alignment().testFlag(Qt::AlignRight));
        check(heading_layout->itemAt(3)->widget()==communication_button);
        auto* upper_layout=qobject_cast<QGridLayout*>(network_layout->itemAt(1)->layout());
        auto* dhcp_panel=network->findChild<QWidget*>(QStringLiteral("networkDhcpPanel"));
        auto* interface_panel=network->findChild<QWidget*>(QStringLiteral("networkInterfaceActions"));
        auto* vendor_panel=network->findChild<QWidget*>(QStringLiteral("networkManufacturerPanel"));
        auto* vendor_button=network->findChild<QPushButton*>(QStringLiteral("loadManufacturerList"));
        auto* options_panel=network->findChild<QWidget*>(QStringLiteral("networkDiscoveryOptions"));
        auto* capture_panel=network->findChild<QWidget*>(QStringLiteral("networkCapturePanel"));
        auto* discovery_panel=network->findChild<QWidget*>(QStringLiteral("networkDiscoveryStatusPanel"));
        check(upper_layout&&dhcp_panel&&interface_panel&&vendor_panel&&vendor_button&&options_panel&&capture_panel&&discovery_panel);
        check(upper_layout->rowCount()==2&&upper_layout->columnCount()==4);
        check(upper_layout->itemAtPosition(0,0)->widget()==w.interfaces_&&upper_layout->itemAtPosition(0,1)->widget()==w.interfaces_);
        check(upper_layout->itemAtPosition(0,2)->widget()==interface_panel&&upper_layout->itemAtPosition(1,2)->widget()==vendor_panel);
        check(upper_layout->itemAtPosition(0,3)->widget()==options_panel&&upper_layout->itemAtPosition(1,3)->widget()==dhcp_panel);
        check(upper_layout->itemAtPosition(1,0)->widget()==discovery_panel&&upper_layout->itemAtPosition(1,1)->widget()==capture_panel);
        check(network_layout->itemAt(2)->widget()==w.capture_status_&&network_layout->itemAt(3)->widget()==w.progress_);
        check(w.interfaces_->sizeAdjustPolicy()==QComboBox::AdjustToMinimumContentsLengthWithIcon&&w.interfaces_->minimumContentsLength()==20);
        check(options_panel->layout()->itemAt(0)->widget()==w.auto_scan_&&options_panel->layout()->itemAt(1)->widget()==discovery_interval&&options_panel->layout()->itemAt(2)->widget()==w.resolve_names_);
        check(discovery_panel->layout()->count()==2&&discovery_panel->layout()->itemAt(0)->widget()==w.summary_&&discovery_panel->layout()->itemAt(1)->widget()==w.status_);
        check(capture_panel->layout()->count()==2&&capture_panel->layout()->itemAt(1)->widget()==w.capture_idle_status_);
        auto* capture_actions=capture_panel->layout()->itemAt(0)->layout();
        check(capture_actions&&capture_actions->itemAt(0)->widget()==w.capture_start_&&capture_actions->itemAt(1)->widget()==w.capture_stop_&&capture_actions->itemAt(2)->widget()==w.promiscuous_);
        check(discovery_panel->layout()->contentsMargins()==QMargins(0,8,0,0)&&capture_panel->layout()->contentsMargins()==QMargins(0,8,0,0));
        check(interface_panel->maximumWidth()==vendor_panel->maximumWidth());
        check(interface_panel->layout()->contentsMargins().left()==0&&interface_panel->layout()->contentsMargins().right()==0);
        check(dhcp_panel->layout()->contentsMargins()==QMargins(0,8,0,0)&&vendor_panel->layout()->contentsMargins()==QMargins(0,8,0,0));
        check(vendor_panel->maximumWidth()==420&&vendor_button->parentWidget()==vendor_panel&&w.vendor_status_->parentWidget()==vendor_panel);
        check(w.dhcp_import_->parentWidget()==dhcp_panel&&w.dhcp_view_->parentWidget()==dhcp_panel&&w.dhcp_clear_->parentWidget()==dhcp_panel&&w.dhcp_status_->parentWidget()==dhcp_panel);
        auto* map_panel_layout=static_cast<QVBoxLayout*>(splitter->widget(0)->layout());
        auto* inspector_layout=static_cast<QVBoxLayout*>(splitter->widget(1)->layout());
        auto* legend=network->findChild<QLabel*>(QStringLiteral("networkMapLegend"));
        check(legend&&!legend->wordWrap()&&legend->sizePolicy().horizontalPolicy()==QSizePolicy::Fixed);
        check(!w.gateway_status_->wordWrap()&&w.gateway_status_->toolTip()==w.gateway_status_->text());
        check(map_panel_layout->count()==2&&map_panel_layout->itemAt(0)->layout()->itemAt(0)->widget()==legend&&map_panel_layout->itemAt(0)->layout()->itemAt(2)->widget()==w.gateway_status_&&map_panel_layout->itemAt(1)->widget()==w.view_&&map_panel_layout->stretch(1)==1);
        check(inspector_layout->count()==4&&inspector_layout->itemAt(1)->widget()==w.list_&&inspector_layout->itemAt(3)->widget()==w.inspector_&&inspector_layout->stretch(1)==1&&inspector_layout->stretch(3)==1);
        check(w.list_->sizePolicy().verticalPolicy()==QSizePolicy::Expanding&&w.inspector_->sizePolicy().verticalPolicy()==QSizePolicy::Expanding);
        check(splitter->widget(1)->findChildren<QPushButton*>().isEmpty());
        std::cout<<"Single-line map legend, compact Network control columns and equal sidebar stretch: PASS\n";
        // Exercise the exact presentation path without opening a capture device.
        const auto capture_report = QStringLiteral("Capture active · 6.1 kbit/s observed · Kernel drops: 35\nTCP 121 | UDP 0 | ICMP 0 | Other 0 packets\nRaw: Recording: /fixture/data · Flushed packets: 121 · Unsaved packets: 0\nLast capture file: /fixture/data/") + QString(180, QLatin1Char('a')) + QStringLiteral(".pcap.partial");
        check(w.capture_status_->wordWrap()&&w.capture_status_->sizePolicy().hasHeightForWidth()&&w.capture_status_->textFormat()==Qt::PlainText);
        w.set_capture_status(StatusTone::success,capture_report);
        check(!w.capture_status_->isHidden()&&status_tone(w.capture_status_)==StatusTone::success);
        w.set_capture_status(StatusTone::warning,capture_report); w.update_dashboard();
        check(!w.capture_status_->isHidden()&&w.capture_idle_status_->isHidden());
        check(w.capture_status_text_==capture_report&&w.dashboard_capture_->text()==capture_report);
        auto flat_report=capture_report; flat_report.replace(QLatin1Char('\n'),QStringLiteral(" · "));
        check(w.capture_status_->text()==flat_report&&status_tone(w.capture_status_)==StatusTone::warning);
        check(w.capture_status_->heightForWidth(1600)<w.capture_status_->heightForWidth(380));
        w.stop_capture(QStringLiteral("Capture stopped · links cleared"));
        check(!w.capture_status_->isHidden()&&w.capture_idle_status_->isHidden());
        check(w.capture_status_->text().contains(QStringLiteral("Raw:"))&&status_tone(w.capture_status_)==StatusTone::notice);
        w.set_capture_status(StatusTone::error,QStringLiteral("Capture unavailable: fixture"));
        check(!w.capture_status_->isHidden()&&status_tone(w.capture_status_)==StatusTone::error);
        w.set_capture_status(StatusTone::notice,QStringLiteral("Capture stopped · no traffic measured"),false);
        check(w.capture_status_->isHidden()&&!w.capture_idle_status_->isHidden()); w.update_dashboard();
        std::cout<<"Full-width capture diagnostics, compact idle state and status provenance: PASS\n";
        // Keep mouse, keyboard and direct menu paths on one exact action contract.
        const auto check_device_menu = [](const QMenu& menu, bool alias_enabled, bool scoped) {
            const auto actions = menu.actions();
            check(actions.size() == 5);
            check(actions.at(0)->objectName() == QStringLiteral("editDeviceAlias") && actions.at(0)->isEnabled() == alias_enabled);
            check(actions.at(1)->objectName() == QStringLiteral("inspectDeviceServices") && actions.at(1)->isEnabled() == scoped);
            check(actions.at(2)->objectName() == QStringLiteral("showDeviceSavedTraffic") && actions.at(2)->isEnabled());
            check(actions.at(3)->objectName() == QStringLiteral("showScopedAssetHistory") && actions.at(3)->isEnabled() == scoped);
            check(actions.at(4)->objectName() == QStringLiteral("normalizeSavedAsset") && actions.at(4)->isEnabled() == scoped);
        };
        {
            QGraphicsScene fixture_scene;
            fixture_scene.setSceneRect(0,0,1600,1600);
            auto* card=new DeviceNode(a); fixture_scene.addItem(card); card->setPos(14,14);
            MapView fixture_view(&fixture_scene); fixture_view.resize(480,320); fixture_view.show();
            QCoreApplication::processEvents(); fixture_view.reset_camera();
            auto* scrollbar=fixture_view.verticalScrollBar();
            check(scrollbar->maximum()>scrollbar->minimum());
            const QPoint point(80,80);
            const auto wheel=[&](int delta,Qt::KeyboardModifiers modifiers){
                QWheelEvent event(QPointF(point),QPointF(fixture_view.viewport()->mapToGlobal(point)),QPoint(),QPoint(0,delta),Qt::NoButton,modifiers,Qt::NoScrollPhase,false);
                QCoreApplication::sendEvent(fixture_view.viewport(),&event);
            };
            wheel(-120,Qt::NoModifier);
            check(scrollbar->value()>scrollbar->minimum()&&fixture_view.transform().isIdentity());
            wheel(120,Qt::ControlModifier); check(fixture_view.transform().m11()>1.0);
            wheel(-120,Qt::ControlModifier); check(qAbs(fixture_view.transform().m11()-1.0)<0.00001);
            wheel(0,Qt::ControlModifier); check(qAbs(fixture_view.transform().m11()-1.0)<0.00001);
            fixture_view.reset_camera();
            std::optional<Ip> menu_address;
            fixture_view.populate_device_menu=[&](QMenu& menu,Ip address){menu_address=address;w.device_menu(menu,address);};
            const auto context=[&](const QPoint& position){
                QContextMenuEvent event(QContextMenuEvent::Mouse,position,fixture_view.viewport()->mapToGlobal(position));
                QCoreApplication::sendEvent(fixture_view.viewport(),&event);
            };
            QTimer::singleShot(0,&fixture_view,[&]{
                auto* menu=fixture_view.findChild<QMenu*>(); check(menu);
                check_device_menu(*menu, true, true);
                menu->close();
            });
            context(fixture_view.mapFromScene(card->sceneBoundingRect().center()));
            check(menu_address==a&&w.selected_==a);
            menu_address.reset();
            QTimer::singleShot(0,&fixture_view,[&]{
                auto* menu=fixture_view.findChild<QMenu*>(); check(menu&&menu->actions().size()==1);
                check(menu->actions().front()->text()==QStringLiteral("Reset map layout and view")); menu->close();
            });
            context(QPoint(330,220)); check(!menu_address);
        }
        // Keyboard action opens the same scoped device menu, not a new approval path.
        w.select(a);
        QTimer::singleShot(0,&w,[&]{auto* menu=w.findChild<QMenu*>();check(menu);check_device_menu(*menu, true, true);menu->close();});
        shortcut(w.view_,QStringLiteral("Shift+F10"));check(w.selected_==a);
        // A menu captures the clicked identity, not a later selection. Unknown MACs cannot edit.
        w.ensure(b);
        {
            QMenu unknown; w.device_menu(unknown,b);
            check_device_menu(unknown, false, true);
            QMenu known; w.device_menu(known,a); check(w.selected_==a);
            check_device_menu(known, true, true);
            w.select(b);
            QTimer::singleShot(0,&w,[&]{
                auto* dialog=w.findChild<QInputDialog*>(); check(dialog&&dialog->labelText().contains(QStringLiteral("192.168.1.2"))); dialog->reject();
            });
            known.actions().front()->trigger(); check(w.selected_==b&&w.devices_.at(a).alias.isEmpty());
            // Saved traffic must use the clicked card, even when selection changes.
            known.actions().at(2)->trigger();
            check(tabs->currentIndex()==2&&w.selected_==b);
            auto* address_filter=tabs->widget(2)->findChild<QLineEdit*>(QStringLiteral("packetAddressFilter"));
            check(address_filter&&address_filter->text()==QStringLiteral("192.168.1.2"));
            check(address_filter->maxLength()==39);
            std::cout<<"Scoped device Traffic navigation using stable dual-stack address control: PASS\n";
            tabs->setCurrentIndex(1);
            // History is offline and uses the clicked address and exact discovery scope,
            // even after another device has been selected.
            check(w.displayed_lan_.has_value());
            const auto expected_asset_scope = asset_lan_scope(*w.displayed_lan_);
            QTimer::singleShot(0,&w,[&]{
                auto* history=w.findChild<QDialog*>(QStringLiteral("assetHistoryDialog"));check(history);
                auto* scope_filter=history->findChild<QLineEdit*>(QStringLiteral("assetScopeFilter"));
                auto* asset_address=history->findChild<QLineEdit*>(QStringLiteral("assetAddressFilter"));
                auto* mac_filter=history->findChild<QLineEdit*>(QStringLiteral("assetMacFilter"));
                check(scope_filter&&scope_filter->text()==expected_asset_scope);
                check(asset_address&&asset_address->text()==QStringLiteral("192.168.1.2"));
                check(mac_filter&&mac_filter->text().isEmpty());
                check(!w.storage_.asset_history_requested&&!w.approved_&&!w.capture_.active());
                history->reject();
            });
            known.actions().at(3)->trigger();
            check(w.selected_==b&&tabs->currentIndex()==1);
            check(!w.storage_.asset_history_requested&&!w.approved_&&!w.capture_.active());
            std::cout<<"Scoped device asset history navigation, exact filters and no implicit consent: PASS\n";
            // The fixture LAN is unavailable: opening the inspector still requires a valid interface.
            QTimer::singleShot(0,&w,[&]{
                auto* warning=w.findChild<QMessageBox*>(); check(warning&&warning->windowTitle()==QStringLiteral("Inspect services")); warning->accept();
            });
            known.actions().at(1)->trigger();
            w.set_mac(a,QStringLiteral("02:00:00:00:00:03"));
            QTimer::singleShot(0,&w,[&]{
                auto* warning=w.findChild<QMessageBox*>(); check(warning&&warning->windowTitle()==QStringLiteral("Device changed")); warning->accept();
            });
            known.actions().front()->trigger();
            for (int action_index : {1,2,3,4}) {
                QTimer::singleShot(0,&w,[&]{
                    auto* warning=w.findChild<QMessageBox*>(); check(warning&&warning->windowTitle()==QStringLiteral("Device changed")); warning->accept();
                });
                known.actions().at(action_index)->trigger();
                check(tabs->currentIndex()==1);
            }
            w.set_mac(a,QStringLiteral("02:00:00:00:00:02"));
        }
        // Clear the extra fixture before the existing DHCP regression.
        w.reset_map();
        w.displayed_lan_ = Lan{QStringLiteral("fixture"), QStringLiteral("fixture"), QStringLiteral("02:00:00:00:00:01"), 1, *Scope::create(a,24)};
        w.ensure(a); w.set_mac(a,QStringLiteral("02:00:00:00:00:02")); w.update_device(a);
        std::cout<<"Map spacing, wheel scroll, Ctrl-wheel zoom and scoped card alias menu: PASS\n";
        std::cout<<"Network header, DHCP placement, expanded panels and scoped card inspection/traffic actions: PASS\n";
        const auto before_count=w.devices_.size();
        check(w.apply_dhcp("0 02:00:00:00:00:02 192.168.1.2 fixture-dhcp *\n0 02:00:00:00:00:09 192.168.1.200 unseen *\n"));
        w.select(a);
        check(w.devices_.size()==before_count && w.devices_.at(a).hostname.isEmpty() && w.devices_.at(a).dhcp_name==QStringLiteral("fixture-dhcp"));
        check(w.rows_.at(a)->text().contains(QStringLiteral("[DHCP] fixture-dhcp")) && w.inspector_->toPlainText().contains(QStringLiteral("Matches last observed MAC")));
        check(!w.apply_dhcp("invalid") && w.devices_.at(a).dhcp_name==QStringLiteral("fixture-dhcp"));
        w.devices_.at(a).hostname=QStringLiteral("resolver-name"); w.update_device(a);
        check(w.rows_.at(a)->text().contains(QStringLiteral("resolver-name")) && !w.rows_.at(a)->text().contains(QStringLiteral("[DHCP]")));
        w.devices_.at(a).hostname.clear();
        w.set_mac(a,QStringLiteral("02:00:00:00:00:03")); w.update_device(a);
        check(w.devices_.at(a).dhcp_name.isEmpty() && w.inspector_->toPlainText().contains(QStringLiteral("Unassociated")));
        w.set_mac(a,QStringLiteral("02:00:00:00:00:02")); w.update_device(a);
        w.dhcp_.leases.at(a).expiry=1; w.refresh_dhcp(); check(w.devices_.at(a).dhcp_name.isEmpty());
        w.clear_dhcp(); check(!w.dhcp_lan_ && w.dhcp_.leases.empty() && !w.dhcp_tick_.isActive());
        check(w.apply_dhcp("0 02:00:00:00:00:02 192.168.1.2 fixture-dhcp *\n"));
        w.reset_map(); check(w.empty_on_start() && !w.dhcp_lan_ && !w.dhcp_tick_.isActive());
        std::cout << "Offline DHCP snapshot, MAC conflict, expiry, and no lease-only map nodes: PASS\n";
        // Actual portable writer -> completed PCAP -> background SQLite job -> GUI rows.
        QTemporaryDir index_fixture; check(index_fixture.isValid()); QDir dirs(index_fixture.path());
        check(dirs.mkdir(QStringLiteral("raw")) && dirs.mkdir(QStringLiteral("indexed")) && dirs.mkdir(QStringLiteral("fallback")));
        check(w.storage_.add(w.storage_.raw, dirs.filePath(QStringLiteral("raw"))));
        check(w.storage_.add(w.storage_.indexed, dirs.filePath(QStringLiteral("indexed"))));
        check(w.storage_.add(w.storage_.indexed, dirs.filePath(QStringLiteral("fallback"))));
        w.storage_.reserve_mib = 0; w.storage_.record = true;
        const auto packet = QByteArray::fromHex("00000000000000000000000008004500001c0000000040110000c0a80102c0a8010a04d2003500080000");
        check(packet.size() == 42);
        w.storage_.start_recording(); w.storage_.packet(packet, 42, 100, 1); w.storage_.stop_recording();
        QDir raw(w.storage_.output_path(w.storage_.raw.front(), true));
        const auto completed = raw.entryList({QStringLiteral("*.pcap")}, QDir::Files); check(completed.size() == 1);
        w.storage_.start_recording(); w.storage_.packet(packet, 42, 101, 1); w.storage_.flush();
        check(raw.entryList({QStringLiteral("*.pcap.partial")}, QDir::Files).size() == 1);
        tabs->setCurrentIndex(2);
        auto* start_index = w.findChild<QPushButton*>(QStringLiteral("indexSavedCaptures"));
        auto* index_status = w.findChild<QLabel*>(QStringLiteral("indexStatus"));
        auto* index_location = w.findChild<QComboBox*>(QStringLiteral("packetIndexLocation"));
        check(start_index && index_status && index_location);
        const auto run_index = [&] {
            start_index->click(); QElapsedTimer timeout; timeout.start();
            while (!start_index->isEnabled() && timeout.elapsed() < 5000) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 25); QThread::msleep(10);
            }
            if (!start_index->isEnabled()) std::cerr << "Index job timed out\n";
            check(start_index->isEnabled());
            if (!index_status->text().contains(QStringLiteral("Failed files/operations 0"))) std::cerr << index_status->text().toStdString() << '\n';
            check(index_status->text().contains(QStringLiteral("Failed files/operations 0")));
        };
        run_index(); check(history->rowCount() == 1 && index_location->count() == 1);
        // The PCAP fixture timestamp is 100 seconds + 1 microsecond since the Unix epoch.
        check(history->item(0, 0)->text() == QStringLiteral("1970-01-01 00:01:40.000001"));
        check(history->item(0, 1)->text() == QStringLiteral("192.168.1.2"));
        check(history->item(0, 3)->text() == QStringLiteral("UDP") && history->item(0, 5)->text() == QStringLiteral("53"));
        run_index(); check(history->rowCount() == 1 && index_status->text().contains(QStringLiteral("Already indexed 1")));
        {
            // Separate visible offscreen page: the production timer, filters,
            // and saved/live view transitions run without a physical interface.
            TrafficPage live_page(w.storage_,true); live_page.resize(1000,500); live_page.show();
            auto* toggle=live_page.findChild<QCheckBox*>(QStringLiteral("indexLiveTraffic"));
            auto* live_table=live_page.findChild<QTableWidget*>(QStringLiteral("packetHistory"));
            auto* live_location=live_page.findChild<QComboBox*>(QStringLiteral("packetIndexLocation"));
            auto* live_filter=live_page.findChild<QLineEdit*>(QStringLiteral("packetVlanFilter"));
            auto* live_search=live_page.findChild<QPushButton*>(QStringLiteral("packetSearchNewest"));
            auto* live_status=live_page.findChild<QLabel*>(QStringLiteral("packetQueryStatus"));
            check(toggle && live_table && live_location && live_filter && live_search && live_status);
            check(!toggle->isChecked() && live_table->rowCount()==1);
            auto* packet_context=live_page.findChild<QPushButton*>(QStringLiteral("researchPacketVulnerability"));check(packet_context);
            live_table->setCurrentCell(0,0);check(packet_context->isEnabled());
            QTimer::singleShot(0,&live_page,[&]{
                auto* context_label=live_page.findChild<QLabel*>(QStringLiteral("observationResearchContext"));check(context_label&&context_label->text().contains(QStringLiteral("Saved packet ID")));
                auto* research_dialog=qobject_cast<QDialog*>(context_label->window());check(research_dialog);research_dialog->reject();
            });packet_context->click();
            auto* normalization=live_page.findChild<QPushButton*>(QStringLiteral("normalizePacket"));check(normalization&&normalization->isEnabled());
            QTimer::singleShot(0,&live_page,[&]{
                auto* preview=live_page.findChild<QPlainTextEdit*>(QStringLiteral("normalizedEventPreview"));auto* export_button=live_page.findChild<QPushButton*>(QStringLiteral("exportNormalizedEvent"));check(preview&&export_button&&export_button->isEnabled());
                const auto doc=QJsonDocument::fromJson(preview->toPlainText().toUtf8());check(doc.object().value(QStringLiteral("projection")).toObject().value(QStringLiteral("class_uid")).toInt()==4001);
                auto* dialog=qobject_cast<QDialog*>(preview->window());check(dialog);dialog->reject();
            });normalization->click();
            live_page.set_capture_session_id(QStringLiteral("00000000-0000-4000-8000-000000000001"));
            auto live=live_page.live_index(); live->begin_session();
            const auto meta=ethernet_ipv4(std::span(reinterpret_cast<const std::uint8_t*>(packet.constData()),static_cast<std::size_t>(packet.size())),42u); check(meta.has_value());
            live->observe(*meta,42u,42u,101,1); check(live->snapshot()->rows.empty());
            toggle->setChecked(true); check(!live_location->isEnabled() && live_table->rowCount()==0);
            live->observe(*meta,42u,42u,101,1); live->observe(*meta,42u,42u,101,2);
            QElapsedTimer wait; wait.start();
            while (live_table->rowCount()!=2 && wait.elapsed()<1500) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
            check(live_table->rowCount()==2 && live_table->item(0,0)->text()==QStringLiteral("1970-01-01 00:01:41.000002"));
            check(live_table->item(0,9)->text().startsWith(QStringLiteral("Live / ")) && live_table->item(0,5)->text()==QStringLiteral("53"));
            live_table->setCurrentCell(0,0);check(packet_context->isEnabled());
            QTimer::singleShot(0,&live_page,[&]{
                auto* context_label=live_page.findChild<QLabel*>(QStringLiteral("observationResearchContext"));check(context_label&&context_label->text().contains(QStringLiteral("Temporary live observation")));
                auto* research_dialog=qobject_cast<QDialog*>(context_label->window());check(research_dialog);research_dialog->reject();
            });packet_context->click();
            QTimer::singleShot(0,&live_page,[&]{
                auto* preview=live_page.findChild<QPlainTextEdit*>(QStringLiteral("normalizedEventPreview"));auto* export_button=live_page.findChild<QPushButton*>(QStringLiteral("exportNormalizedEvent"));check(preview&&export_button&&!export_button->isEnabled());
                check(preview->toPlainText().contains(QStringLiteral("live_packet")));auto* dialog=qobject_cast<QDialog*>(preview->window());check(dialog);dialog->reject();
            });normalization->click();
            std::cout<<"Normalized saved/live packet preview, separate export eligibility: PASS\n";
            live_filter->setText(QStringLiteral("30")); live_search->click(); check(live_table->rowCount()==0&&!packet_context->isEnabled());
            live_filter->setText(QStringLiteral("4095")); live_search->click(); check(live_status->text().contains(QStringLiteral("0–4094")));
            live_filter->setText(QStringLiteral("0")); live_search->click(); check(live_table->rowCount()==2);
            live->end_session(); live_page.select_address(*parse_ipv4("192.168.1.2"));
            check(!toggle->isChecked() && live_location->isEnabled() && live_table->rowCount()==1 && live_table->item(0,9)->text().endsWith(QStringLiteral(" / 1")));
            check(live->snapshot()->rows.empty());
            auto flows=live_page.flows(); flows->begin_session(); flows->observe(*meta,100); flows->end_session();
            auto* flow_button=live_page.findChild<QPushButton*>(QStringLiteral("viewCurrentFlows")); check(flow_button);
            QTimer::singleShot(0,&live_page,[&]{
                auto* flow_table=live_page.findChild<QTableWidget*>(QStringLiteral("currentFlows")); check(flow_table && flow_table->rowCount()==1);
                check(flow_table->item(0,2)->text()==QStringLiteral("UDP") && flow_table->item(0,5)->text()==QStringLiteral("1"));
                auto* flow_status=live_page.findChild<QLabel*>(QStringLiteral("flowStatus")); check(flow_status && flow_status->text().contains(QStringLiteral("Capture inactive")));
                auto* dlg=qobject_cast<QDialog*>(flow_table->window()); check(dlg); dlg->reject();
            });
            flow_button->click(); check(!toggle->isChecked() && live_table->rowCount()==1);
            auto app_metadata=live_page.metadata(); app_metadata->begin_session();
            auto* metadata_button=live_page.findChild<QPushButton*>(QStringLiteral("viewProtocolMetadata")); check(metadata_button);
            QTimer::singleShot(0,&live_page,[&]{
                auto* metadata_table=live_page.findChild<QTableWidget*>(QStringLiteral("protocolMetadataTable"));
                auto* metadata_toggle=live_page.findChild<QCheckBox*>(QStringLiteral("collectProtocolMetadata"));
                auto* metadata_status=live_page.findChild<QLabel*>(QStringLiteral("protocolMetadataStatus"));
                auto* dns_review_button=live_page.findChild<QPushButton*>(QStringLiteral("reviewDnsPatterns"));
                check(metadata_table && metadata_toggle && metadata_status && dns_review_button && !dns_review_button->isEnabled() && !metadata_toggle->isChecked() && metadata_table->rowCount()==0);
                metadata_toggle->setChecked(true);
                const auto dns=QByteArray::fromHex("123401000001000000000000016104746573740000010001");
                const auto bytes=std::span(reinterpret_cast<const std::uint8_t*>(dns.constData()),static_cast<std::size_t>(dns.size()));
                app_metadata->observe(*meta,bytes,TransportSlice{0,bytes.size()},200);
                auto* metadata_refresh=live_page.findChild<QPushButton*>(QStringLiteral("refreshProtocolMetadata")); check(metadata_refresh); metadata_refresh->click();
                check(metadata_table->rowCount()==1 && metadata_table->item(0,7)->text()==QStringLiteral("DNS/UDP") && metadata_table->item(0,8)->text().contains(QStringLiteral("a.test")));
                auto response_meta=*meta; std::swap(response_meta.packet.source,response_meta.packet.destination);
                response_meta.source_port=53u; response_meta.destination_port=53000u;
                for (unsigned idx=0;idx<8u;++idx) {
                    auto response=dns; response[2]=static_cast<char>(0x81); response[3]=3; response[13]=static_cast<char>('a'+idx);
                    const auto response_bytes=std::span(reinterpret_cast<const std::uint8_t*>(response.constData()),static_cast<std::size_t>(response.size()));
                    app_metadata->observe(response_meta,response_bytes,TransportSlice{0,response_bytes.size()},300u+idx);
                }
                app_metadata->end_session(); metadata_refresh->click();
                check(metadata_status->text().contains(QStringLiteral("Capture inactive")) && dns_review_button->isEnabled() && metadata_table->rowCount()==9);
                QTimer::singleShot(0,&live_page,[&]{
                    auto* output=live_page.findChild<QPlainTextEdit*>(QStringLiteral("dnsPatternReview"));
                    check(output && output->isReadOnly() && output->toPlainText().contains(QStringLiteral("base RCODE 3")) && output->toPlainText().contains(QStringLiteral("8 distinct names")) && !output->toPlainText().contains(QStringLiteral("a.test")));
                    auto* review_dialog=qobject_cast<QDialog*>(output->window()); check(review_dialog); review_dialog->reject();
                });
                dns_review_button->click();
                metadata_toggle->setChecked(false); check(metadata_table->rowCount()==0 && app_metadata->counters().cleared==9u && !dns_review_button->isEnabled());
                auto* metadata_dialog=qobject_cast<QDialog*>(metadata_table->window()); check(metadata_dialog); metadata_dialog->reject();
            });
            metadata_button->click(); check(!toggle->isChecked() && live_table->rowCount()==1);
            std::cout << "Offline opt-in protocol metadata viewer, privacy clearing and saved Traffic separation: PASS\n";
            std::cout << "Offline flow viewer, stopped-session metadata and unchanged saved Traffic: PASS\n";
            std::cout << "Offline live Traffic timer, default-off, filters and separate saved evidence: PASS\n";
        }

        // Continuous alert UI is separate from the saved-evidence analysis.
        {
            auto detection=w.alerts_page_->detection();
            const auto live_scope=*Scope::create(*parse_ipv4("10.77.0.1"),24);
            w.alerts_page_->prepare_history_session(QStringLiteral("00000000-0000-4000-8000-000000000007"),1000);
            detection->begin_session(live_scope);
            w.alerts_page_->set_capture_session_id(QStringLiteral("00000000-0000-4000-8000-000000000007"));
            const auto live_sender=*parse_ipv4("10.77.0.20"), live_target=*parse_ipv4("10.77.0.50");
            for (unsigned idx=0;idx<12u;++idx)
                detection->observe(PacketMetadata{Packet{live_sender,live_target,40,17,0},49152u,22000u+idx,{}},1000);
            for (unsigned idx=0;idx<7u;++idx)
                detection->observe(PacketMetadata{Packet{live_sender,*parse_ipv4("10.77.0.60")+idx,40,17,0},49152u,22000u,{}},2000);
            detection->end_session();
            auto* live_alert_button=w.alerts_page_->findChild<QPushButton*>(QStringLiteral("viewContinuousAlerts")); check(live_alert_button);
            QTimer::singleShot(0,w.alerts_page_,[&]{
                auto* alert_table=w.alerts_page_->findChild<QTableWidget*>(QStringLiteral("continuousAlertTable"));
                auto* alert_status=w.alerts_page_->findChild<QLabel*>(QStringLiteral("continuousAlertStatus"));
                auto* alert_details=w.alerts_page_->findChild<QPlainTextEdit*>(QStringLiteral("continuousAlertDetails"));
                auto* alert_refresh=w.alerts_page_->findChild<QPushButton*>(QStringLiteral("refreshContinuousAlerts"));
                check(alert_table && alert_status && alert_details && alert_refresh && alert_table->rowCount()==3);
                check(alert_status->text().contains(QStringLiteral("Capture inactive")) && alert_table->item(0,1)->text()==QStringLiteral("Correlated UDP discovery patterns"));
                alert_table->setCurrentCell(0,0); check(alert_details->toPlainText().contains(QStringLiteral("Constituent alert IDs")) && alert_details->toPlainText().contains(QStringLiteral("Accepted packet ordinal")));
                auto* live_context=w.alerts_page_->findChild<QPushButton*>(QStringLiteral("researchLiveVulnerability"));check(live_context&&live_context->isEnabled());
                QTimer::singleShot(0,w.alerts_page_,[&]{auto* context_label=w.alerts_page_->findChild<QLabel*>(QStringLiteral("observationResearchContext"));check(context_label&&context_label->text().contains(QStringLiteral("Live session 00000000-0000-4000-8000-000000000007")));auto* research_dialog=qobject_cast<QDialog*>(context_label->window());check(research_dialog);research_dialog->reject();});live_context->click();
                alert_refresh->click(); check(alert_table->currentRow()==0);
                detection->begin_session(live_scope); alert_refresh->click(); check(alert_table->rowCount()==0 && alert_details->toPlainText().isEmpty()); detection->end_session();
                auto* alert_dialog=qobject_cast<QDialog*>(alert_table->window()); check(alert_dialog); alert_dialog->reject();
            });
            live_alert_button->click();
            std::cout << "Offline continuous alert viewer, constituent evidence and session reset: PASS\n";
        }

        // Separate portable history root: actual GUI handoff and restart read,
        // no live packet capture, no writes to the user's installation.
        {
            QTemporaryDir incident_fixture; check(incident_fixture.isValid());
            const auto incident_settings=QDir(incident_fixture.path()).filePath(QStringLiteral("settings.ini"));
            {
                Storage incident_storage(false,128,incident_settings,true);incident_storage.reserve_mib=0;
                AlertsPage incident_page(incident_storage);
                auto* retain=incident_page.findChild<QCheckBox*>(QStringLiteral("retainAlertHistory"));
                auto* history_button=incident_page.findChild<QPushButton*>(QStringLiteral("viewAlertHistory"));
                check(retain&&history_button&&!retain->isChecked()&&!QFileInfo::exists(incident_storage.alert_history_path()));
                retain->setChecked(true);incident_page.prepare_history_session(QStringLiteral("00000000-0000-4000-8000-000000000001"),1000);
                auto incident_detector=incident_page.detection();
                incident_page.set_capture_session_id(QStringLiteral("00000000-0000-4000-8000-000000000001"));
                const QString association_key=QStringLiteral("02:00:00:00:00:01|10.77.0.0/24|02:00:00:00:00:50");
                const SoftwareRow prior_claim{500,"prior-ssh-22","10.77.0.50","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic history"};
                auto later_claim=prior_claim;later_claim.at=3000;later_claim.id="later-ssh-22";later_claim.version="9.3p1";
                check(incident_storage.save_history(association_key,{prior_claim})&&incident_storage.save_history(association_key,{later_claim}));
                const auto correlation_json=R"JSON({"format":"NVD_CVE","version":"2.0","startIndex":0,"totalResults":2,"resultsPerPage":2,"vulnerabilities":[{"cve":{"id":"CVE-2025-99001","published":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic test"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*","vulnerable":true}]}]}]}},{"cve":{"id":"CVE-2025-99002","published":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic test"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*","vulnerable":true}]}]}]}}]})JSON";
                check(cve::import_page(incident_storage.intelligence_path().toUtf8().toStdString(),correlation_json).changed==2);
                const auto incident_scope=*Scope::create(*parse_ipv4("10.77.0.1"),24);
                incident_detector->begin_session(incident_scope);
                incident_detector->observe(PacketMetadata{Packet{*parse_ipv4("192.0.2.10"),*parse_ipv4("10.77.0.50"),40,6,0},49152u,3389u,{}},1000);
                incident_detector->end_session();incident_page.flush_history(true);
                check(incident_detector->counters().history_committed==1u&&incident_detector->history_stats().pending==0u);
                const auto aggregate=dashboard::read_stored(incident_storage.alert_history_path().toUtf8().toStdString(),{},{},0);
                check(aggregate.history.total==1u&&aggregate.history.counts[static_cast<std::size_t>(RuleId::admin)]==1u&&aggregate.incidents[0]==1u);
                check(aggregate.packets.times.empty()&&aggregate.packet_state.contains(QStringLiteral("No available")));
                QTimer::singleShot(0,&incident_page,[&]{
                    auto* history_table=incident_page.findChild<QTableWidget*>(QStringLiteral("alertHistoryTable"));
                    auto* open_incident=incident_page.findChild<QPushButton*>(QStringLiteral("openHistoryIncident"));
                    auto* investigate_incident=incident_page.findChild<QPushButton*>(QStringLiteral("investigateHistoryIncident"));
                    auto* resolve_incident=incident_page.findChild<QPushButton*>(QStringLiteral("resolveHistoryIncident"));
                    auto* delete_incident=incident_page.findChild<QPushButton*>(QStringLiteral("deleteHistoryAlert"));
                    check(history_table&&open_incident&&investigate_incident&&resolve_incident&&delete_incident&&history_table->rowCount()==1);
                    history_table->setCurrentCell(0,0);check(open_incident->isEnabled());open_incident->click();check(history_table->item(0,1)->text()==QStringLiteral("Open")&&!delete_incident->isEnabled());
                    investigate_incident->click();check(history_table->item(0,1)->text()==QStringLiteral("Investigating")&&!delete_incident->isEnabled());
                    resolve_incident->click();check(history_table->item(0,1)->text()==QStringLiteral("Resolved")&&delete_incident->isEnabled());
                    // Exercise the same local file writer used by the explicit export dialog, with synthetic retained evidence only.
                    QTemporaryDir export_dir;check(export_dir.isValid());
                    const auto retained_page=read_alert_history(incident_storage.alert_history_path().toUtf8().toStdString());check(retained_page.error.empty()&&retained_page.rows.size()==1);
                    const auto projected=events::history(retained_page.rows.front(),"synthetic-history.sqlite");check(projected.has_value());
                    const auto first_export=write_normalized_export(*projected,export_dir.path());const auto second_export=write_normalized_export(*projected,export_dir.path());
                    check(!first_export.isEmpty()&&!second_export.isEmpty()&&first_export!=second_export);
                    QFile exported(first_export);check(exported.open(QIODevice::ReadOnly)&&exported.readAll()==QByteArray::fromStdString(events::json(*projected)));exported.close();
                    IndexedPacket temporary_packet;temporary_packet.id=1;temporary_packet.time_us=1000;temporary_packet.protocol=6;
                    const auto temporary_event=events::packet(temporary_packet,"temporary-session",true);check(temporary_event&&!temporary_event->exportable()&&write_normalized_export(*temporary_event,export_dir.path()).isEmpty());
                    // Exercise the exact incident-report gather + file writer used by the export dialog.
                    {
                        auto* export_report=incident_page.findChild<QPushButton*>(QStringLiteral("historyExportReport"));
                        check(export_report&&export_report->isEnabled());
                        QTemporaryDir report_dir;check(report_dir.isValid());
                        ks::report::Input report_input;std::string report_error;
                        check(ks::report::gather(incident_storage.alert_history_path().toUtf8().toStdString(),retained_page.rows.front().key,report_input,report_error));
                        check(report_error.empty()&&report_input.row.key==retained_page.rows.front().key&&report_input.schema_version==6u);
                        check(report_input.transitions.size()==3u&&report_input.evidence.empty()&&report_input.notes.empty());
                        report_input.generated_ms=1767227200000LL;
                        const auto report_files=write_incident_report_files(report_input,report_dir.path());
                        check(!report_files.json_path.isEmpty()&&!report_files.markdown_path.isEmpty());
                        QFile report_json_file(report_files.json_path);check(report_json_file.open(QIODevice::ReadOnly));
                        const auto report_json_bytes=report_json_file.readAll();report_json_file.close();
                        check(report_json_bytes==QByteArray::fromStdString(ks::report::json(report_input)));
                        QJsonParseError report_parse_error;
                        const auto report_doc=QJsonDocument::fromJson(report_json_bytes,&report_parse_error);
                        check(report_parse_error.error==QJsonParseError::NoError&&report_doc.isObject());
                        const auto report_obj=report_doc.object();
                        check(report_obj.value(QStringLiteral("format")).toString()==QStringLiteral("knetsentry-incident-report"));
                        check(report_obj.value(QStringLiteral("format_version")).toInt()==1);
                        check(report_obj.value(QStringLiteral("incident")).toObject().value(QStringLiteral("key")).toVariant().toLongLong()==static_cast<qlonglong>(retained_page.rows.front().key));
                        check(report_obj.value(QStringLiteral("incident")).toObject().value(QStringLiteral("state")).toString()==QStringLiteral("Resolved"));
                        check(report_obj.value(QStringLiteral("transitions")).toArray().size()==3);
                        check(report_obj.value(QStringLiteral("coverage")).isObject()&&report_obj.value(QStringLiteral("notices")).isArray());
                        QFile report_md_file(report_files.markdown_path);check(report_md_file.open(QIODevice::ReadOnly));
                        const auto report_md_bytes=report_md_file.readAll();report_md_file.close();
                        check(report_md_bytes==QByteArray::fromStdString(ks::report::markdown(report_input)));
                        check(report_md_bytes.contains("# KnetSentry incident report")&&report_md_bytes.contains("## Coverage"));
                        // repeat export creates unique new files; invalid directories are refused
                        const auto second_report_files=write_incident_report_files(report_input,report_dir.path());
                        check(!second_report_files.json_path.isEmpty()&&second_report_files.json_path!=report_files.json_path&&second_report_files.markdown_path!=report_files.markdown_path);
                        check(write_incident_report_files(report_input,report_dir.filePath(QStringLiteral("missing-subdir"))).json_path.isEmpty());
                        std::cout<<"Incident report gather, JSON/Markdown write and structure: PASS\n";
                    }
                    // Operational security report: gather across the fixture stores and exercise the exact writer.
                    {
                        ks::secreport::Paths paths;
                        const auto existing=[&](const QString& p){return!p.isEmpty()&&QFileInfo::exists(p)&&!QFileInfo(p).isSymLink();};
                        const auto sec_history=incident_storage.alert_history_path();
                        if(existing(sec_history))paths.alert_history=sec_history.toUtf8().toStdString();
                        const auto sec_audit=incident_storage.audit_path();
                        if(existing(sec_audit))paths.audit=sec_audit.toUtf8().toStdString();
                        ks::secreport::Report sec_report;std::string sec_error;
                        check(ks::secreport::gather(paths,1767227200000LL,sec_report,sec_error));
                        check(sec_error.empty()&&sec_report.generated_ms==1767227200000LL);
                        check(sec_report.history_available&&sec_report.history_examined==1u&&!sec_report.history_partial);
                        check(sec_report.incidents_by_state[static_cast<std::size_t>(ks::IncidentState::resolved)]==1u);
                        check(sec_report.transitions==3u&&sec_report.timelines_examined==1u&&sec_report.timelines_unreadable==0u);
                        check(sec_report.rules.size()==ks::rule_registry.size());
                        std::uint64_t fired_total=0;for(const auto& rule:sec_report.rules)fired_total+=rule.fired;
                        check(fired_total==1u&&sec_report.history_unmatched==0u);
                        check(sec_report.alert_days.size()==1u&&sec_report.alert_days.front().second==1u);
                        check(!sec_report.packet_available&&!sec_report.asset_available&&!sec_report.log_available&&!sec_report.software_available);
                        check(sec_report.catalogs.size()==6u);
                        for(const auto& row:sec_report.catalogs)check(!row.available&&!row.limitation.empty());
                        const auto sec_json_once=ks::secreport::json(sec_report);
                        check(sec_json_once==ks::secreport::json(sec_report));
                        check(sec_json_once.find("\"format\":\"knetsentry-security-report\"")!=std::string::npos);
                        check(sec_json_once.find("\"fired_retained\":1")!=std::string::npos);
                        check(sec_json_once.find("\"available\":false")!=std::string::npos);
                        const auto sec_md_once=ks::secreport::markdown(sec_report);
                        check(sec_md_once==ks::secreport::markdown(sec_report));
                        check(sec_md_once.find("# KnetSentry operational security report")!=std::string::npos);
                        check(sec_md_once.find("## Incident activity")!=std::string::npos);
                        QTemporaryDir sec_dir;check(sec_dir.isValid());
                        const auto sec_files=write_private_pair(sec_dir.path(),QStringLiteral("knetsentry-security-report-XXXXXX.json"),sec_json_once,QStringLiteral("knetsentry-security-report-XXXXXX.md"),sec_md_once);
                        check(!sec_files.first.isEmpty()&&!sec_files.second.isEmpty()&&sec_files.first!=sec_files.second);
                        QFile sec_json_file(sec_files.first);check(sec_json_file.open(QIODevice::ReadOnly));
                        const auto sec_json_bytes=sec_json_file.readAll();sec_json_file.close();
                        check(sec_json_bytes==QByteArray::fromStdString(sec_json_once));
                        QJsonParseError sec_parse;
                        const auto sec_doc=QJsonDocument::fromJson(sec_json_bytes,&sec_parse);
                        check(sec_parse.error==QJsonParseError::NoError&&sec_doc.isObject());
                        const auto sec_obj=sec_doc.object();
                        check(sec_obj.value(QStringLiteral("format")).toString()==QStringLiteral("knetsentry-security-report"));
                        check(sec_obj.value(QStringLiteral("detection_coverage")).isObject()&&sec_obj.value(QStringLiteral("monitored_assets")).isObject());
                        check(sec_obj.value(QStringLiteral("security_trends")).isObject()&&sec_obj.value(QStringLiteral("event_volumes")).isObject()&&sec_obj.value(QStringLiteral("incident_activity")).isObject());
                        check(sec_obj.value(QStringLiteral("incident_activity")).toObject().value(QStringLiteral("by_state")).toObject().value(QStringLiteral("resolved")).toInt()==1);
                        std::cout<<"Operational security report gather, rendering and private write: PASS\n";
                    }
                    // GUI audit history: each lifecycle operation produced exactly one
                    // operational journal entry carrying the incident key as detail.
                    {
                        std::string audit_error;
                        const auto entries=ks::audit::journal(incident_storage.audit_path().toUtf8().toStdString(),0,audit_error);
                        check(audit_error.empty());
                        const auto key=static_cast<std::int64_t>(retained_page.rows.front().key);
                        int opened=0,investigating=0,resolved=0;
                        for(const auto& entry:entries){
                            if(entry.kind==ks::audit::Kind::incident_open&&entry.detail==key)++opened;
                            if(entry.kind==ks::audit::Kind::incident_investigating&&entry.detail==key)++investigating;
                            if(entry.kind==ks::audit::Kind::incident_resolved&&entry.detail==key)++resolved;
                        }
                        check(opened==1&&investigating==1&&resolved==1);
                        std::cout<<"GUI incident operations produce complete operational journal entries: PASS\n";
                    }
                    auto* normalization_button=incident_page.findChild<QPushButton*>(QStringLiteral("normalizeHistoryAlert"));check(normalization_button);
                    QTimer::singleShot(0,&incident_page,[&]{
                        auto* preview=incident_page.findChild<QPlainTextEdit*>(QStringLiteral("normalizedEventPreview"));auto* export_button=incident_page.findChild<QPushButton*>(QStringLiteral("exportNormalizedEvent"));check(preview&&export_button&&export_button->isEnabled());
                        QJsonParseError parse_error;const auto normalized_doc=QJsonDocument::fromJson(preview->toPlainText().toUtf8(),&parse_error);check(parse_error.error==QJsonParseError::NoError&&normalized_doc.isObject()&&normalized_doc.object().value(QStringLiteral("ocsf_version")).toString()==QStringLiteral("1.4.0"));
                        check(normalized_doc.object().value(QStringLiteral("projection")).toObject().value(QStringLiteral("class_uid")).toInt()==2004);
                        auto* preview_dialog=qobject_cast<QDialog*>(preview->window());check(preview_dialog);preview_dialog->reject();
                    });normalization_button->click();
                    std::cout<<"Normalized retained alert preview and export eligibility: PASS\n";
                    auto* context_button=incident_page.findChild<QPushButton*>(QStringLiteral("researchHistoryVulnerability"));check(context_button&&context_button->isEnabled());
                    QTimer::singleShot(0,&incident_page,[&]{
                        auto* association_table=incident_page.findChild<QTableWidget*>(QStringLiteral("observationSoftwareCandidates"));
                        auto* result_table=incident_page.findChild<QTableWidget*>(QStringLiteral("observationCveResults"));
                        auto* product_button=incident_page.findChild<QPushButton*>(QStringLiteral("observationProductResearch"));
                        auto* version_button=incident_page.findChild<QPushButton*>(QStringLiteral("observationVersionResearch"));
                        auto* research_status=incident_page.findChild<QLabel*>(QStringLiteral("observationResearchStatus"));
                        check(association_table&&result_table&&product_button&&version_button&&research_status&&association_table->rowCount()==1);
                        check(!product_button->isEnabled()&&association_table->item(0,5)->text()==QStringLiteral("9.2p1"));
                        association_table->setCurrentCell(0,0);check(product_button->isEnabled()&&version_button->isEnabled());
                        const auto await_research=[&]{QElapsedTimer budget;budget.start();while(!product_button->isEnabled()&&budget.elapsed()<1500){QCoreApplication::processEvents(QEventLoop::AllEvents,10);QThread::msleep(5);}check(product_button->isEnabled());};
                        product_button->click();await_research();check(result_table->rowCount()==2&&result_table->item(0,1)->text()==QStringLiteral("Product association only"));
                        version_button->click();await_research();check(result_table->rowCount()==1&&result_table->item(0,0)->text()==QStringLiteral("CVE-2025-99001")&&result_table->item(0,1)->text()==QStringLiteral("Historical upstream version lead"));
                        check(research_status->text().contains(QStringLiteral("do not establish current applicability")));
                        auto* research_dialog=qobject_cast<QDialog*>(association_table->window());check(research_dialog);research_dialog->reject();
                    });context_button->click();
                    check(history_table->item(0,1)->text()==QStringLiteral("Resolved"));
                    std::cout<<"Offline persistent incident vulnerability context, prior-only product selection and historical version interpretation: PASS\n";
                    auto* incident_dialog=qobject_cast<QDialog*>(history_table->window());check(incident_dialog);incident_dialog->reject();
                });history_button->click();
            }
            {
                Storage restored_incident_storage(false,128,incident_settings,true);restored_incident_storage.reserve_mib=0;
                AlertsPage restored_incident_page(restored_incident_storage);
                check(!restored_incident_page.history_requested());
                const auto saved_history=read_alert_history(restored_incident_storage.alert_history_path().toUtf8().toStdString());
                check(saved_history.error.empty()&&saved_history.rows.size()==1u&&saved_history.rows.front().state==IncidentState::resolved&&saved_history.rows.front().version==3);
            }
            std::cout << "Offline alert history opt-in, GUI incident transitions, deletion protection and restart persistence: PASS\n";
        }

        // The original file remains present while its indexed drive is absent.
        // Its small processing hint prevents a duplicate on the fallback.
        w.storage_.stop_recording();
        check(dirs.rename(QStringLiteral("indexed"), QStringLiteral("disconnected")));
        run_index(); check(history->rowCount() == 1 && index_location->count() == 1);
        check(index_location->currentData().toString().contains(QStringLiteral("fallback")));
        check(index_status->text().contains(QStringLiteral("Previously indexed / offline 1")));
        check(dirs.rename(QStringLiteral("disconnected"), QStringLiteral("indexed")));
        run_index(); check(index_location->count() == 2 && history->rowCount() == 1);
        check(raw.remove(completed.front()));
        index_location->setCurrentIndex(0); check(history->rowCount() == 1);
        std::cout << "Actual PCAP writer, background index, partial exclusion, fallback and GUI history: PASS\n";
        // Actual TCP metadata from the writer, not a prepopulated finding.
        const auto legacy = QByteArray::fromHex("0000000000000000000000000800450000280000000040060000c0a80102c0a8010a04d2001700000000");
        check(legacy.size() == 42);
        w.storage_.start_recording(); w.storage_.packet(legacy, 54, 102, 1); w.storage_.flush_monitoring(60000);
        check(w.storage_.recording() && w.storage_.completed_segments == 1);
        run_index(); // a finalized segment is indexable without ending the recording session
        check(w.storage_.recording()); w.storage_.stop_recording();
        auto* analysis_scope = w.findChild<QLineEdit*>(QStringLiteral("findingsScope"));
        auto* analyze = w.findChild<QPushButton*>(QStringLiteral("analyzeFindings"));
        auto* findings = w.findChild<QTableWidget*>(QStringLiteral("findingsTable"));
        auto* inspect = w.findChild<QPushButton*>(QStringLiteral("inspectFinding"));
        auto* finding_status = w.findChild<QLabel*>(QStringLiteral("findingsStatus"));
        check(analysis_scope && analyze && findings && inspect && finding_status);
        check(findings->rowCount() == 0);
        analysis_scope->setText(QStringLiteral("192.168.1.35/24"));
        tabs->setCurrentIndex(4); // starts background analysis
        QElapsedTimer analysis_timeout; analysis_timeout.start();
        while (!analyze->isEnabled() && analysis_timeout.elapsed() < 5000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 25); QThread::msleep(10);
        }
        if (findings->rowCount() != 1) std::cerr << finding_status->text().toStdString() << '\n';
        check(analyze->isEnabled() && findings->rowCount() == 1);
        check(findings->item(0, 1)->text() == QStringLiteral("Legacy service-port traffic"));
        check(findings->item(0, 4)->text() == QStringLiteral("23"));
        findings->selectRow(0); check(inspect->isEnabled());
        auto* saved_context=w.findChild<QPushButton*>(QStringLiteral("researchSavedVulnerability"));check(saved_context&&saved_context->isEnabled());
        QTimer::singleShot(0,&w,[&]{auto* context_label=w.findChild<QLabel*>(QStringLiteral("observationResearchContext"));check(context_label&&context_label->text().contains(QStringLiteral("Saved finding")));auto* research_dialog=qobject_cast<QDialog*>(context_label->window());check(research_dialog);research_dialog->reject();});saved_context->click();
        inspect->click();
        check(tabs->currentIndex() == 2 && history->rowCount() >= 1);
        auto* attack_button=w.findChild<QPushButton*>(QStringLiteral("inspectAttack"));
        check(attack_button && !attack_button->isEnabled()); // legacy port is not a technique match
        check(history->item(0, 5)->text() == QStringLiteral("23") && history->currentRow() == 0);
        analysis_scope->setText(QStringLiteral("invalid")); check(findings->rowCount() == 0 && !inspect->isEnabled()&&!saved_context->isEnabled());
        std::cout << "Actual indexed TCP finding, scope invalidation and evidence navigation: PASS\nContinuous recording time rotation feeds the index before Stop: PASS\n";
        // A single source contributes both qualified diversity rules. Use the
        // real recording/indexing path and verify both constituent links.
        auto* related=w.findChild<QPushButton*>(QStringLiteral("inspectRelatedFinding"));
        check(related && !related->isEnabled());
        auto* finding_details=w.findChild<QPlainTextEdit*>(QStringLiteral("findingDetails"));
        check(finding_details&&finding_details->isReadOnly()&&finding_details->minimumHeight()==finding_details->maximumHeight());
        w.storage_.start_recording();
        for (unsigned i=0;i<12;++i) {
            auto packet=legacy; packet[36]=static_cast<char>((22000+i)>>8); packet[37]=static_cast<char>((22000+i)&255);
            w.storage_.packet(packet,54,104,static_cast<unsigned>(i+1));
        }
        for (unsigned i=0;i<8;++i) {
            auto packet=legacy; packet[33]=static_cast<char>(60+i); packet[36]=static_cast<char>(8443>>8); packet[37]=static_cast<char>(8443&255);
            w.storage_.packet(packet,54,105,static_cast<unsigned>(i+1));
        }
        w.storage_.stop_recording(); run_index();
        const auto select_correlation=[&] {
            analysis_scope->setText(QStringLiteral("192.168.1.35/24")); tabs->setCurrentIndex(4);
            QElapsedTimer wait; wait.start();
            while (!analyze->isEnabled() && wait.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
            check(analyze->isEnabled() && findings->rowCount()==4);
            const int detail_height=finding_details->height();
            for(int i=0;i<findings->rowCount();++i){findings->selectRow(i);check(finding_details->height()==detail_height&&findings->isEnabled()&&analyze->isEnabled());}
            for (int i=0;i<findings->rowCount();++i) if (findings->item(i,1)->text()==QStringLiteral("Correlated service-discovery patterns")) {
                findings->selectRow(i); check(related->isEnabled() && inspect->isEnabled() && attack_button->isEnabled()); return;
            }
            check(false);
        };
        select_correlation(); inspect->click();
        check(tabs->currentIndex()==2 && history->currentRow()==0 && history->item(0,5)->text()==QStringLiteral("8443"));
        select_correlation(); related->click();
        check(tabs->currentIndex()==2 && history->currentRow()==0 && history->item(0,5)->text()==QStringLiteral("22011"));
        analysis_scope->setText(QStringLiteral("invalid")); check(!related->isEnabled());
        std::cout << "Correlated discovery finding and both constituent evidence links: PASS\n";

        // Actual IPv6 packet metadata, user scope and Alerts -> Traffic evidence.
        auto* analysis_scope6=w.findChild<QLineEdit*>(QStringLiteral("findingsScope6"));
        check(analysis_scope6);
        QByteArray six(74,'\0'); six[12]=static_cast<char>(0x86); six[13]=static_cast<char>(0xdd); six[14]=0x60; six[19]=20; six[20]=6;
        const auto peer6=*parse_ipv6("fd77::3"), remote6=*parse_ipv6("2001:db8::1");
        for (std::size_t i=0;i<peer6.size();++i) {six[22+static_cast<qsizetype>(i)]=static_cast<char>(peer6[i]); six[38+static_cast<qsizetype>(i)]=static_cast<char>(remote6[i]);}
        six[54]=0x04; six[55]=static_cast<char>(0xd2); six[56]=1; six[57]=static_cast<char>(0xbd);
        w.storage_.start_recording(); w.storage_.packet(six,74,106,1); w.storage_.stop_recording(); run_index();
        analysis_scope->setText(QStringLiteral("192.168.1.35/24")); analysis_scope6->setText(QStringLiteral("fd77::2/64")); tabs->setCurrentIndex(4);
        analysis_timeout.restart(); while (!analyze->isEnabled() && analysis_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(analyze->isEnabled()); int ipv6_row=-1;
        for (int row=0;row<findings->rowCount();++row) if (findings->item(row,2)->text()==QString::fromStdString(ipv6(peer6))) ipv6_row=row;
        check(ipv6_row>=0 && findings->item(ipv6_row,4)->text()==QStringLiteral("445"));
        findings->selectRow(ipv6_row); check(inspect->isEnabled()); inspect->click();
        auto* dual_address=tabs->widget(2)->findChild<QLineEdit*>(QStringLiteral("packetAddressFilter"));
        check(dual_address&&dual_address->text()==QString::fromStdString(ipv6(peer6)));
        check(tabs->currentIndex()==2 && history->rowCount()==1 && history->currentRow()==0 && history->item(0,1)->text()==QString::fromStdString(ipv6(peer6)) && history->item(0,5)->text()==QStringLiteral("445"));
        analysis_scope6->clear(); analysis_scope->setText(QStringLiteral("invalid"));
        std::cout << "Offline IPv6 Traffic and Alerts scope/evidence navigation: PASS\n";
        auto* vlan_filter=w.findChild<QLineEdit*>(QStringLiteral("packetVlanFilter"));
        auto* extra_scope=w.findChild<QLineEdit*>(QStringLiteral("findingsAdditionalScopes"));
        check(vlan_filter&&extra_scope&&findings->columnCount()==8);
        auto tagged=legacy; tagged.insert(12,QByteArray::fromHex("8100001e"));
        w.storage_.start_recording(); w.storage_.packet(tagged,58,107,1); w.storage_.stop_recording(); run_index();
        analysis_scope->setText(QStringLiteral("192.168.1.35/24")); extra_scope->setText(QStringLiteral("30@192.168.1.0/24")); tabs->setCurrentIndex(4);
        analysis_timeout.restart(); while (!analyze->isEnabled() && analysis_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(analyze->isEnabled()); int tagged_row=-1;
        for(int row=0;row<findings->rowCount();++row) if(findings->item(row,7)->text()==QStringLiteral("30")) tagged_row=row;
        check(tagged_row>=0); findings->selectRow(tagged_row); inspect->click();
        check(tabs->currentIndex()==2 && history->currentRow()==0 && history->item(0,10)->text()==QStringLiteral("30") && vlan_filter->text()==QStringLiteral("30"));
        extra_scope->clear(); analysis_scope->setText(QStringLiteral("invalid"));
        std::cout << "Offline VLAN evidence column, authorized analysis scope and navigation: PASS\n";

        // Inbound administration-port finding: actual PCAP and outside-source evidence link.
        auto admin_packet=legacy; admin_packet.replace(26,4,QByteArray::fromHex("c000020a"));
        admin_packet[36]=static_cast<char>(3389>>8); admin_packet[37]=static_cast<char>(3389&255);
        w.storage_.start_recording(); w.storage_.packet(admin_packet,54,108,1); w.storage_.stop_recording(); run_index();
        analysis_scope->setText(QStringLiteral("192.168.1.35/24")); tabs->setCurrentIndex(4);
        analysis_timeout.restart(); while (!analyze->isEnabled() && analysis_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(analyze->isEnabled() && findings->horizontalHeaderItem(4)->text()==QStringLiteral("Dst port"));
        int admin_row=-1;
        for (int row=0;row<findings->rowCount();++row) if(findings->item(row,1)->text()==QStringLiteral("Inbound remote-administration-port traffic")) admin_row=row;
        check(admin_row>=0); findings->selectRow(admin_row); check(inspect->isEnabled() && finding_details->toPlainText().contains(QStringLiteral("Transport: TCP")));
        inspect->click(); check(tabs->currentIndex()==2 && history->currentRow()==0 && history->item(0,1)->text()==QStringLiteral("192.0.2.10") && history->item(0,5)->text()==QStringLiteral("3389"));
        analysis_scope->setText(QStringLiteral("invalid"));
        std::cout << "Expanded defensive findings and outside-source evidence navigation: PASS\n";

        // No network access or production portable database in the fixture.
        QTemporaryDir intel; check(intel.isValid());
        const auto json_path=intel.filePath(QStringLiteral("page.json"));
        QFile fixture(json_path); check(fixture.open(QIODevice::WriteOnly));
        const QByteArray json=R"JSON({"format":"NVD_CVE","version":"2.0","startIndex":0,"resultsPerPage":1,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-99999","published":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Synthetic offline fixture only"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"criteria":"cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*","vulnerable":true,"matchCriteriaId":"00000000-0000-4000-8000-000000000010"}]}]}]}}]})JSON";
        check(fixture.write(json)==json.size()); fixture.close();
        CvePage cves(intel.filePath(QStringLiteral("cve.sqlite")));
        auto* catalog=cves.findChild<QTableWidget*>(QStringLiteral("cveCatalog"));
        auto* import=cves.findChild<QPushButton*>(QStringLiteral("importCvePage"));
        auto* detail=cves.findChild<QPlainTextEdit*>(QStringLiteral("cveDetail"));
        auto* bulk=cves.findChild<QPushButton*>(QStringLiteral("downloadCveCatalog"));
        check(catalog&&import&&detail&&bulk&&bulk->isEnabled()&&catalog->rowCount()==0);
        cves.import_file(json_path);
        QElapsedTimer cve_timeout; cve_timeout.start();
        while(!import->isEnabled()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(import->isEnabled()&&catalog->rowCount()==1&&catalog->item(0,0)->text()==QStringLiteral("CVE-2025-99999")&&status_tone(cves.status_)==StatusTone::success);
        catalog->setCurrentCell(0,0); cve_timeout.restart();
        check(import->isEnabled()&&catalog->isEnabled()&&!cves.busy_);
        while(cves.detail_loader_.pending()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(import->isEnabled()&&detail->toPlainText().contains(QStringLiteral("Synthetic offline fixture only")));
        check(catalog->item(0,5)->text()==QStringLiteral("Synthetic offline fixture only"));
        const auto old_detail=detail->toPlainText();
        catalog->setCurrentCell(0,3); cves.start_detail();
        check(!cves.detail_loader_.pending()&&detail->toPlainText()==old_detail&&catalog->isEnabled()&&import->isEnabled());
        std::cout << "Offline CVE JSON import and local intelligence GUI: PASS\n";
        const auto cpe_path=intel.filePath(QStringLiteral("cpe.sqlite"));
        CvePage dictionary(cpe_path,nullptr,CvePage::Catalog::cpe);
        const QByteArray cpe_json=R"JSON({"format":"NVD_CPE","version":"2.0","startIndex":0,"totalResults":1,"resultsPerPage":1,"products":[{"cpe":{"cpeNameId":"00000000-0000-4000-8000-000000000001","cpeName":"cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*","created":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","deprecated":false,"titles":[{"lang":"en","title":"Synthetic Printer Firmware"}]}}]})JSON";
        dictionary.start_import(cpe_json,0,100);
        cve_timeout.restart();
        while(dictionary.busy_&&cve_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(!dictionary.busy_&&dictionary.table_->rowCount()==1&&dictionary.table_->item(0,5)->text()==QStringLiteral("Synthetic Printer Firmware"));
        dictionary.table_->setCurrentCell(0,0); cve_timeout.restart();
        check(!dictionary.busy_&&dictionary.table_->isEnabled()&&dictionary.search_->isEnabled());
        while(dictionary.detail_loader_.pending()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(dictionary.detail_->toPlainText().contains(QStringLiteral("Synthetic Printer Firmware")));
        CvePage picker(cpe_path,nullptr,CvePage::Catalog::cpe_picker);
        check(picker.network_==nullptr&&!picker.remote_available());
        picker.term_->setText(QStringLiteral("printer firmware")); picker.start_search(false); cve_timeout.restart();
        while(picker.busy_&&cve_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(!picker.busy_&&picker.table_->rowCount()==1);
        picker.table_->setCurrentCell(0,0); cve_timeout.restart();
        while(picker.busy_&&cve_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        const auto choice=picker.selected_cpe(); check(choice&&choice->part=="o"&&choice->vendor=="fixture"&&choice->name=="printer_firmware"&&choice->version.empty());
        std::cout << "Offline CPE import, product search and version-free dictionary selection: PASS\n";
        CvePage match_catalog(intel.filePath(QStringLiteral("cpe_match.sqlite")),nullptr,CvePage::Catalog::match,cpe_path);
        const QByteArray match_json=R"JSON({"format":"NVD_CPEMatchString","version":"2.0","startIndex":0,"totalResults":1,"resultsPerPage":1,"matchStrings":[{"matchString":{"matchCriteriaId":"00000000-0000-4000-8000-000000000010","created":"2025-01-01T00:00:00.000","lastModified":"2025-01-02T00:00:00.000","cpeLastModified":"2025-01-02T00:00:00.000","status":"Active","criteria":"cpe:2.3:o:fixture:printer_firmware:*:*:*:*:*:*:*:*","matches":[{"cpeName":"cpe:2.3:o:fixture:printer_firmware:2.0:*:*:*:*:*:*:*","cpeNameId":"00000000-0000-4000-8000-000000000001"}]}}]})JSON";
        check(!match_catalog.bulk_button_->isEnabled());
        match_catalog.start_import(match_json,0,10); cve_timeout.restart();
        while(match_catalog.busy_&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!match_catalog.busy_&&match_catalog.table_->rowCount()==1&&match_catalog.table_->item(0,0)->text()==QStringLiteral("00000000-0000-4000-8000-000000000010"));
        match_catalog.table_->setCurrentCell(0,0);cve_timeout.restart();
        check(!match_catalog.busy_&&match_catalog.table_->isEnabled()&&match_catalog.search_->isEnabled());
        while(match_catalog.detail_loader_.pending()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!match_catalog.busy_&&match_catalog.detail_->toPlainText().contains(QStringLiteral("Local dictionary entry: Active"))&&match_catalog.detail_->toPlainText().contains(QStringLiteral("cpeLastModified")));
        std::cout<<"Offline official Match Criteria import and local dictionary cross-reference: PASS\n";
        // Cached server evidence is a fixture, never a production device or scan.
        std::map<quint16,ServiceObservation> observed;
        observed.emplace(static_cast<quint16>(22),ServiceObservation{Outcome::open,identity::identify(22,"SSH-2.0-OpenSSH_9.2p1 fixture\r\n")});
        const ks::SoftwareRow saved_software{QDateTime::currentMSecsSinceEpoch(),"historical-fixture-22","10.77.0.20","TCP inspection",22,"Open","SSH","openbsd","openssh","9.2p1","Synthetic history"};
        check(w.storage_.save_history(QStringLiteral("fixture-history-key"),{saved_software}));
        ServiceDialog services(Lan{},a,intel.filePath(QStringLiteral("cve.sqlite")),observed,QDateTime::currentDateTimeUtc(),nullptr,{},QString{},&w.storage_,QStringLiteral("fixture-history-key"));
        auto* history_button=services.findChild<QPushButton*>(QStringLiteral("viewSoftwareHistory"));check(history_button&&history_button->isEnabled());
        // Check the compact layout in the actual dialog, before opening nested viewers.
        auto* service_layout=qobject_cast<QVBoxLayout*>(services.layout());
        auto* inspection_controls=services.findChild<QHBoxLayout*>(QStringLiteral("serviceInspectionControls"));
        auto* result_controls=services.findChild<QHBoxLayout*>(QStringLiteral("serviceResultControls"));
        auto* history_status=services.findChild<QLabel*>(QStringLiteral("softwareHistoryStatus"));
        auto* layout_services=services.findChild<QTableWidget*>(QStringLiteral("serviceObservations"));
        auto* layout_candidates=services.findChild<QTableWidget*>(QStringLiteral("applicabilityResults"));
        auto* layout_ads=services.findChild<QPlainTextEdit*>(QStringLiteral("deviceAdvertisements"));
        check(service_layout&&inspection_controls&&result_controls&&history_status&&layout_services&&layout_candidates&&layout_ads);
        check(inspection_controls->count()==4&&inspection_controls->itemAt(0)->widget()==services.findChild<QPushButton*>(QStringLiteral("inspectServices")));
        check(inspection_controls->itemAt(1)->widget()==services.findChild<QPushButton*>(QStringLiteral("stopServiceInspection")));
        check(inspection_controls->itemAt(2)->widget()==history_button&&inspection_controls->itemAt(3)->widget()==history_status);
        check(inspection_controls->stretch(3)==1&&history_status->wordWrap()&&status_tone(history_status)==StatusTone::notice);
        check(history_button->sizePolicy().horizontalPolicy()==QSizePolicy::Fixed);
        check(service_layout->itemAt(service_layout->count()-1)->layout()==result_controls);
        check(result_controls->count()==2&&result_controls->stretch(0)==1&&result_controls->stretch(1)==1&&result_controls->spacing()==8);
        check(result_controls->itemAt(0)->widget()==services.findChild<QPushButton*>(QStringLiteral("viewMatchCriteria")));
        check(result_controls->itemAt(1)->widget()==services.findChild<QPushButton*>(QStringLiteral("researchDeviceRemediation")));
        check(service_layout->stretch(service_layout->indexOf(layout_services))==1&&service_layout->stretch(service_layout->indexOf(layout_candidates))==1);
        check(service_layout->stretch(service_layout->indexOf(layout_ads))==0&&layout_ads->sizePolicy().verticalPolicy()==QSizePolicy::Fixed&&layout_ads->minimumHeight()==layout_ads->maximumHeight()&&layout_ads->minimumHeight()>=75);
        for(auto* button:services.findChildren<QPushButton*>())check(button->text()!=QStringLiteral("Close"));
        services.resize(1160,820); services.show(); QApplication::processEvents();
        check(std::abs(result_controls->itemAt(0)->widget()->width()-result_controls->itemAt(1)->widget()->width())<=1);
        check(layout_services->viewport()->height()>0&&layout_candidates->viewport()->height()>0);
        auto* assessment_note=services.findChild<QLabel*>(QStringLiteral("deviceAssessmentDescription"));
        auto* layout_browse=services.findChild<QPushButton*>(QStringLiteral("browseDeviceAdvertisements"));
        auto* layout_dictionary=services.findChild<QPushButton*>(QStringLiteral("chooseDeviceCpe"));
        check(assessment_note&&layout_browse&&layout_dictionary);
        const auto check_preview_geometry=[&]{
            service_layout->activate(); QApplication::processEvents();
            check(layout_ads->height()==layout_ads->minimumHeight());
            check(layout_ads->viewport()->height()>=layout_ads->fontMetrics().lineSpacing());
            check(layout_browse->geometry().bottom()<layout_ads->geometry().top());
            check(layout_ads->geometry().bottom()<assessment_note->geometry().top());
            check(assessment_note->geometry().bottom()<layout_dictionary->geometry().top());
            check(layout_services->viewport()->height()>0&&layout_candidates->viewport()->height()>0);
        };
        check_preview_geometry();
        const auto initial_ads=layout_ads->toPlainText();
        const auto preview_height=layout_ads->height();
        const auto synthetic_ads=QStringLiteral("Synthetic DNS-SD evidence, no network request.\n").repeated(40);
        status_message(layout_ads,StatusTone::success,synthetic_ads);
        check_preview_geometry();
        check(layout_ads->toPlainText()==synthetic_ads&&layout_ads->verticalScrollBar()->maximum()>0);
        services.resize(1000,700); check_preview_geometry();
        check(layout_ads->height()==preview_height&&layout_ads->verticalScrollBar()->maximum()>0);
        status_message(layout_ads,StatusTone::notice,initial_ads);
        services.resize(1160,820); check_preview_geometry();
        std::cout<<"DNS-SD preview height, scrolling and non-overlapping assessment description: PASS\n";
        const auto initial_history_status=status_plain_text(history_status);
        status_message(history_status,StatusTone::success,QStringLiteral("Completed TCP inspection saved to historical inventory."));
        QApplication::processEvents();
        check(status_tone(history_status)==StatusTone::success&&inspection_controls->itemAt(3)->widget()==history_status);
        status_message(history_status,StatusTone::notice,initial_history_status);
        QKeyEvent escape(QEvent::KeyPress,Qt::Key_Escape,Qt::NoModifier);
        QApplication::sendEvent(&services,&escape);check(!services.isVisible()&&services.result()==QDialog::Rejected);
        services.show(); QApplication::processEvents(); check(services.close()&&!services.isVisible());
        std::cout<<"Compact inspector controls, expanding tables and Escape dismissal: PASS\n";
        QTimer::singleShot(0,&services,[&]{
            auto* history_table=services.findChild<QTableWidget*>(QStringLiteral("softwareHistoryRows"));
            auto* historical_product=services.findChild<QPushButton*>(QStringLiteral("researchHistoricalProduct"));
            check(history_table&&historical_product&&history_table->rowCount()==1);
            check(history_table->contextMenuPolicy()==Qt::CustomContextMenu&&history_table->selectionBehavior()==QAbstractItemView::SelectRows);
            check(history_table->item(0,8)->text()==QStringLiteral("9.2p1"));
            history_table->setCurrentCell(0,0);check(historical_product->isEnabled());historical_product->click();
        });
        history_button->click();
        check(services.findChild<QLineEdit*>(QStringLiteral("cpeVersion"))->text()==QStringLiteral("9.2p1"));
        std::cout << "Offline historical software viewer and explicit product selection: PASS\n";
        auto* service_table=services.findChild<QTableWidget*>(QStringLiteral("serviceObservations"));
        auto* candidate_table=services.findChild<QTableWidget*>(QStringLiteral("applicabilityResults"));
        auto* assess=services.findChild<QPushButton*>(QStringLiteral("assessLocalCves"));
        auto* research=services.findChild<QPushButton*>(QStringLiteral("researchDeviceCve"));
        auto* browse_button=services.findChild<QPushButton*>(QStringLiteral("browseDeviceAdvertisements"));
        auto* ads=services.findChild<QPlainTextEdit*>(QStringLiteral("deviceAdvertisements"));
        check(browse_button&&ads&&ads->toPlainText().startsWith(QStringLiteral("No lookup performed")));
        check(service_table&&candidate_table&&assess&&research&&service_table->rowCount()==1&&candidate_table->rowCount()==0);
        for(auto* table:{service_table,candidate_table}) check(table->contextMenuPolicy()==Qt::CustomContextMenu&&table->selectionBehavior()==QAbstractItemView::SelectRows);
        service_table->setCurrentCell(0,0); service_table->cellClicked(0,0);
        assess->click(); cve_timeout.restart();
        while(!assess->isEnabled()&&cve_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(assess->isEnabled()&&candidate_table->rowCount()==1&&candidate_table->item(0,0)->text()==QStringLiteral("CVE-2025-99999")&&candidate_table->item(0,1)->text().contains(QStringLiteral("Potential")));
        auto* prepare_index=services.findChild<QPushButton*>(QStringLiteral("prepareCveProductIndex"));
        auto* assessment_status=services.findChild<QLabel*>(QStringLiteral("deviceAssessmentStatus"));
        check(prepare_index&&assessment_status&&assessment_status->text().contains(QStringLiteral("Catalog scan"))&&status_tone(assessment_status)==StatusTone::warning&&assessment_status->text().contains(QStringLiteral("Prepare / refresh")));
        QTimer::singleShot(0,&services,[&]{auto* box=services.findChild<QMessageBox*>();check(box&&box->button(QMessageBox::No));box->button(QMessageBox::No)->click();});
        prepare_index->click();check(candidate_table->rowCount()==1&&prepare_index->isEnabled());
        QTimer::singleShot(0,&services,[&]{auto* box=services.findChild<QMessageBox*>();check(box&&box->button(QMessageBox::Yes));box->button(QMessageBox::Yes)->click();});
        prepare_index->click();cve_timeout.restart();
        while(!prepare_index->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(prepare_index->isEnabled()&&assessment_status->text().contains(QStringLiteral("Product index ready"))&&status_tone(assessment_status)==StatusTone::success);
        assess->click();cve_timeout.restart();
        while(!assess->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(assess->isEnabled()&&assessment_status->text().contains(QStringLiteral("Indexed lookup"))&&candidate_table->rowCount()==1&&candidate_table->item(0,0)->text()==QStringLiteral("CVE-2025-99999"));
        std::cout<<"Offline product index approval, preparation and indexed assessment: PASS\n";
        auto* product_research=services.findChild<QPushButton*>(QStringLiteral("researchProductCves"));
        auto* criteria_detail=services.findChild<QPushButton*>(QStringLiteral("viewMatchCriteria"));
        check(product_research&&criteria_detail);
        services.findChild<QLineEdit*>(QStringLiteral("cpeVersion"))->clear();
        assess->click();check(candidate_table->rowCount()==0&&assessment_status->text().contains(QStringLiteral("exact version")));
        product_research->click();cve_timeout.restart();
        while(!product_research->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(product_research->isEnabled()&&candidate_table->rowCount()==1&&candidate_table->item(0,1)->text().contains(QStringLiteral("applicability undetermined"))&&assessment_status->text().contains(QStringLiteral("Indexed lookup")));
        candidate_table->setCurrentCell(0,0);check(criteria_detail->isEnabled());
        QTimer::singleShot(0,&services,[&]{auto* criteria_text=services.findChild<QPlainTextEdit*>(QStringLiteral("matchCriteriaDetails"));check(criteria_text&&criteria_text->toPlainText().contains(QStringLiteral("00000000-0000-4000-8000-000000000010"))&&criteria_text->toPlainText().contains(QStringLiteral("version not evaluated")));auto* dialog=qobject_cast<QDialog*>(criteria_text->window());check(dialog);dialog->accept();});
        criteria_detail->click();
        auto* remediation_button=services.findChild<QPushButton*>(QStringLiteral("researchDeviceRemediation")); check(remediation_button&&remediation_button->isEnabled());
        // Modal report uses a background local read; poll until the report is rendered, with a finite escape deadline.
        QTimer report_poll; QElapsedTimer report_deadline; report_deadline.start();
        QObject::connect(&report_poll,&QTimer::timeout,&services,[&]{
            auto* view=services.findChild<QPlainTextEdit*>(QStringLiteral("remediationEvidence"));
            if(view&&!view->toPlainText().isEmpty()) {check(view->toPlainText().contains(QStringLiteral("applicability undetermined"))&&view->toPlainText().contains(QStringLiteral("DEFENSIVE NEXT STEPS"))); auto* dlg=qobject_cast<QDialog*>(view->window());check(dlg);dlg->accept();}
            else check(report_deadline.elapsed()<=5000);
        }); report_poll.start(25); remediation_button->click(); report_poll.stop();
        std::cout<<"Offline remediation view and selected applicability context: PASS\n";
        auto changed_json=json; changed_json.replace("2025-01-02T00:00:00.000","2025-01-03T00:00:00.000");
        check(cve::import_page(intel.filePath(QStringLiteral("cve.sqlite")).toStdString(),changed_json.toStdString()).changed==1);
        product_research->click();cve_timeout.restart();
        while(!product_research->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(product_research->isEnabled()&&status_tone(assessment_status)==StatusTone::warning&&assessment_status->text().contains(QStringLiteral("Prepare / refresh")));
        QTimer::singleShot(0,&services,[&]{auto* box=services.findChild<QMessageBox*>();check(box&&box->button(QMessageBox::Yes));box->button(QMessageBox::Yes)->click();});
        prepare_index->click();cve_timeout.restart();
        while(!prepare_index->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(prepare_index->isEnabled()&&status_tone(assessment_status)==StatusTone::success);
        product_research->click();cve_timeout.restart();
        while(!product_research->isEnabled()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(product_research->isEnabled()&&candidate_table->rowCount()==1&&assessment_status->text().contains(QStringLiteral("Indexed lookup"))&&status_tone(assessment_status)==StatusTone::success);
        std::cout<<"Dirty index orange warning and successful incremental refresh: PASS\n";
        std::cout<<"Offline product-only assessment and criteria context: PASS\n";
        candidate_table->setCurrentCell(0,0); check(research->isEnabled()); research->click();
        check(services.research_id()==QStringLiteral("CVE-2025-99999"));
        check(cves.show_cve(services.research_id())); cve_timeout.restart();
        while(!import->isEnabled()&&cve_timeout.elapsed()<5000) {QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);}
        check(import->isEnabled()&&catalog->rowCount()==1&&catalog->item(0,0)->text()==QStringLiteral("CVE-2025-99999"));
        std::cout << "Offline selected-service applicability and local CVE navigation: PASS\n";

        // Exercise production retry scheduling and Stop without issuing a network request.
        cves.bulk_=true; cves.bulk_offset_=0; cves.bulk_count_=500; cves.set_busy(true);
        check(cves.retry_bulk_page(true,true,0,QStringLiteral("Synthetic timeout")));
        check(cves.bulk_timer_.isActive() && cves.reply_==nullptr && cves.bulk_offset_==0 && cves.bulk_count_==250 && cves.bulk_retries_==1 && cves.request_wait_ms()>0);
        check(cves.status_->text().contains(QStringLiteral("Retry 1/3"))&&status_tone(cves.status_)==StatusTone::warning);
        cves.stop_button_->click();
        check(!cves.bulk_ && !cves.bulk_timer_.isActive() && cves.reply_==nullptr && cves.offset_->value()==0 && cves.request_wait_ms()>0);
        cve_timeout.restart();
        while(!import->isEnabled()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(import->isEnabled() && catalog->rowCount()==1);
        // Deliver an already-received page through the production import/commit path.
        cves.bulk_=true; cves.bulk_offset_=0; cves.set_busy(true); cves.start_import(json,0,250);
        cve_timeout.restart();
        while(!import->isEnabled()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(import->isEnabled() && !cves.bulk_ && cves.bulk_retries_==0 && cves.offset_->value()==1 && catalog->rowCount()==1 && !cves.bulk_timer_.isActive());
        std::cout << "Offline NVD retry scheduling, Stop, commit-only continuation and cooldown: PASS\n";
        // Simulate already-received pages through production completion; no real requests.
        const auto catalog_path=intel.filePath(QStringLiteral("cve.sqlite")).toStdString();
        check(!cves.auto_sync_->isChecked()&&!dictionary.auto_sync_->isChecked()&&cves.sync_days_->value()==1&&dictionary.sync_days_->value()==1);
        check(!cves.schedule_timer_.isActive()&&!dictionary.schedule_timer_.isActive());
        cves.sync_days_->setValue(3);check(dictionary.sync_days_->value()==1);
        const auto old_coverage=QStringLiteral("2025-01-01T00:00:00.000Z");
        check(cve::save_sync_checkpoint(catalog_path,false,old_coverage.toStdString()).empty());
        const auto old_checkpoint=cve::sync_checkpoint(catalog_path,false).utc;
        const auto start=QDateTime::fromString(old_coverage,Qt::ISODateWithMs);
        cves.modified_=true;cves.bulk_=true;cves.sync_target_=start.addDays(250);cves.sync_window(start.addDays(-2));
        const auto first_end=QDateTime::fromString(cves.modified_end_,Qt::ISODateWithMs);
        check(first_end==start.addDays(117)&&cves.bulk_offset_==0);
        cves.set_busy(true);CvePage::request_clock_.start();cves.start_import(json,0,500);
        cve_timeout.restart();while(cves.job_.valid()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(cves.bulk_&&cves.bulk_timer_.isActive()&&cves.reply_==nullptr&&QDateTime::fromString(cves.modified_start_,Qt::ISODateWithMs)==first_end);
        check(cve::sync_checkpoint(catalog_path,false).utc==old_checkpoint);
        cves.stop_button_->click();cve_timeout.restart();while(cves.busy_&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!cves.bulk_&&cve::sync_checkpoint(catalog_path,false).utc==old_checkpoint);
        cves.modified_=true;cves.bulk_=true;cves.sync_target_=start.addDays(1);cves.sync_window(start.addDays(-2));cves.set_busy(true);
        cves.start_import(json,0,500);cve_timeout.restart();while(cves.busy_&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!cves.bulk_&&cve::sync_checkpoint(catalog_path,false).utc=="2025-01-02T00:00:00.000000"&&status_tone(cves.status_)==StatusTone::success);
        std::cout<<"Offline sync window splitting, Stop, complete checkpoint and independent intervals: PASS\n";
        const auto schedule_settings=intel.filePath(QStringLiteral("sync-settings.ini"));
        { Storage schedule_config(false,128,schedule_settings); check(schedule_config.configuration_ok()); }
        check(cve::save_sync_checkpoint(cpe_path.toStdString(),true,QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs).toStdString()).empty());
        {
            CvePage scheduled(cpe_path,nullptr,CvePage::Catalog::cpe,{},schedule_settings);
            check(!scheduled.auto_sync_->isChecked()&&!scheduled.schedule_timer_.isActive());
            scheduled.sync_days_->setValue(4);
            QTimer::singleShot(0,&scheduled,[&]{auto* box=scheduled.findChild<QMessageBox*>();check(box&&box->button(QMessageBox::No));box->button(QMessageBox::No)->click();});
            scheduled.auto_sync_->setChecked(true);check(!scheduled.auto_sync_->isChecked()&&!scheduled.schedule_timer_.isActive());
            QTimer::singleShot(0,&scheduled,[&]{auto* box=scheduled.findChild<QMessageBox*>();check(box&&box->button(QMessageBox::Yes));box->button(QMessageBox::Yes)->click();});
            scheduled.auto_sync_->setChecked(true);check(scheduled.auto_sync_->isChecked()&&scheduled.schedule_timer_.isActive()&&!scheduled.bulk_&&!scheduled.reply_);
        }
        {
            CvePage restored_schedule(cpe_path,nullptr,CvePage::Catalog::cpe,{},schedule_settings);
            check(restored_schedule.sync_days_->value()==4&&restored_schedule.auto_sync_->isChecked()&&restored_schedule.schedule_timer_.isActive());
            restored_schedule.auto_sync_->setChecked(false);check(!restored_schedule.schedule_timer_.isActive());
        }
        {
            CvePage restored_off(cpe_path,nullptr,CvePage::Catalog::cpe,{},schedule_settings);
            check(!restored_off.auto_sync_->isChecked()&&restored_off.sync_days_->value()==4&&!restored_off.schedule_timer_.isActive());
        }
        {
            QSettings invalid_schedule(schedule_settings,QSettings::IniFormat);
            invalid_schedule.setValue(QStringLiteral("cpeSyncDaysEnabled"),QStringLiteral("malformed"));invalid_schedule.sync();
        }
        {
            CvePage refused_schedule(cpe_path,nullptr,CvePage::Catalog::cpe,{},schedule_settings);
            check(!refused_schedule.auto_sync_->isChecked()&&!refused_schedule.schedule_timer_.isActive()&&!refused_schedule.reply_);
        }
        std::cout<<"Offline schedule consent, persistence, revocation and malformed configuration refusal: PASS\n";

        const auto stix_path=intel.filePath(QStringLiteral("attack.json"));
        QFile stix(stix_path); check(stix.open(QIODevice::WriteOnly));
        const QByteArray bundle=R"JSON({"type":"bundle","id":"bundle--fixture","objects":[{"type":"x-mitre-collection","spec_version":"2.1","id":"x-mitre-collection--fixture","name":"Enterprise ATT&CK","x_mitre_version":"20.1","x_mitre_contents":[{"object_ref":"attack-pattern--fixture"}]},{"type":"attack-pattern","spec_version":"2.1","id":"attack-pattern--fixture","name":"Synthetic network discovery","description":"Offline ATT&CK fixture only","external_references":[{"source_name":"mitre-attack","external_id":"T1046"}]}]})JSON";
        check(stix.write(bundle)==bundle.size()); stix.close();
        AttackPage attack(intel.filePath(QStringLiteral("attack.sqlite")));
        auto* attack_table=attack.findChild<QTableWidget*>(QStringLiteral("attackCatalog"));
        auto* attack_import=attack.findChild<QPushButton*>(QStringLiteral("importAttack"));
        auto* attack_detail=attack.findChild<QPlainTextEdit*>(QStringLiteral("attackDetail"));
        check(attack_table&&attack_import&&attack_detail&&attack_import->isEnabled());
        attack.import_file(stix_path); cve_timeout.restart();
        while(!attack_import->isEnabled()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(attack_import->isEnabled()&&attack_table->rowCount()==1&&attack_table->item(0,0)->text()==QStringLiteral("T1046"));
        attack.show_technique(QStringLiteral("T1046")); cve_timeout.restart();
        while(!attack_import->isEnabled()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(attack_import->isEnabled()&&attack_table->rowCount()==1);
        attack_table->setCurrentCell(0,0); cve_timeout.restart();
        check(attack_import->isEnabled()&&attack_table->isEnabled());
        while(attack_detail->toPlainText().isEmpty()&&cve_timeout.elapsed()<5000) { QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10); }
        check(attack_import->isEnabled()&&attack_detail->toPlainText().contains(QStringLiteral("Offline ATT&CK fixture only")));
        std::cout << "Offline ATT&CK collection import and technique research GUI: PASS\n";
        QPlainTextEdit preview;
        SourceDetailLoader loader; loader.bind(&preview);
        loader.request(QStringLiteral("first"),[]{return SourceDetailLoader::Result{QStringLiteral("obsolete"),{}};});
        loader.request(QStringLiteral("second"),[]{return SourceDetailLoader::Result{QStringLiteral("intermediate"),{}};});
        loader.request(QStringLiteral("third"),[]{return SourceDetailLoader::Result{QStringLiteral("latest"),{}};});
        cve_timeout.restart();
        while(loader.pending()&&cve_timeout.elapsed()<5000){
            QCoreApplication::processEvents(QEventLoop::AllEvents,25); QThread::msleep(10);
            check(preview.toPlainText().isEmpty()||preview.toPlainText()==QStringLiteral("latest"));
        }
        check(!loader.pending()&&preview.toPlainText()==QStringLiteral("latest"));
        loader.request(QStringLiteral("third"),[]{return SourceDetailLoader::Result{QStringLiteral("unexpected reload"),{}};});
        check(!loader.pending()&&preview.toPlainText()==QStringLiteral("latest"));
        loader.request(QStringLiteral("obsolete"),[]{return SourceDetailLoader::Result{QStringLiteral("must not display"),{}};});
        loader.invalidate(); cve_timeout.restart();
        while(loader.pending()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!loader.pending()&&preview.toPlainText().isEmpty());
        loader.request(QStringLiteral("error"),[]{return SourceDetailLoader::Result{{},QStringLiteral("read failed")};});
        cve_timeout.restart();
        while(loader.pending()&&cve_timeout.elapsed()<5000){QCoreApplication::processEvents(QEventLoop::AllEvents,25);QThread::msleep(10);}
        check(!loader.pending()&&preview.toPlainText()==QStringLiteral("read failed")&&status_tone(&preview)==StatusTone::error);
        std::cout<<"Intelligence selection stays interactive, latest detail wins and stale reads are discarded: PASS\n";

    }
};
}
int main(int argc, char** argv) {
    std::cout << std::unitbuf; // retain completed regression milestones even if a later assertion aborts
    QApplication app(argc, argv);
    ks::install_network_proxy_policy();
    ks::WindowTest::run();
    std::cout << "Numeric map ordering, reset, gateway layout and completed sweep changes: PASS\n";
}
