// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "alerts_page.hpp"
#include "rule_dialog.hpp"
#include "table_copy_menu.hpp"
#include "alert_history.hpp"
#include "observation_research.hpp"
#include "normalized_dialog.hpp"
#include "incident_evidence_dialog.hpp"
#include "incident_timeline_dialog.hpp"
#include "incident_report_dialog.hpp"
#include <QCheckBox>
#include <QInputDialog>
#include <QMessageBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QApplication>
#include <QDateTime>
#include <QTimeZone>
#include <QDir>
#include <QFileInfo>
#include <QHeaderView>
#include <QFont>
#include <QStringList>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QFontMetrics>
#include <QFormLayout>
#include <QSignalBlocker>
#include <QStorageInfo>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <chrono>
#include <exception>
namespace ks {
namespace {
QString ip_text(const Address& ip) { return QString::fromStdString(address_text(ip)); }
QString utc(std::int64_t us) { return QDateTime::fromSecsSinceEpoch(us / 1000000, QTimeZone::utc()).toString(QStringLiteral("yyyy-MM-dd HH:mm:ss 'UTC'")); }
QString number_text(std::uint64_t n) { return QString::number(static_cast<qulonglong>(n)); }
}
void AlertsPage::show_live_alerts() {
    QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Continuous defensive alerts")); dialog.resize(1150,650);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Session-local review observations from approved capture, independent of raw recording and live Traffic. Threshold crossings use fixed session-relative windows (1 minute, 15 minutes for recurrence, 5 minutes for same-source TCP or UDP discovery correlation). DNS response rules require separate metadata consent; disabling it clears DNS alerts. IDs are temporary, not saved packet IDs. No match is not a clean-network guarantee; correlated behavior is not proof of attack."),&dialog);
    note->setWordWrap(true); layout->addWidget(note);
    auto* status=new QLabel(&dialog); status->setWordWrap(true); status->setObjectName(QStringLiteral("continuousAlertStatus")); layout->addWidget(status);
    auto* table=new QTableWidget(0,8,&dialog); table->setObjectName(QStringLiteral("continuousAlertTable")); install_table_copy_menu(table);
    table->setHorizontalHeaderLabels({QStringLiteral("Alert ID"),QStringLiteral("Rule (review)"),QStringLiteral("Source"),QStringLiteral("Example destination"),QStringLiteral("VLAN"),QStringLiteral("Transport"),QStringLiteral("Threshold count"),QStringLiteral("Evidence time (ms)")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setAlternatingRowColors(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table->horizontalHeader()->setStretchLastSection(true); table->setColumnWidth(1,290); table->setColumnWidth(2,150); table->setColumnWidth(3,150); layout->addWidget(table,1);
    auto* details=new QPlainTextEdit(&dialog); details->setObjectName(QStringLiteral("continuousAlertDetails")); details->setReadOnly(true); details->setMinimumHeight(100); layout->addWidget(details);
    auto* refresh_button=new QPushButton(QStringLiteral("Refresh now"),&dialog); refresh_button->setObjectName(QStringLiteral("refreshContinuousAlerts")); layout->addWidget(refresh_button);
    auto* vulnerability=new QPushButton(QStringLiteral("Research local vulnerability context..."),&dialog); vulnerability->setObjectName(QStringLiteral("researchLiveVulnerability")); layout->addWidget(vulnerability);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Close,&dialog); layout->addWidget(buttons); connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    DetectionSnapshot displayed;
    const auto evidence_text=[](const LiveEvidence& evidence) {
        return QStringLiteral("%1 %2 at %3 ms: %4 → %5, destination port %6")
            .arg(evidence.application?QStringLiteral("Application observation"):QStringLiteral("Accepted packet ordinal"),number_text(evidence.observation),number_text(evidence.elapsed_ms),ip_text(evidence.source),ip_text(evidence.destination),QString::number(evidence.port));
    };
    const auto select=[&] {
        const int row=table->currentRow();
        vulnerability->setEnabled(false);
        if (row<0 || static_cast<std::size_t>(row)>=displayed.rows.size()) {details->clear(); return;}
        const auto& alert=displayed.rows[static_cast<std::size_t>(row)];
        vulnerability->setEnabled(alert.rule!=LiveRule::dns_rcode&&!capture_session_id_.isEmpty()&&capture_started_ms_>0&&displayed.counters.epoch==capture_epoch_);
        auto text=QStringLiteral("%1 · threshold count %2 (at crossing, not a running total).\n%3\n%4")
            .arg(QString::fromLatin1(live_rule_title(alert.rule)),QString::number(alert.count),evidence_text(alert.first),evidence_text(alert.last));
        text+=QStringLiteral("\nRule %1 v1").arg(QString::fromLatin1(definition(rule_id(alert.rule)).key));
        if (alert.constituent_a) text+=QStringLiteral("\nConstituent alert IDs %1 and %2 (examples above in the same order); overlapping evidence, not independent attacks. Examples retained even if constituent rows are evicted.").arg(number_text(alert.constituent_a),number_text(alert.constituent_b));
        if (alert.rule==LiveRule::dns_rcode) text+=QStringLiteral("\nReported base RCODE %1; distinct case-insensitive names. Names not displayed; TCP is a segment hint.").arg(alert.rcode);
        details->setPlainText(text);
    };
    connect(table,&QTableWidget::itemSelectionChanged,&dialog,select);
    connect(vulnerability,&QPushButton::clicked,&dialog,[&]{
        const int row=table->currentRow();if(row<0||static_cast<std::size_t>(row)>=displayed.rows.size())return;
        const auto snap=detection_->counters();if(snap.epoch!=displayed.counters.epoch||snap.epoch!=capture_epoch_||capture_session_id_.isEmpty())return;
        const auto alert=displayed.rows[static_cast<std::size_t>(row)];if(alert.rule==LiveRule::dns_rcode)return;
        const auto at=observation_time(capture_started_ms_,alert.last.elapsed_ms);
        show_observation_research(&dialog,storage_,{alert.last.source,alert.last.destination,alert.last.vlan,at.value_or(0)},
            QStringLiteral("Live session %1 · alert %2 · %3 · accepted packet ordinal %4 (session-relative; reference UTC derived from session start)").arg(capture_session_id_,number_text(alert.id),QString::fromLatin1(live_rule_title(alert.rule)),number_text(alert.last.observation)));
    });
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized live alert..."),&dialog);layout->insertWidget(layout->count()-1,normalized);
    connect(normalized,&QPushButton::clicked,&dialog,[&]{
        const int row=table->currentRow();if(table->selectedItems().isEmpty()||row<0||static_cast<std::size_t>(row)>=displayed.rows.size()||capture_session_id_.isEmpty())return;
        const auto snap=detection_->snapshot();if(snap.counters.epoch!=capture_epoch_||snap.counters.epoch!=displayed.counters.epoch)return;
        const auto id=displayed.rows[static_cast<std::size_t>(row)].id;const auto found=std::find_if(snap.rows.begin(),snap.rows.end(),[&](const auto& a){return a.id==id;});
        // DNS alerts are deliberately excluded from GUI normalization (no separate consent proof here).
        if(found!=snap.rows.end())show_normalized(&dialog,events::alert(*found,capture_session_id_.toStdString(),capture_started_ms_,false));else show_normalized(&dialog,{});
    });
    bool initialized=false;
    const auto refresh=[&] {
        if (QApplication::activePopupWidget()) return;
        auto snap=detection_->snapshot(); const auto& counters=snap.counters;
        status_message(status,counters.group_refused||counters.correlation_refused||counters.evicted?StatusTone::warning:counters.active?StatusTone::success:StatusTone::notice,
            QStringLiteral("%1 · Accepted %2 · Evaluated transport %3 · Eligible DNS %4 · Emitted %5 · Retained %6 / 256 · Evicted %7 · DNS cleared %8 · Group admission refusals %9 · Correlation admission refusals %10")
            .arg(counters.active?QStringLiteral("Capture active"):QStringLiteral("Capture inactive / last session"),number_text(counters.accepted),number_text(counters.evaluated),number_text(counters.dns_evaluated),number_text(counters.emitted),number_text(counters.retained),number_text(counters.evicted),number_text(counters.cleared),number_text(counters.group_refused)).arg(number_text(counters.correlation_refused)) + (capture_session_id_.isEmpty()?QString{}:QStringLiteral("\nCapture session: ")+capture_session_id_));
        if (initialized && counters.epoch==displayed.counters.epoch && counters.emitted==displayed.counters.emitted && counters.cleared==displayed.counters.cleared) return;
        const auto selected=initialized && counters.epoch==displayed.counters.epoch && table->currentRow()>=0 && table->item(table->currentRow(),0)?table->item(table->currentRow(),0)->text():QString{};
        displayed=std::move(snap); initialized=true;
        table->setUpdatesEnabled(false);
        { const QSignalBlocker block(table);
          table->setRowCount(static_cast<int>(displayed.rows.size())); int selected_row=-1;
          for (std::size_t idx=0;idx<displayed.rows.size();++idx) {
              const auto& alert=displayed.rows[idx]; const auto& example=alert.last; const auto id=number_text(alert.id);
              const QStringList values{id,QString::fromLatin1(live_rule_title(alert.rule)),ip_text(example.source),ip_text(example.destination),example.vlan?QString::number(example.vlan):QStringLiteral("Untagged"),example.transport==6u?QStringLiteral("TCP"):QStringLiteral("UDP"),QString::number(alert.count),number_text(example.elapsed_ms)};
              for (int col=0;col<values.size();++col) {auto* cell=table->item(static_cast<int>(idx),col); if (!cell) {cell=new QTableWidgetItem; table->setItem(static_cast<int>(idx),col,cell);} cell->setText(values.at(col));}
              if (id==selected) selected_row=static_cast<int>(idx);
          }
          if (selected_row>=0) {table->setCurrentCell(selected_row,0); table->selectRow(selected_row);} else {table->clearSelection(); table->setCurrentItem(nullptr);}
        }
        table->setUpdatesEnabled(true); select();
    };
    QTimer timer; timer.setInterval(1000); connect(&timer,&QTimer::timeout,&dialog,refresh); connect(refresh_button,&QPushButton::clicked,&dialog,refresh);
    refresh(); timer.start(); dialog.exec(); timer.stop();
}
bool AlertsPage::history_requested() const { return history_consent_->isChecked(); }
void AlertsPage::prepare_history_session(const QString& id,qint64 started_ms) {
    pending_started_ms_=started_ms;
    detection_->configure_policy(storage_.rule_policy);
    detection_->configure_history(history_requested()?id.toStdString():std::string{},started_ms);
}
void AlertsPage::flush_history(bool final) {
    // A single GUI consumer; the capture worker only enqueues small summaries.
    if(storage_.notice&&!capture_session_id_.isEmpty()){
        const auto snap=detection_->snapshot();
        if(snap.counters.epoch==capture_epoch_){const auto count=notice_cursor_.consume(snap);if(count)storage_.notice(notices::Kind::live_review,count);}
    }
    const bool previously_failed=!history_error_.isEmpty();
    const auto iterations=final?ContinuousDetection::history_limit/ContinuousDetection::history_batch_limit:1u;
    for (std::size_t idx=0;idx<iterations;++idx) {
        const auto batch=detection_->history_batch();
        if (batch.empty()) break;
        const auto path=storage_.alert_history_path(true);
        std::string error;
        if (path.isEmpty() || !append_alert_history(path.toUtf8().toStdString(),batch,error)) {
            history_error_=path.isEmpty()?QStringLiteral("History storage unavailable or below reserve"):QString::fromStdString(error); break;
        }
        detection_->acknowledge_history(batch.size()); history_error_.clear();
        if(storage_.notice)storage_.notice(notices::Kind::committed_review,static_cast<std::int64_t>(batch.size()));
    }
    if(previously_failed!=!history_error_.isEmpty())storage_.audit_event(history_error_.isEmpty()?audit::Kind::history_recovered:audit::Kind::history_fault);
    const auto counts=detection_->history_stats();
    status_message(history_status_,!history_error_.isEmpty()||counts.refused?StatusTone::warning:StatusTone::notice,
        QStringLiteral("History since launch: %1 committed · %2 pending / 512 · %3 refused. %4")
            .arg(number_text(counts.committed),number_text(counts.pending),number_text(counts.refused),history_error_));
}
void AlertsPage::show_history() {
    QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("Persistent alert history and incidents")); dialog.resize(1250,700);
    auto* layout=new QVBoxLayout(&dialog);
    auto* note=new QLabel(QStringLiteral("Locally stored transport review alerts only. Incident state, severity, ownership and description are operator case decisions, not proof of compromise; case-field edits are saved to the retained history and recorded in the operational journal. IDs and evidence ordinals belong to the original session, not saved Traffic. Open incidents hold automatic raw deletion; indexed metadata is not pinned. Limit 4096 alerts; active incidents protected. Explicit deletion of alert-only or resolved rows also removes their transition history. Up to 64 most recent transitions per incident; no automatic deletion of alert rows."),&dialog);
    note->setWordWrap(true);layout->addWidget(note);
    auto* status=new QLabel(&dialog); status->setWordWrap(true); status->setObjectName(QStringLiteral("alertHistoryStatus"));layout->addWidget(status);
    auto* table=new QTableWidget(0,10,&dialog);table->setObjectName(QStringLiteral("alertHistoryTable"));install_table_copy_menu(table);
    table->setHorizontalHeaderLabels({QStringLiteral("History ID"),QStringLiteral("State"),QStringLiteral("Rule (review)"),QStringLiteral("Source"),QStringLiteral("Destination"),QStringLiteral("VLAN"),QStringLiteral("Transport"),QStringLiteral("Session started UTC"),QStringLiteral("Severity"),QStringLiteral("Owner")});
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setAlternatingRowColors(true);table->horizontalHeader()->setStretchLastSection(true);table->setColumnWidth(2,280);layout->addWidget(table,1);
    auto* details=new QPlainTextEdit(&dialog);details->setReadOnly(true);details->setObjectName(QStringLiteral("alertHistoryDetails"));layout->addWidget(details,1);
    auto* controls=new QHBoxLayout;auto* newest=new QPushButton(QStringLiteral("Refresh / newest"),&dialog);auto* older=new QPushButton(QStringLiteral("Older"),&dialog);
    auto* open_button=new QPushButton(QStringLiteral("Open / reopen incident"),&dialog);open_button->setObjectName(QStringLiteral("openHistoryIncident"));
    auto* investigate=new QPushButton(QStringLiteral("Investigating"),&dialog);investigate->setObjectName(QStringLiteral("investigateHistoryIncident"));
    auto* resolve=new QPushButton(QStringLiteral("Resolve"),&dialog);resolve->setObjectName(QStringLiteral("resolveHistoryIncident"));
    auto* remove=new QPushButton(QStringLiteral("Delete selected history"),&dialog);remove->setObjectName(QStringLiteral("deleteHistoryAlert"));
    auto* edit_case=new QPushButton(QStringLiteral("Edit case fields..."),&dialog);edit_case->setObjectName(QStringLiteral("editHistoryCaseFields"));
    auto* evidence=new QPushButton(QStringLiteral("Evidence..."),&dialog);evidence->setObjectName(QStringLiteral("historyEvidence"));
    auto* timeline=new QPushButton(QStringLiteral("Timeline..."),&dialog);timeline->setObjectName(QStringLiteral("historyTimeline"));
    auto* export_report=new QPushButton(QStringLiteral("Export incident report..."),&dialog);export_report->setObjectName(QStringLiteral("historyExportReport"));
    for(auto* button:{newest,older,open_button,investigate,resolve,edit_case,evidence,timeline,export_report,remove}) controls->addWidget(button);
    layout->addLayout(controls);
    auto* vulnerability=new QPushButton(QStringLiteral("Research local vulnerability context..."),&dialog);vulnerability->setObjectName(QStringLiteral("researchHistoryVulnerability"));layout->addWidget(vulnerability);
    auto* prune=new QPushButton(QStringLiteral("Prune oldest 100 alert-only / resolved rows..."),&dialog);layout->addWidget(prune);
    auto* buttons=new QDialogButtonBox(QDialogButtonBox::Close,&dialog);layout->addWidget(buttons);connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    HistoryPage page; std::int64_t cursor=0;
    const auto selected=[&]() -> const HistoryRow* {const auto idx=table->currentRow();return idx>=0&&static_cast<std::size_t>(idx)<page.rows.size()?&page.rows[static_cast<std::size_t>(idx)]:nullptr;};
    const auto select=[&] {
        const auto* row=selected(); const auto state=row?row->state:IncidentState::unassigned;
        vulnerability->setEnabled(row!=nullptr);
        edit_case->setEnabled(row!=nullptr);
        evidence->setEnabled(row!=nullptr);
        timeline->setEnabled(row!=nullptr);
        export_report->setEnabled(row!=nullptr);
        open_button->setEnabled(row&&(state==IncidentState::unassigned||state==IncidentState::resolved||state==IncidentState::investigating));
        investigate->setEnabled(row&&state==IncidentState::open);resolve->setEnabled(row&&(state==IncidentState::open||state==IncidentState::investigating));remove->setEnabled(row&&(state==IncidentState::unassigned||state==IncidentState::resolved));
        if(!row){details->clear();return;}
        auto text=QStringLiteral("Session %1 · alert %2 · threshold %3 · elapsed %4 ms\n%5").arg(QString::fromStdString(row->session),number_text(row->alert_id),QString::number(row->count),number_text(row->elapsed_ms),QString::fromStdString(row->evidence));
        text+=QStringLiteral("\nSeverity %1 · owner %2 · case fields updated %3").arg(QString::fromLatin1(incident_severity_title(row->severity)),row->owner.empty()?QStringLiteral("unassigned"):QString::fromStdString(row->owner),row->updated_ms>0?QDateTime::fromMSecsSinceEpoch(row->updated_ms,QTimeZone::utc()).toString(Qt::ISODateWithMs):QStringLiteral("never"));
        if(!row->description.empty())text+=QStringLiteral("\nDescription: %1").arg(QString::fromStdString(row->description));
        if(row->constituent_a)text+=QStringLiteral("\nConstituent session alert IDs %1 and %2; supporting summaries may be absent or deleted. Overlapping behavior, not independent attacks.").arg(number_text(row->constituent_a),number_text(row->constituent_b));
        std::string error;const auto events=read_incident_events(storage_.alert_history_path().toUtf8().toStdString(),row->key,error);
        text+=QStringLiteral("\nIncident transitions (newest first; %1 retained · case revision %2):").arg(number_text(events.size()),QString::number(static_cast<qlonglong>(row->version)));
        for(const auto& event:events)text+=QStringLiteral("\n%1 · %2 · %3").arg(QString::number(static_cast<qlonglong>(event.sequence)),QDateTime::fromMSecsSinceEpoch(event.at,QTimeZone::utc()).toString(Qt::ISODateWithMs),QString::fromLatin1(incident_state_title(event.state)));
        if(!error.empty())text+=QStringLiteral("\nTransition read error: ")+QString::fromStdString(error);
        std::string evidence_error;const auto associations=read_incident_evidence(storage_.alert_history_path().toUtf8().toStdString(),row->key,evidence_error);
        text+=QStringLiteral("\nEvidence associations: %1").arg(number_text(associations.size()));
        if(!evidence_error.empty())text+=QStringLiteral(" (read error: %1)").arg(QString::fromStdString(evidence_error));
        details->setPlainText(text);
    };
    const auto refresh=[&](std::int64_t before,std::int64_t keep) {
        flush_history();cursor=before;const auto path=storage_.alert_history_path();
        if(path.isEmpty()) {page={};page.error="History storage unavailable";} else if(!QFileInfo::exists(path)) page={};else page=read_alert_history(path.toUtf8().toStdString(),before);
        const QSignalBlocker block(table);table->clearContents();table->setRowCount(static_cast<int>(page.rows.size()));int selected_row=-1;
        for(std::size_t idx=0;idx<page.rows.size();++idx){const auto& row=page.rows[idx];const QStringList values{QString::number(static_cast<qlonglong>(row.key)),QString::fromLatin1(incident_state_title(row.state)),QString::fromStdString(row.rule),QString::fromStdString(row.source),QString::fromStdString(row.destination),row.vlan?QString::number(row.vlan):QStringLiteral("Untagged"),row.transport==6u?QStringLiteral("TCP"):QStringLiteral("UDP"),QDateTime::fromMSecsSinceEpoch(row.started_ms,QTimeZone::utc()).toString(Qt::ISODateWithMs),QString::fromLatin1(incident_severity_title(row.severity)),row.owner.empty()?QStringLiteral("—"):QString::fromStdString(row.owner)};for(int col=0;col<values.size();++col)table->setItem(static_cast<int>(idx),col,new QTableWidgetItem(values.at(col)));if(row.key==keep)selected_row=static_cast<int>(idx);}
        table->clearSelection();table->setCurrentItem(nullptr);if(selected_row>=0){table->setCurrentCell(selected_row,0);table->selectRow(selected_row);}older->setEnabled(page.more&&!page.rows.empty());
        status_message(status,page.error.empty()?StatusTone::notice:StatusTone::error,page.error.empty()?QStringLiteral("%1 rows (up to 200 per page). %2").arg(number_text(page.rows.size()),history_error_):QString::fromStdString(page.error));select();
    };
    const auto transition=[&](IncidentState state) {const auto* row=selected();if(!row)return;const auto key=row->key;std::string error;const auto path=storage_.alert_history_path(true);if(!transition_incident(path.toUtf8().toStdString(),key,row->version,state,QDateTime::currentMSecsSinceEpoch(),error)){status_message(status,StatusTone::error,QString::fromStdString(error));return;}storage_.audit_event(state==IncidentState::open?audit::Kind::incident_open:state==IncidentState::investigating?audit::Kind::incident_investigating:audit::Kind::incident_resolved,key);refresh(cursor,key);};
    connect(table,&QTableWidget::itemSelectionChanged,&dialog,select);connect(newest,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();refresh(0,row?row->key:0);});connect(older,&QPushButton::clicked,&dialog,[&]{if(!page.rows.empty())refresh(page.rows.back().key,0);});
    connect(open_button,&QPushButton::clicked,&dialog,[&]{transition(IncidentState::open);});connect(investigate,&QPushButton::clicked,&dialog,[&]{transition(IncidentState::investigating);});connect(resolve,&QPushButton::clicked,&dialog,[&]{transition(IncidentState::resolved);});
    connect(edit_case,&QPushButton::clicked,&dialog,[&]{
        const auto* row=selected();if(!row)return;const auto retained=*row;
        QDialog editor(&dialog);editor.setObjectName(QStringLiteral("incidentCaseEditor"));editor.setWindowTitle(QStringLiteral("Edit incident case fields"));editor.resize(580,320);
        auto* elayout=new QVBoxLayout(&editor);
        auto* enote=new QLabel(QStringLiteral("Severity, owner and description are operator case decisions saved to the retained alert history; the change is recorded in the operational journal and in the incident timeline with previous and new values. Lifecycle state transitions remain separate, validated and audited. Owner empty means unassigned."),&editor);enote->setWordWrap(true);elayout->addWidget(enote);
        auto* form=new QFormLayout;
        auto* severity_combo=new QComboBox(&editor);severity_combo->setObjectName(QStringLiteral("incidentSeverityCombo"));severity_combo->addItems({QStringLiteral("Low"),QStringLiteral("Medium"),QStringLiteral("High"),QStringLiteral("Critical")});severity_combo->setCurrentIndex(static_cast<int>(retained.severity));
        auto* owner_edit=new QLineEdit(QString::fromStdString(retained.owner),&editor);owner_edit->setObjectName(QStringLiteral("incidentOwnerEdit"));owner_edit->setMaxLength(static_cast<int>(incident_owner_limit));owner_edit->setPlaceholderText(QStringLiteral("Unassigned (empty)"));
        auto* description_edit=new QLineEdit(QString::fromStdString(retained.description),&editor);description_edit->setObjectName(QStringLiteral("incidentDescriptionEdit"));description_edit->setMaxLength(static_cast<int>(incident_description_limit));description_edit->setPlaceholderText(QStringLiteral("Optional single-line case summary"));
        form->addRow(QStringLiteral("Severity"),severity_combo);form->addRow(QStringLiteral("Owner"),owner_edit);form->addRow(QStringLiteral("Description"),description_edit);elayout->addLayout(form);
        auto* error_label=new QLabel(&editor);error_label->setWordWrap(true);error_label->setObjectName(QStringLiteral("incidentCaseError"));elayout->addWidget(error_label);
        auto* ebuttons=new QDialogButtonBox(QDialogButtonBox::Cancel|QDialogButtonBox::Save,&editor);elayout->addWidget(ebuttons);
        connect(ebuttons,&QDialogButtonBox::rejected,&editor,&QDialog::reject);
        connect(ebuttons->button(QDialogButtonBox::Save),&QPushButton::clicked,&editor,[&]{
            const auto severity=static_cast<IncidentSeverity>(severity_combo->currentIndex());
            const auto owner=owner_edit->text().toStdString(),description=description_edit->text().toStdString();
            if(!sigma::valid_text(owner,incident_owner_limit,true)||!sigma::valid_text(description,incident_description_limit,true)){error_label->setText(QStringLiteral("Owner and description must be single-line UTF-8 within their bounds."));return;}
            std::string error;const auto path=storage_.alert_history_path(true);
            if(!update_incident_fields(path.toUtf8().toStdString(),retained.key,retained.version,severity,owner,description,QDateTime::currentMSecsSinceEpoch(),error)){error_label->setText(QString::fromStdString(error));return;}
            storage_.audit_event(audit::Kind::incident_case_updated,retained.key);
            editor.accept();refresh(cursor,retained.key);
        });
        prepare_accessible_dialog(&editor);
        editor.exec();
    });
    connect(evidence,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row)return;const auto retained=*row;show_incident_evidence(&dialog,storage_,retained);select();});
    connect(timeline,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row)return;const auto retained=*row;show_incident_timeline(&dialog,storage_,retained);select();});
    connect(export_report,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row)return;export_incident_report(&dialog,storage_,row->key,status);});
    connect(remove,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row)return;const auto key=row->key,version=row->version;if(QMessageBox::question(&dialog,QStringLiteral("Delete history"),QStringLiteral("Permanently delete this history row and its incident transitions? Other retained evidence is unchanged."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;std::string error;if(!delete_history_row(storage_.alert_history_path(true).toUtf8().toStdString(),key,version,error)){status_message(status,StatusTone::error,QString::fromStdString(error));return;}storage_.audit_event(audit::Kind::history_deleted,key);refresh(cursor,0);});
    connect(prune,&QPushButton::clicked,&dialog,[&]{if(QMessageBox::question(&dialog,QStringLiteral("Prune history"),QStringLiteral("Permanently delete up to 100 oldest alert-only or resolved rows and their transition histories? Open and investigating incidents are protected."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;std::size_t removed{};std::string error;if(!prune_oldest_history(storage_.alert_history_path(true).toUtf8().toStdString(),removed,error)){status_message(status,StatusTone::error,QString::fromStdString(error));return;}storage_.audit_event(audit::Kind::history_pruned,static_cast<std::int64_t>(removed));refresh(0,0);status_message(status,StatusTone::notice,QStringLiteral("Removed %1 eligible rows. %2").arg(number_text(removed),history_error_));});
    connect(vulnerability,&QPushButton::clicked,&dialog,[&]{
        const auto* row=selected();if(!row)return;
        const auto source=parse_address(row->source),destination=parse_address(row->destination);if(!source||!destination)return;
        const auto at=observation_time(row->started_ms,row->elapsed_ms);
        show_observation_research(&dialog,storage_,{*source,*destination,row->vlan,at.value_or(0)},
            QStringLiteral("History ID %1 · session %2 · alert %3 · %4 (reference UTC derived from session start)").arg(QString::number(static_cast<qlonglong>(row->key)),QString::fromStdString(row->session),number_text(row->alert_id),QString::fromStdString(row->rule)));
    });
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized history alert..."),&dialog);normalized->setObjectName(QStringLiteral("normalizeHistoryAlert"));layout->insertWidget(layout->count()-1,normalized);
    auto* transition_preview=new QPushButton(QStringLiteral("Preview normalized incident transition..."),&dialog);layout->insertWidget(layout->count()-1,transition_preview);
    connect(normalized,&QPushButton::clicked,&dialog,[&]{const auto* row=selected();if(!row||table->selectedItems().isEmpty())return;show_normalized(&dialog,events::history(*row,storage_.alert_history_path().toUtf8().toStdString()));});
    connect(transition_preview,&QPushButton::clicked,&dialog,[&]{
        const auto* row=selected();if(!row||table->selectedItems().isEmpty())return;const auto retained=*row;const auto path=storage_.alert_history_path().toUtf8().toStdString();std::string error;const auto transitions=read_incident_events(path,retained.key,error);
        if(!error.empty()||transitions.empty()){show_normalized(&dialog,{});return;}
        QStringList choices;for(const auto& t:transitions)choices.append(QString::number(static_cast<qlonglong>(t.sequence))+QStringLiteral(" · ")+QString::fromLatin1(incident_state_title(t.state)));
        bool accepted=false;const auto choice=QInputDialog::getItem(&dialog,QStringLiteral("Select retained transition"),QStringLiteral("Operator transition:"),choices,0,false,&accepted);
        if(accepted){const auto index=choices.indexOf(choice);if(index>=0)show_normalized(&dialog,events::incident(retained,transitions[static_cast<std::size_t>(index)],path));}
    });
    refresh(0,0);dialog.exec();
}
AlertsPage::AlertsPage(Storage& storage, QWidget* parent) : QWidget(parent), storage_(storage) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel(QStringLiteral("Defensive security findings"), this); auto font = title->font(); font.setPointSize(font.pointSize()+5); font.setBold(true); title->setFont(font); layout->addWidget(title);
    auto* note = new QLabel(QStringLiteral("Saved analysis below reviews actual indexed IPv4/IPv6 traffic, not live alerts or proof of an attack. Analysis uses one indexed location and the latest 15 minutes of retained capture time (up to 20,000 rows). Enter the monitored address/prefix to interpret the LAN; older PCAPs do not record subnet provenance."), this);
    note->setWordWrap(true); layout->addWidget(note);
    auto* live_button=new QPushButton(QStringLiteral("View continuous alerts..."),this);
    live_button->setObjectName(QStringLiteral("viewContinuousAlerts")); layout->addWidget(live_button);
    connect(live_button,&QPushButton::clicked,this,[this]{show_live_alerts();});
    auto* registry=new QPushButton(QStringLiteral("View / configure defensive rules..."),this);registry->setObjectName(QStringLiteral("viewRuleRegistry"));layout->addWidget(registry);
    connect(registry,&QPushButton::clicked,this,[this]{if(edit_rule_policy(this,storage_.rule_policy,detection_->counters().active))invalidate();});
    auto* imported=new QPushButton(QStringLiteral("Review retained endpoint log rules..."),this);imported->setObjectName(QStringLiteral("reviewImportedRules"));layout->addWidget(imported);
    connect(imported,&QPushButton::clicked,this,[this]{show_imported_rule_review(this,storage_);});
    history_consent_=new QCheckBox(QStringLiteral("Retain transport alert history on approved captures (local disk; DNS alerts excluded)"),this);
    history_consent_->setObjectName(QStringLiteral("retainAlertHistory")); layout->addWidget(history_consent_);
    history_consent_->setToolTip(QStringLiteral("Off at launch. Applies to each separately approved capture while checked; changes apply only before capture. Unchecking does not delete previously authorized history or pending summaries."));
    auto* history_button=new QPushButton(QStringLiteral("View alert history and incidents..."),this); history_button->setObjectName(QStringLiteral("viewAlertHistory"));layout->addWidget(history_button);
    connect(history_button,&QPushButton::clicked,this,[this]{show_history();});
    history_status_=new QLabel(this);history_status_->setWordWrap(true);layout->addWidget(history_status_);
    auto* live_summary=new QLabel(this); live_summary->setObjectName(QStringLiteral("continuousAlertSummary")); live_summary->setWordWrap(true); layout->addWidget(live_summary);
    const auto update_live=[this,live_summary] {
        flush_history();
        const auto counts=detection_->counters();
        history_consent_->setEnabled(!counts.active);
        status_message(live_summary,counts.group_refused||counts.correlation_refused||counts.evicted?StatusTone::warning:counts.emitted?StatusTone::notice:counts.active?StatusTone::success:StatusTone::neutral,
            QStringLiteral("Continuous detection: %1 · %2 review alerts emitted / %3 retained · %4 evicted · %5 group / %6 correlation admission refusals")
                .arg(counts.active?QStringLiteral("capture active"):QStringLiteral("inactive / last session"),number_text(counts.emitted),number_text(counts.retained),number_text(counts.evicted),number_text(counts.group_refused),number_text(counts.correlation_refused)));
    };
    connect(&live_tick_,&QTimer::timeout,this,update_live); live_tick_.setInterval(1000); update_live(); live_tick_.start();
    auto* controls = new QHBoxLayout;
    location_ = new QComboBox(this); location_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon); location_->setMinimumContentsLength(16);
    location_->setObjectName(QStringLiteral("findingsLocation"));
    scope_ = new QLineEdit(this); scope_->setPlaceholderText(QStringLiteral("Monitor IPv4/prefix")); scope_->setMaxLength(18); scope_->setObjectName(QStringLiteral("findingsScope"));
    scope_->setToolTip(QStringLiteral("Example: 192.168.1.35/24. Used for offline interpretation and excluding traffic involving the monitor from fan-out rules."));
    scope6_=new QLineEdit(this); scope6_->setPlaceholderText(QStringLiteral("IPv6 local/prefix (optional)")); scope6_->setMaxLength(704); scope6_->setObjectName(QStringLiteral("findingsScope6"));
    scope6_->setToolTip(QStringLiteral("Local IPv6 addresses with /48–/128 prefixes; separate entries with semicolons. Blank excludes IPv6 findings. No network activity."));
    run_ = new QPushButton(QStringLiteral("Analyze saved traffic"), this); run_->setObjectName(QStringLiteral("analyzeFindings"));
    auto* reload = new QPushButton(QStringLiteral("Refresh locations"), this);
    controls->addWidget(location_, 1); controls->addWidget(scope_); controls->addWidget(scope6_,1); controls->addWidget(reload); controls->addWidget(run_); layout->addLayout(controls);
    extra_=new QLineEdit(this); extra_->setObjectName(QStringLiteral("findingsAdditionalScopes")); extra_->setMaxLength(1024);
    extra_->setPlaceholderText(QStringLiteral("Additional VLAN@network/prefix scopes (optional; separate with semicolons)"));
    extra_->setToolTip(QStringLiteral("Offline interpretation only. 0 is untagged. Example: 30@10.30.0.0/24;30@fd30::/64. Findings and correlations remain separate by observed VLAN."));
    layout->addWidget(extra_); connect(extra_,&QLineEdit::textChanged,this,[this]{invalidate();});
    status_ = new QLabel(this); status_->setObjectName(QStringLiteral("findingsStatus")); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true); layout->addWidget(status_);
    table_ = new QTableWidget(0, 8, this); install_table_copy_menu(table_); table_->setObjectName(QStringLiteral("findingsTable"));
    table_->setHorizontalHeaderLabels({QStringLiteral("Level"), QStringLiteral("Finding"), QStringLiteral("Source"), QStringLiteral("Destination"), QStringLiteral("Dst port"), QStringLiteral("Count"), QStringLiteral("Last observed (UTC)"),QStringLiteral("Observed VLAN")});
    table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setSelectionMode(QAbstractItemView::SingleSelection); table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->setAlternatingRowColors(true);
    table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); table_->horizontalHeader()->setStretchLastSection(true); table_->setColumnWidth(1, 270); table_->setColumnWidth(2, 130); table_->setColumnWidth(3, 130); layout->addWidget(table_, 1);
    details_ = new QPlainTextEdit(this); details_->setObjectName(QStringLiteral("findingDetails")); details_->setReadOnly(true); details_->setFixedHeight(details_->fontMetrics().lineSpacing()*5+16); layout->addWidget(details_);
    evidence_ = new QPushButton(QStringLiteral("Inspect example in Traffic"), this); evidence_->setObjectName(QStringLiteral("inspectFinding")); evidence_->setEnabled(false); layout->addWidget(evidence_);
    related_ = new QPushButton(QStringLiteral("Inspect second constituent example in Traffic"), this); related_->setObjectName(QStringLiteral("inspectRelatedFinding")); related_->setEnabled(false); layout->addWidget(related_);
    attack_ = new QPushButton(QStringLiteral("Research possible ATT&&CK technique"), this); attack_->setObjectName(QStringLiteral("inspectAttack")); attack_->setEnabled(false); layout->addWidget(attack_);
    vulnerability_=new QPushButton(QStringLiteral("Research local vulnerability context..."),this);vulnerability_->setObjectName(QStringLiteral("researchSavedVulnerability"));vulnerability_->setEnabled(false);layout->addWidget(vulnerability_);
    connect(vulnerability_,&QPushButton::clicked,this,[this]{
        const int row=table_->currentRow();if(row<0||static_cast<std::size_t>(row)>=findings_.size()||!available_path(report_path_))return;
        const auto finding=findings_[static_cast<std::size_t>(row)];
        show_observation_research(this,storage_,{finding.source,finding.destination,finding.vlan,finding.last_us/1000},
            QStringLiteral("Saved finding · %1 · example packet ID %2 (selected index only) · reference time is finding last observation, not necessarily the example packet time.\nIndex: %3").arg(QString::fromLatin1(finding_title(finding.kind)),number_text(static_cast<std::uint64_t>(finding.example_id)),report_path_));
    });
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized saved finding..."),this);layout->addWidget(normalized);
    connect(normalized,&QPushButton::clicked,this,[this]{const int row=table_->currentRow();if(table_->selectedItems().isEmpty()||row<0||static_cast<std::size_t>(row)>=findings_.size()||!available_path(report_path_))return;const auto& f=findings_[static_cast<std::size_t>(row)];show_normalized(this,events::finding(f,report_path_.toUtf8().toStdString(),finding_title(f.kind),std::string_view(finding_transport(f.kind))=="TCP"?6u:17u));});
    connect(attack_, &QPushButton::clicked, this, [this] { const int row=table_->currentRow(); if(inspect_attack && row>=0 && static_cast<std::size_t>(row)<findings_.size()) {const auto* id=finding_attack(findings_[static_cast<std::size_t>(row)].kind); if(*id) inspect_attack(QString::fromLatin1(id));} });
    connect(run_, &QPushButton::clicked, this, [this] { refresh(); });
    connect(reload, &QPushButton::clicked, this, [this] { refresh(); });
    connect(location_, &QComboBox::currentIndexChanged, this, [this] { invalidate(); });
    connect(scope_, &QLineEdit::textChanged, this, [this] { invalidate(); });
    connect(scope6_, &QLineEdit::textChanged, this, [this] { invalidate(); });
    connect(table_, &QTableWidget::itemSelectionChanged, this, [this] { selection(); });
    connect(evidence_, &QPushButton::clicked, this, [this] {
        const int row = table_->currentRow();
        if (inspect && row >= 0 && static_cast<std::size_t>(row) < findings_.size() && available_path(report_path_)) {
            const auto f = findings_[static_cast<std::size_t>(row)]; inspect(report_path_, f.source, f.example_id, f.vlan);
        } else invalidate();
    });
    connect(related_, &QPushButton::clicked, this, [this] {
        const int row = table_->currentRow();
        if (inspect && row >= 0 && static_cast<std::size_t>(row) < findings_.size() && available_path(report_path_)) {
            const auto f = findings_[static_cast<std::size_t>(row)];
            if (f.related_example_id > 0) inspect(report_path_, f.source, f.related_example_id, f.vlan);
        } else invalidate();
    });
    poll_.setInterval(100); connect(&poll_, &QTimer::timeout, this, [this] { finish(); });
    locations(); set_status(QStringLiteral("No analysis yet. Select an indexed location and analyze saved traffic."));
}
AlertsPage::~AlertsPage() { live_tick_.stop(); poll_.stop(); if (stop_) stop_->store(true); if (job_.valid()) job_.wait(); }
void AlertsPage::set_status(const QString& text, StatusTone tone) { status_message(status_,tone,text); if (summary) summary(text,tone); }
std::vector<events::Event> AlertsPage::explorer_findings() const {
    std::vector<events::Event> rows;if(!available_path(report_path_))return rows;
    for(const auto& f:findings_)if(auto e=events::finding(f,report_path_.toUtf8().toStdString(),finding_title(f.kind),std::string_view(finding_transport(f.kind))=="TCP"?6u:17u))rows.push_back(std::move(*e));
    return rows;
}
std::vector<events::Event> AlertsPage::explorer_alerts(bool metadata_consent) const {
    std::vector<events::Event> rows;const auto snap=detection_->snapshot();if(snap.counters.epoch!=capture_epoch_||capture_session_id_.isEmpty())return rows;
    for(const auto& a:snap.rows)if(auto e=events::alert(a,capture_session_id_.toStdString(),capture_started_ms_,metadata_consent))rows.push_back(std::move(*e));
    return rows;
}
void AlertsPage::invalidate() {
    pending_ = false; invalidated_ = true; if (stop_) stop_->store(true);
    findings_.clear(); report_path_.clear(); table_->setRowCount(0); details_->clear(); evidence_->setEnabled(false); related_->setEnabled(false); attack_->setEnabled(false); vulnerability_->setEnabled(false);
    set_status(QStringLiteral("Analysis needs refresh for the current scope, rule policy or storage selection."),StatusTone::warning);
}
void AlertsPage::use_monitor_prefixes(const std::vector<MonitorPrefix>& extra) { extra_->setText(QString::fromStdString(monitor_prefixes_text(extra))); }
void AlertsPage::use_lan(const std::optional<Scope>& scope, const std::vector<Scope6>& scopes6) {
    extra_->clear();
    scope6_->setText(QString::fromStdString(scopes6_text(scopes6)));
    scope_->setText(scope ? ip_text(scope->local) + QLatin1Char('/') + QString::number(scope->prefix) : QString{});
}
bool AlertsPage::available_path(const QString& path) const {
    if (path.isEmpty()) return false;
    for (const auto& v : storage_.indexed) {
        const auto dir = storage_.output_path(v, false); const QFileInfo folder(dir), root(v.path);
        if (dir.isEmpty() || path != QDir(dir).filePath(QStringLiteral("traffic.sqlite")) || !folder.isDir() || folder.isSymLink() || folder.canonicalFilePath() != dir || !root.isDir() || root.canonicalFilePath() != v.path) continue;
        QStorageInfo mounted(dir); mounted.refresh(); const QFileInfo file(path);
        if (mounted.isValid() && mounted.isReady() && mounted.device() == v.device && mounted.rootPath() == v.root && file.isFile() && !file.isSymLink()) return true;
    }
    return false;
}
void AlertsPage::locations() {
    const auto previous = location_->currentData().toString(); const QSignalBlocker block(location_); location_->clear();
    for (const auto& v : storage_.indexed) {
        const auto path = QDir(storage_.output_path(v, false)).filePath(QStringLiteral("traffic.sqlite"));
        if (available_path(path)) location_->addItem(v.path, path);
    }
    const int found = location_->findData(previous); if (found >= 0) location_->setCurrentIndex(found);
}
void AlertsPage::refresh() {
    invalidate(); locations();
    if (job_.valid()) { pending_ = true; return; }
    begin();
}
void AlertsPage::begin() {
    const auto parts = scope_->text().trimmed().split(QLatin1Char('/')); bool ok = false;
    const auto ip = parts.size() == 2 ? parse_ipv4(parts[0].toStdString()) : std::optional<Ip>{};
    const auto prefix = parts.size() == 2 ? parts[1].toUInt(&ok) : 0u;
    const auto scope = ip && ok ? Scope::create(*ip, prefix) : std::optional<Scope>{};
    if (!scope) { set_status(QStringLiteral("Enter a usable private IPv4 monitor address and /22–/30 prefix."),StatusTone::warning); return; }
    const auto scopes6=parse_scopes6(scope6_->text().trimmed().toStdString());
    if (!scopes6) { set_status(QStringLiteral("Invalid IPv6 scope; use supported numeric address/prefix entries separated by semicolons."),StatusTone::warning); return; }
    const auto extra=parse_monitor_prefixes(extra_->text().trimmed().toStdString());
    if (!extra) { set_status(QStringLiteral("Invalid additional monitoring scopes."),StatusTone::warning); return; }
    job_path_ = location_->currentData().toString();
    if (!available_path(job_path_)) { set_status(QStringLiteral("No available packet index. Index saved captures in Traffic first."),StatusTone::warning); return; }
    const auto cutoff = storage_.index_days > 0 ? std::max<qint64>(0, QDateTime::currentMSecsSinceEpoch() - static_cast<qint64>(storage_.index_days)*86400000)*1000 : 0;
    stop_ = std::make_shared<std::atomic_bool>(false); invalidated_ = false; pending_ = false;
    set_status(QStringLiteral("Analyzing saved traffic in background…")); run_->setEnabled(false);
    try {
        job_ = std::async(std::launch::async, [path = job_path_.toUtf8().toStdString(), scope = *scope, scopes6 = *scopes6, extra = *extra, cutoff, stop = stop_, policy=storage_.rule_policy] {
            Result result; result.report = analyze_findings(path, scope, cutoff, *stop, result.error,scopes6,extra,policy); return result;
        }); poll_.start();
    } catch (const std::exception& e) { run_->setEnabled(true); set_status(QStringLiteral("Cannot start analysis: ") + QString::fromUtf8(e.what()),StatusTone::error); }
}
void AlertsPage::finish() {
    if (!job_.valid() || job_.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return;
    poll_.stop(); run_->setEnabled(true);
    Result result;
    try { result = job_.get(); } catch (const std::exception& e) { result.error = e.what(); }
    stop_.reset();
    if (!invalidated_ && available_path(job_path_) && job_path_ == location_->currentData().toString()) {
        if (!result.report) set_status(QStringLiteral("Analysis unavailable: ") + QString::fromStdString(result.error),StatusTone::error);
        else {
            const auto& report = *result.report; findings_ = report.findings; report_path_ = job_path_;
            QString message = report.has_data ? QStringLiteral("%1 findings (%2 shown) · %3 scoped / %4 examined rows · %5 to %6%7").arg(number_text(report.total_findings), number_text(findings_.size()), number_text(report.scoped), number_text(report.examined), utc(report.start_us), utc(report.end_us), report.row_limit ? QStringLiteral(" · Partial: row budget reached") : QString{}) : QStringLiteral("No retained packet records to analyze.");
            if (report.has_data && report.scoped == 0) message += QStringLiteral(" · No matching LAN endpoints.");
            else if (report.has_data && report.total_findings == 0) message += QStringLiteral(" · No rule matches in this sample; not a clean-network guarantee.");
            if (report.correlations) message += QStringLiteral(" · Includes %1 correlation(s), not independent incidents.").arg(number_text(report.correlations));
            message+=QStringLiteral(" · policy: %1 disabled / %2 threshold overrides").arg(storage_.rule_policy.disabled_count()).arg(storage_.rule_policy.override_count());
            set_status(message,report.row_limit||report.total_findings?StatusTone::warning:!report.has_data||report.scoped==0?StatusTone::notice:StatusTone::success);
            table_->setRowCount(static_cast<int>(findings_.size())); int row = 0;
            for (const auto& f : findings_) {
                const QStringList cells{f.kind == FindingKind::legacy_port ? QStringLiteral("Info") : QStringLiteral("Review"), QString::fromLatin1(finding_title(f.kind)), ip_text(f.source), f.destination ? ip_text(f.destination) : finding_multiple_outside(f.kind) ? QStringLiteral("Multiple outside peers") : QStringLiteral("Multiple LAN peers"), f.port ? QString::number(f.port) : QStringLiteral("Multiple"), QString::number(f.count), utc(f.last_us), f.vlan?QString::number(f.vlan):QStringLiteral("Untagged")};
                for (int col = 0; col < cells.size(); ++col) table_->setItem(row, col, new QTableWidgetItem(cells[col]));
                ++row;
            }
            if (!findings_.empty()) table_->selectRow(0);
        }
    } else if (!invalidated_) invalidate();
    if (pending_) { pending_ = false; locations(); begin(); }
}
void AlertsPage::selection() {
    const int row=table_->currentRow();
    const bool valid=!table_->selectedItems().isEmpty()&&row>=0&&static_cast<std::size_t>(row)<findings_.size();
    evidence_->setEnabled(valid); vulnerability_->setEnabled(valid);
    if(!valid) {related_->setEnabled(false); attack_->setEnabled(false); vulnerability_->setEnabled(false); details_->clear(); return;}
    const auto& f=findings_[static_cast<std::size_t>(row)];
    const bool related=f.related_example_id>0, technique=*finding_attack(f.kind)!=0;
    related_->setEnabled(related); attack_->setEnabled(technique);
    auto text=QStringLiteral("Baseline rule interpretation: %1\nFirst observed: %2 · Example packet ID: %3 (this index only). Counts are %4, not connection counts.").arg(QString::fromLatin1(finding_detail(f.kind)),utc(f.first_us),number_text(static_cast<std::uint64_t>(f.example_id)),QString::fromLatin1(finding_count_unit(f.kind)));
    text+=QStringLiteral("\nRule %1 v1 · applied threshold %2").arg(QString::fromLatin1(definition(rule_id(f.kind)).key)).arg(f.applied_threshold);
    text+=QStringLiteral("\nTransport: ")+QString::fromLatin1(finding_transport(f.kind))+QStringLiteral(" · Observed VLAN: ")+(f.vlan?QString::number(f.vlan):QStringLiteral("Untagged"));
    if(related) text+=QStringLiteral("\nConstituents: %1 distinct ports / %2 distinct LAN peers. Second example packet ID: %3 (this index only). Correlation overlaps the individual findings.").arg(QString::number(f.correlated_ports),QString::number(f.correlated_peers),number_text(static_cast<std::uint64_t>(f.related_example_id)));
    text+=technique?QStringLiteral("\nPossible ATT&CK Enterprise association: T1046 (Network Service Discovery). Metadata-only pattern; no confirmed adversary behavior or technique detection claim."):QStringLiteral("\nNo supported ATT&CK association for this observation.");
    if(details_->toPlainText()!=text) details_->setPlainText(text);
}
}
