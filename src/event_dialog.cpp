// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "event_dialog.hpp"
#include "event_search.hpp"
#include "event_correlation.hpp"
#include "asset_correlation.hpp"
#include "risk_dialog.hpp"
#include "hunt_dialog.hpp"
#include "asset_dialog.hpp"
#include "timeline_plot.hpp"
#include "observation_research.hpp"
#include "traffic_page.hpp"
#include "alerts_page.hpp"
#include "normalized_dialog.hpp"
#include "table_copy_menu.hpp"
#include "keyboard_navigation.hpp"
#include "status_message.hpp"
#include <QSplitter>
#include <QDateTime>
#include <QTimeZone>
#include <QComboBox>
#include <QLineEdit>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QTableWidget>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QTimer>
#include <QSignalBlocker>
#include <QVariant>
#include <algorithm>
#include <array>
#include <charconv>
#include <future>
#include <memory>
namespace ks {
namespace {
using namespace explorer;
QString str(const std::string& s){return QString::fromUtf8(s.data(),static_cast<qsizetype>(s.size()));}
QString timestamp(const Event& e){if(e.time.epoch_ms)return QDateTime::fromMSecsSinceEpoch(*e.time.epoch_ms,QTimeZone::utc()).toString(Qt::ISODateWithMs);if(e.time.elapsed_ms)return QStringLiteral("Session +%1 ms").arg(static_cast<qulonglong>(*e.time.elapsed_ms));return QStringLiteral("Unknown UTC");}
QString type_name(Source source){return QString::fromLatin1(events::source_name(source));}
QString description(const Event& e){
    if(const auto* f=std::get_if<events::FindingData>(&e.payload))return str(f->rule);
    if(const auto* imported=std::get_if<events::ImportedFindingData>(&e.payload))return str(imported->rule_key);
    if(const auto* log=std::get_if<events::ImportedLogData>(&e.payload))return QString::fromLatin1(logs::title(log->row.record.kind))+QStringLiteral(" / ")+QString::fromLatin1(logs::title(log->row.record.outcome));
    if(const auto* op=std::get_if<events::OperationalData>(&e.payload))return QString::fromLatin1(audit::title(op->row.kind));
    if(const auto* asset=std::get_if<events::ScopedAssetData>(&e.payload))return QString::fromLatin1(assets::title(asset->observation.kind));
    if(const auto* incident=std::get_if<events::IncidentData>(&e.payload))return QString::fromLatin1(incident_state_title(incident->state));
    if(const auto* software=std::get_if<events::SoftwareData>(&e.payload))return str(software->source+" / "+software->product);
    if(const auto* checkpoint=std::get_if<events::CheckpointData>(&e.payload))return str(checkpoint->state);
    return type_name(e.origin.source);
}
QString disposition(Source s){switch(s){case Source::live_packet:case Source::flow:case Source::application:case Source::live_alert:return QStringLiteral("Temporary");case Source::saved_finding:return QStringLiteral("Derived saved review");case Source::imported_finding:return QStringLiteral("Derived unverified claim");case Source::imported_log:return QStringLiteral("Retained unverified claim");case Source::scoped_asset:return QStringLiteral("Retained scoped observation");default:return QStringLiteral("Retained snapshot / record");}}
bool requested(const Filter& q,Source src){return !q.source||*q.source==src;}
void json_sources(Request& r,const std::atomic_bool& stop){
    // JSON stores use existing read-only APIs; parse on the worker, never on capture thread.
    std::vector<Input> others;
    for(const auto& in:r.inputs){
        if(stop.load())break;
        if(in.source!=Source::checkpoint&&in.source!=Source::asset){others.push_back(in);continue;}
        if(!requested(r.filter,in.source))continue;
        Coverage c{in.label,"Read bounded sample",0,false};bool missing=false;c.source=in.source;
        if(!in.available||!safe_file(in.path,missing)){c.status=in.available&&missing?"Not present":"Unavailable / unsafe store";c.partial=!(in.available&&missing);r.temporary_coverage.push_back(std::move(c));continue;}
        std::string error;
        if(in.source==Source::checkpoint){
            const auto rows=recent_capture_sessions(in.path,r.cutoff,error);c.examined=rows.size();c.partial=rows.size()==20;
            for(const auto& row:rows){if(stop.load()){break;}QJsonParseError pe;const auto doc=QJsonDocument::fromJson(QByteArray::fromStdString(row.data),&pe);if(pe.error!=QJsonParseError::NoError||!doc.isObject()){c.partial=true;continue;}
                const auto obj=doc.object();const auto at=QDateTime::fromString(obj.value(QStringLiteral("checkpoint_utc")).toString(),Qt::ISODateWithMs);
                const auto count=[&](const char* k)->std::optional<std::uint64_t>{bool ok=false;const auto n=obj.value(QString::fromLatin1(k)).toString().toULongLong(&ok);if(ok)return n;return {};};
                const auto gap=obj.value(QStringLiteral("provenance_gap"));if(!at.isValid()||!gap.isBool()){c.partial=true;continue;}
                auto e=events::checkpoint(obj.value(QStringLiteral("session_id")).toString().toStdString(),at.toMSecsSinceEpoch(),{obj.value(QStringLiteral("state")).toString().toStdString(),count("detection_accepted"),count("kernel_drops"),gap.toBool()});
                if(e){e->origin.record=e->origin.scope+":"+e->origin.record;e->origin.scope=in.path;r.temporary.push_back(std::move(*e));}else c.partial=true;
            }
        }else{
            bool partial=false;const auto snapshots=explore_inventory(in.path,std::max(r.cutoff,r.filter.from.value_or(0)),r.filter.to.value_or(INT64_MAX),partial,error);c.partial=partial;
            for(const auto& entry:snapshots){if(stop.load()){break;}QJsonParseError pe;const auto doc=QJsonDocument::fromJson(QByteArray::fromStdString(entry.snapshot.data),&pe);if(pe.error!=QJsonParseError::NoError||!doc.isObject()){c.partial=true;continue;}
                const auto devices=doc.object().value(QStringLiteral("devices"));if(!devices.isArray()||devices.toArray().size()>1024){c.partial=true;continue;}
                for(const auto& value:devices.toArray()){
                    if(stop.load())break;
                    if(c.examined>=source_budget){c.partial=true;break;}
                    ++c.examined;
                    const auto d=value.toObject();const auto ip=parse_address(d.value(QStringLiteral("ip")).toString().toStdString());if(!ip||!d.value(QStringLiteral("ever")).isBool()){c.partial=true;continue;}
                    const auto last=QDateTime::fromString(d.value(QStringLiteral("last")).toString(),Qt::ISODateWithMs);
                    const auto mac=normalize_mac(d.value(QStringLiteral("mac")).toString().toStdString());
                    auto e=events::asset({*ip,mac.value_or(""),d.value(QStringLiteral("name")).toString().left(253).toStdString(),d.value(QStringLiteral("nameSource")).toString().left(80).toStdString(),d.value(QStringLiteral("vendor")).toString().left(256).toStdString(),last.isValid()?std::optional<std::int64_t>(last.toMSecsSinceEpoch()):std::nullopt,d.value(QStringLiteral("ever")).toBool(),entry.scope},entry.scope,entry.snapshot.time);
                    if(e){e->origin.record=entry.scope+":"+e->origin.record;e->origin.scope=in.path;r.temporary.push_back(std::move(*e));}else c.partial=true;
                }
            }
        }
        if(!error.empty()){c.status="Unavailable / invalid / query budget: "+error;c.partial=true;}
        else if(c.partial)c.status="Bounded sample / unsupported rows omitted";
        r.temporary_coverage.push_back(std::move(c));
    }
    r.inputs=std::move(others);
}
Request snapshot(Storage& storage,TrafficPage& traffic,AlertsPage& alerts,const Filter& q){
    Request r;r.filter=q;r.policy=storage.rule_policy;r.now=QDateTime::currentMSecsSinceEpoch();r.cutoff=storage.index_days?std::max<std::int64_t>(0,r.now-static_cast<std::int64_t>(storage.index_days)*86400000):0;
    const auto input=[&](Source source,const QString& path,const QString& label){r.inputs.push_back({source,path.toUtf8().toStdString(),label.toUtf8().toStdString(),!path.isEmpty()});};
    for(std::size_t i=0;i<std::min(storage.indexed.size(),shard_budget);++i){const auto dir=storage.output_path(storage.indexed[i],false);const auto add=[&](Source source,const char* name){input(source,dir.isEmpty()?QString{}:QDir(dir).filePath(QString::fromLatin1(name)),QString::fromLatin1(name)+QStringLiteral(" · ")+storage.indexed[i].path);};add(Source::saved_packet,"traffic.sqlite");add(Source::software,"software.sqlite");add(Source::asset,"inventory.sqlite");}
    if(storage.indexed.size()>shard_budget)r.temporary_coverage.push_back({"Indexed pool","Additional configured locations omitted (8-location budget)",0,true});
    input(Source::history,storage.alert_history_path(),QStringLiteral("Alert history / incident transitions"));input(Source::scoped_asset,storage.asset_path(),QStringLiteral("Scoped asset history"));input(Source::imported_log,storage.local_log_path(),QStringLiteral("Imported logs / derived findings"));input(Source::operational,storage.audit_path(),QStringLiteral("Operational journal"));input(Source::checkpoint,storage.capture_provenance_path(),QStringLiteral("Capture checkpoints"));
    const auto session=traffic.explorer_session().toStdString();
    const auto add=[&](Source source,const auto& rows,std::size_t retained,const auto& convert,bool partial){if(!requested(q,source))return;Coverage c{events::source_name(source),"Temporary snapshot",rows.size(),partial||retained>rows.size()};c.source=source;for(const auto& row:rows){if(auto e=convert(row))r.temporary.push_back(std::move(*e));else c.partial=true;}if(c.partial)c.status="Bounded / incomplete snapshot";r.temporary_coverage.push_back(std::move(c));};
    if(requested(q,Source::saved_finding)){auto rows=alerts.explorer_findings();Coverage c{"Saved findings","Current computed report only (use Alerts to analyze)",rows.size(),true};c.source=Source::saved_finding;r.temporary_coverage.push_back(std::move(c));for(auto& e:rows)r.temporary.push_back(std::move(e));}
    if(!session.empty()){
        const auto live=traffic.live_index()->snapshot();if(live&&traffic.live_index()->enabled())add(Source::live_packet,live->rows,live->retained,[&](const auto& row){return events::packet(row,session+":"+std::to_string(live->epoch),true);},live->evicted>0);else if(requested(q,Source::live_packet))r.temporary_coverage.push_back({"Live packets","Live indexing disabled / unavailable",0,false});
        const auto flows=traffic.flows()->snapshot();if(flows)add(Source::flow,flows->rows,flows->counters.retained,[&](const auto& row){return events::flow(row,session);},flows->counters.evicted>0||flows->counters.expired>0||flows->counters.unclassified>0);
        const auto metadata=traffic.metadata()->snapshot();if(metadata&&metadata->counters.enabled)add(Source::application,metadata->rows,metadata->counters.retained,[&](const auto& row){return events::application(row,session,true);},metadata->counters.evicted>0||metadata->counters.cleared>0);else if(requested(q,Source::application))r.temporary_coverage.push_back({"Application metadata","Consent disabled / unavailable",0,false});
        if(requested(q,Source::live_alert)){auto rows=alerts.explorer_alerts(traffic.metadata()->enabled());const auto counts=alerts.detection()->counters();r.temporary_coverage.push_back({"Live alerts","Session-local review observations",rows.size(),counts.evicted>0||counts.group_refused>0||counts.correlation_refused>0});for(auto& e:rows)r.temporary.push_back(std::move(e));}
    }else r.temporary_coverage.push_back({"Live sources","No available capture session identity",0,false});
    return r;
}
std::optional<std::int64_t> utc(const QString& text,bool& ok){if(text.isEmpty())return {};if(!text.endsWith(QLatin1Char('Z'))){ok=false;return {};}const auto at=QDateTime::fromString(text,Qt::ISODateWithMs);if(!at.isValid()||at.toMSecsSinceEpoch()<0){ok=false;return {};}return at.toMSecsSinceEpoch();}
std::optional<unsigned> number(const QString& text,bool& ok){if(text.isEmpty())return {};const auto bytes=text.toLatin1();unsigned result{};const auto parsed=std::from_chars(bytes.constData(),bytes.constData()+bytes.size(),result);if(parsed.ec!=std::errc{}||parsed.ptr!=bytes.constData()+bytes.size()){ok=false;return {};}return result;}
QString write_page(const std::vector<Event>& rows,const QString& directory){
    if(!QFileInfo(directory).isDir()||QFileInfo(directory).isSymLink()||rows.empty()||rows.size()>page_size)return {};
    QTemporaryFile file(QDir(directory).filePath(QStringLiteral("knetsentry-events-XXXXXX.ndjson")));
    if(!file.open())return {};
    const auto path=file.fileName();if(path.isEmpty()||!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner))return {};
    for(const auto& e:rows){if(!e.exportable())return {};const auto line=QByteArray::fromStdString(events::json(e));if(file.write(line)!=line.size())return {};}
    if(!file.flush())return {};
    file.close();if(file.error()!=QFileDevice::NoError)return {};file.setAutoRemove(false);return path;
}
}
explorer::Request event_snapshot(Storage& storage,TrafficPage& traffic,AlertsPage& alerts,const explorer::Filter& filter){return snapshot(storage,traffic,alerts,filter);}
using namespace explorer;

struct EventExplorerView::Impl {
    enum class Operation { query, check, open_packet, export_page, research_context };
    QWidget* view;
    Storage& storage;
    TrafficPage& traffic;
    AlertsPage& alerts;
    std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect;
    std::function<void()> on_close;
    std::function<void()> on_accept;
    std::function<void()> on_split_moved;
    bool timeline_mode;
    QComboBox* source{};
    QLineEdit* from{};
    QLineEdit* to{};
    QLineEdit* address{};
    QLineEdit* family{};
    QLineEdit* vlan{};
    QLineEdit* protocol{};
    QLineEdit* port{};
    QLineEdit* severity{};
    QLineEdit* mac{};
    QLineEdit* rule{};
    QLineEdit* scope{};
    QLineEdit* reference{};
    QComboBox* level{};
    QPushButton* run{};
    QPushButton* cancel{};
    QPushButton* older{};
    QPushButton* first{};
    QLabel* status{};
    QPlainTextEdit* coverage{};
    QComboBox* clock{};
    QPushButton* fit{};
    QPushButton* zoom_in{};
    QPushButton* zoom_out{};
    QPushButton* earlier{};
    QPushButton* later{};
    QLabel* time_label{};
    TimelinePlot* plot{};
    QTableWidget* table{};
    QPlainTextEdit* details{};
    QSplitter* results_split{};
    QLabel* correlation_status{};
    QTableWidget* correlations{};
    QLabel* asset_status{};
    QTableWidget* asset_table{};
    QLabel* relation_label{};
    QComboBox* relation{};
    QPushButton* jump{};
    QPushButton* research{};
    QPushButton* recheck{};
    QPushButton* open{};
    QPushButton* save{};
    QPushButton* risk_review{};
    QPushButton* hunt_session{};
    QPushButton* pivot_search{};
    QPushButton* pivot_assets{};
    QPushButton* close{};
    std::future<Search> job;
    std::shared_ptr<std::atomic_bool> stop;
    QTimer poll;
    Search current;
    std::vector<CorrelationGroup> current_correlations;
    std::vector<AssetAssociation> current_associations;
    Filter applied;
    Page visible;
    std::optional<Key> cursor;
    std::optional<Event> selected_target;
    std::vector<Event> export_targets;
    QString export_dir;
    Operation operation = Operation::query;
    std::size_t offset{};
    std::optional<timeline::Range> range;
    std::vector<std::size_t> chronological;
    std::set<std::size_t> reversals;
    bool split_changed = false;

    Impl(QWidget* view_,Storage& storage_,TrafficPage& traffic_,AlertsPage& alerts_,
        std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect_,
        const Filter& initial,bool timeline_mode_,
        std::function<void()> on_close_,std::function<void()> on_accept_,
        std::function<void()> on_split_moved_)
        :view(view_),storage(storage_),traffic(traffic_),alerts(alerts_),inspect(std::move(inspect_)),
         on_close(std::move(on_close_)),on_accept(std::move(on_accept_)),on_split_moved(std::move(on_split_moved_)),
         timeline_mode(timeline_mode_){
        auto* layout=new QVBoxLayout(view);
        auto* intro=new QLabel(QStringLiteral("Read-only local investigation. Each search samples bounded existing stores and already-authorized memory; no new capture or retention. UTC clocks have different confidence; session-relative/unknown UTC sorts last. Filters apply to available fields only; no identity joins. Results are snapshots, not proof of compromise or exhaustive history."),view);intro->setWordWrap(true);intro->setTextFormat(Qt::PlainText);layout->addWidget(intro);if(timeline_mode)intro->setText(QStringLiteral("Read-only bounded investigation. Chronological lanes show recorded clocks, not causation or verified identity. Unknown/session-relative UTC is separate; import receipts are not occurrence times. Empty bins and absent related records are not proof of absence. No new capture or retention."));
        auto* filters=new QGridLayout;layout->addLayout(filters);
        source=new QComboBox(view);source->addItem(QStringLiteral("All sources"),-1);for(int i=0;i<=static_cast<int>(Source::operational);++i)source->addItem(type_name(static_cast<Source>(i)),i);filters->addWidget(new QLabel(QStringLiteral("Source"),view),0,0);filters->addWidget(source,0,1);source->setAccessibleName(QStringLiteral("Source"));
        const auto field=[&](const QString& title,int row,int col,int max,const QString& hint=QString{}){auto* input=new QLineEdit(view);input->setMaxLength(max);input->setPlaceholderText(hint);input->setAccessibleName(title);filters->addWidget(new QLabel(title,view),row,col);filters->addWidget(input,row,col+1);return input;};
        from=field(QStringLiteral("From UTC"),0,2,32,QStringLiteral("2026-01-01T00:00:00Z"));to=field(QStringLiteral("Through UTC"),0,4,32,QStringLiteral("2026-01-01T00:00:59.999Z"));
        address=field(QStringLiteral("Exact IP"),1,0,39);family=field(QStringLiteral("Family (4/6)"),1,2,1);vlan=field(QStringLiteral("VLAN (0–4094)"),1,4,4);
        protocol=field(QStringLiteral("IP protocol"),2,0,3,QStringLiteral("6 / 17"));port=field(QStringLiteral("Port"),2,2,5);severity=field(QStringLiteral("OCSF severity"),2,4,1,QStringLiteral("0 = unknown"));
        mac=field(QStringLiteral("Exact MAC claim"),3,0,17);rule=field(QStringLiteral("Exact rule ID"),3,2,80);scope=field(QStringLiteral("Exact scope"),3,4,4096);reference=field(QStringLiteral("Exact reference"),4,0,8192);level=new QComboBox(view);level->addItems({QStringLiteral("Any rule level"),QStringLiteral("Review"),QStringLiteral("Information")});level->setAccessibleName(QStringLiteral("Rule review level"));filters->addWidget(level,4,2,1,2);filters->addWidget(new QLabel(QStringLiteral("Blank = unrestricted; UTC ends Z. Apply with Search / refresh."),view),4,4,1,2);
        if(initial.source)source->setCurrentIndex(source->findData(static_cast<int>(*initial.source)));
        if(initial.address)address->setText(str(address_text(*initial.address)));
        if(initial.vlan)vlan->setText(QString::number(*initial.vlan));
        if(initial.protocol)protocol->setText(QString::number(*initial.protocol));
        scope->setText(str(initial.scope));reference->setText(str(initial.reference));
        auto* controls=new QHBoxLayout;layout->addLayout(controls);run=new QPushButton(QStringLiteral("Search / refresh"),view);run->setObjectName(QStringLiteral("eventSearchButton"));controls->addWidget(run);cancel=new QPushButton(QStringLiteral("Cancel query"),view);controls->addWidget(cancel);older=new QPushButton(QStringLiteral("Next result page"),view);controls->addWidget(older);first=new QPushButton(QStringLiteral("First result page"),view);controls->addWidget(first);
        status=new QLabel(QStringLiteral("Choose filters and Search / refresh."),view);status->setWordWrap(true);status->setTextFormat(Qt::PlainText);layout->addWidget(status);
        coverage=new QPlainTextEdit(view);coverage->setReadOnly(true);coverage->setMaximumHeight(115);coverage->setAccessibleName(QStringLiteral("Source coverage and omissions"));layout->addWidget(coverage);
        clock=new QComboBox(view);clock->setObjectName(QStringLiteral("timelineClock"));clock->addItems({QStringLiteral("Observation UTC"),QStringLiteral("Import receipt UTC (logs only)"),QStringLiteral("Unknown / session-relative UTC")});
        fit=new QPushButton(QStringLiteral("Fit sampled times"),view);zoom_in=new QPushButton(QStringLiteral("Zoom in"),view);zoom_out=new QPushButton(QStringLiteral("Zoom out"),view);earlier=new QPushButton(QStringLiteral("Earlier"),view);later=new QPushButton(QStringLiteral("Later"),view);
        time_label=new QLabel(view);time_label->setWordWrap(true);time_label->setTextFormat(Qt::PlainText);
        plot=new TimelinePlot(view);
        if(timeline_mode){auto* toolbar=new QHBoxLayout;for(QWidget* widget:std::array<QWidget*,6>{clock,fit,zoom_in,zoom_out,earlier,later})toolbar->addWidget(widget);layout->addLayout(toolbar);layout->addWidget(time_label);layout->addWidget(plot);}
        else{for(QWidget* widget:std::array<QWidget*,8>{clock,fit,zoom_in,zoom_out,earlier,later,time_label,plot})widget->hide();}
        table=new QTableWidget(view);table->setObjectName(QStringLiteral("eventExplorerResults"));table->setColumnCount(10);table->setHorizontalHeaderLabels({QStringLiteral("UTC / elapsed"),QStringLiteral("Time basis"),QStringLiteral("Source"),QStringLiteral("Disposition"),QStringLiteral("Description"),QStringLiteral("Address / A"),QStringLiteral("Peer / B"),QStringLiteral("Rule"),QStringLiteral("Scope"),QStringLiteral("Exact origin reference")});table->setSelectionBehavior(QAbstractItemView::SelectRows);table->setSelectionMode(QAbstractItemView::SingleSelection);table->setEditTriggers(QAbstractItemView::NoEditTriggers);table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(table);table->setAccessibleName(QStringLiteral("Investigation results"));table->setMinimumHeight(120);
        details=new QPlainTextEdit(view);details->setReadOnly(true);details->setAccessibleName(QStringLiteral("Selected normalized snapshot"));details->setMinimumHeight(100);
        results_split=new QSplitter(Qt::Vertical,view);results_split->setObjectName(QStringLiteral("investigationResultsSplit"));results_split->setAccessibleName(QStringLiteral("Resize results and selected record"));
        results_split->setChildrenCollapsible(false);results_split->addWidget(table);results_split->addWidget(details);
        results_split->setMinimumHeight(235);layout->addWidget(results_split,1);
        auto* correlation_note=new QLabel(QStringLiteral("Temporal correlation groups: shared endpoint address + observed VLAN + clock domain + scope within sequential bounded windows. Only compatible clock bases are grouped; unknown or cross-clock times are omitted, never merged. Partial source coverage is labeled. No causation, identity join, new capture, or retention."),view);
        correlation_note->setWordWrap(true);correlation_note->setTextFormat(Qt::PlainText);correlation_note->setAccessibleName(QStringLiteral("Correlation method"));
        correlation_status=new QLabel(view);correlation_status->setWordWrap(true);correlation_status->setTextFormat(Qt::PlainText);correlation_status->setAccessibleName(QStringLiteral("Correlation summary"));
        correlations=new QTableWidget(view);correlations->setObjectName(QStringLiteral("eventCorrelationResults"));correlations->setColumnCount(8);correlations->setHorizontalHeaderLabels({QStringLiteral("Shared address"),QStringLiteral("VLAN"),QStringLiteral("Clock basis"),QStringLiteral("Scope / session"),QStringLiteral("Window start"),QStringLiteral("Window end"),QStringLiteral("Events"),QStringLiteral("Partial / note")});correlations->setSelectionBehavior(QAbstractItemView::SelectRows);correlations->setSelectionMode(QAbstractItemView::SingleSelection);correlations->setEditTriggers(QAbstractItemView::NoEditTriggers);correlations->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(correlations);correlations->setAccessibleName(QStringLiteral("Temporal correlation groups"));correlations->setMaximumHeight(190);
        layout->addWidget(correlation_note);layout->addWidget(correlation_status);layout->addWidget(correlations);
        if(timeline_mode){correlation_note->hide();correlation_status->hide();correlations->hide();}
        auto* asset_note=new QLabel(QStringLiteral("Cross-asset associations: observed communication between DISTINCT addresses within the same bounded windows and clock domains. Identity labels are retained scoped claims, not verified identity; conflicting or insufficient claims are AMBIGUOUS and are never resolved. Claims are not time- or scope-joined to the window. No causation, process, user or new acquisition."),view);
        asset_note->setWordWrap(true);asset_note->setTextFormat(Qt::PlainText);asset_note->setAccessibleName(QStringLiteral("Cross-asset association method"));
        asset_status=new QLabel(view);asset_status->setWordWrap(true);asset_status->setTextFormat(Qt::PlainText);asset_status->setAccessibleName(QStringLiteral("Cross-asset association summary"));
        asset_table=new QTableWidget(view);asset_table->setObjectName(QStringLiteral("eventAssetAssociations"));asset_table->setColumnCount(10);asset_table->setHorizontalHeaderLabels({QStringLiteral("Asset A"),QStringLiteral("A identity claim"),QStringLiteral("Asset B"),QStringLiteral("B identity claim"),QStringLiteral("VLAN"),QStringLiteral("Clock basis"),QStringLiteral("Scope / session"),QStringLiteral("Window start"),QStringLiteral("Window end"),QStringLiteral("Events / note")});asset_table->setSelectionBehavior(QAbstractItemView::SelectRows);asset_table->setSelectionMode(QAbstractItemView::SingleSelection);asset_table->setEditTriggers(QAbstractItemView::NoEditTriggers);asset_table->horizontalHeader()->setStretchLastSection(true);install_table_copy_menu(asset_table);asset_table->setAccessibleName(QStringLiteral("Cross-asset associations"));asset_table->setMaximumHeight(170);
        layout->addWidget(asset_note);layout->addWidget(asset_status);layout->addWidget(asset_table);
        if(timeline_mode){asset_note->hide();asset_status->hide();asset_table->hide();}
        results_split->setSizes({storage.workspace_layout.result_share*4,(100-storage.workspace_layout.result_share)*4});
        QTimer::singleShot(0,view,[this]{
            const int available=results_split->height()-results_split->handleWidth();
            if(available>0){const int percent=workspace::share(storage.workspace_layout.result_share);results_split->setSizes({available*percent/100,available-available*percent/100});}
        });
        QObject::connect(results_split,&QSplitter::splitterMoved,view,[this](int,int){split_changed=true;if(on_split_moved)on_split_moved();});
        auto* result_controls=new QHBoxLayout;auto* more_results=new QPushButton(QStringLiteral("More results space"),view);auto* more_details=new QPushButton(QStringLiteral("More record space"),view);
        result_controls->addWidget(more_results);result_controls->addWidget(more_details);layout->addLayout(result_controls);
        QObject::connect(more_results,&QPushButton::clicked,view,[this]{adjust_split(10);});QObject::connect(more_details,&QPushButton::clicked,view,[this]{adjust_split(-10);});
        relation_label=new QLabel(view);relation_label->setTextFormat(Qt::PlainText);relation_label->setWordWrap(true);
        relation=new QComboBox(view);relation->setAccessibleName(QStringLiteral("Exact related sampled records"));jump=new QPushButton(QStringLiteral("Select related record"),view);research=new QPushButton(QStringLiteral("Research selected observation locally..."),view);
        if(timeline_mode){layout->addWidget(relation_label);auto* related_controls=new QHBoxLayout;related_controls->addWidget(relation,1);related_controls->addWidget(jump);related_controls->addWidget(research);layout->addLayout(related_controls);}
        else{relation_label->hide();relation->hide();jump->hide();research->hide();}
        auto* actions=new QHBoxLayout;layout->addLayout(actions);recheck=new QPushButton(QStringLiteral("Recheck selected source"),view);actions->addWidget(recheck);open=new QPushButton(QStringLiteral("Open exact saved packet in Traffic"),view);actions->addWidget(open);save=new QPushButton(QStringLiteral("Export eligible rows on this page..."),view);actions->addWidget(save);risk_review=new QPushButton(QStringLiteral("Address risk review..."),view);risk_review->setObjectName(QStringLiteral("eventRiskReviewButton"));actions->addWidget(risk_review);if(timeline_mode)risk_review->hide();hunt_session=new QPushButton(QStringLiteral("Hunt session..."),view);hunt_session->setObjectName(QStringLiteral("eventHuntButton"));actions->addWidget(hunt_session);pivot_search=new QPushButton(QStringLiteral("Pivot: address search"),view);pivot_search->setObjectName(QStringLiteral("eventPivotAddressButton"));actions->addWidget(pivot_search);pivot_assets=new QPushButton(QStringLiteral("Pivot: asset history"),view);pivot_assets->setObjectName(QStringLiteral("eventPivotAssetButton"));actions->addWidget(pivot_assets);close=new QPushButton(QStringLiteral("Close"),view);close->setObjectName(QStringLiteral("eventCloseButton"));actions->addWidget(close);
        poll.setInterval(50);
        QObject::connect(run,&QPushButton::clicked,view,[this]{Filter q;bool ok=true;const int s=source->currentData().toInt();if(s>=0)q.source=static_cast<Source>(s);q.from=utc(from->text().trimmed(),ok);q.to=utc(to->text().trimmed(),ok);if(!address->text().trimmed().isEmpty()){q.address=parse_address(address->text().trimmed().toStdString());if(!q.address)ok=false;}q.family=number(family->text(),ok);q.vlan=number(vlan->text(),ok);q.protocol=number(protocol->text(),ok);q.port=number(port->text(),ok);q.severity=number(severity->text(),ok);if(!mac->text().isEmpty()){auto m=normalize_mac(mac->text().toStdString());if(!m)ok=false;else q.mac=*m;}if(level->currentIndex()>0)q.level=level->currentText().toStdString();q.rule=rule->text().toStdString();q.scope=scope->text().toStdString();q.reference=reference->text().toStdString();if(!ok||!valid(q)){status_message(status,StatusTone::warning,QStringLiteral("Invalid filter. Correct UTC, exact address/MAC or numeric bounds; existing snapshot unchanged."));return;}applied=q;current={};current_correlations.clear();correlations->clearContents();correlations->setRowCount(0);correlation_status->clear();current_associations.clear();asset_table->clearContents();asset_table->setRowCount(0);asset_status->clear();visible={};cursor.reset();offset=0;range.reset();chronological.clear();reversals.clear();if(timeline_mode){plot->present({},{});relation->clear();relation_label->clear();time_label->clear();}table->setRowCount(0);details->clear();coverage->clear();start(Operation::query,applied);});
        QObject::connect(cancel,&QPushButton::clicked,view,[this]{if(stop)stop->store(true);status_message(status,StatusTone::notice,QStringLiteral("Cancelling at the next bounded source operation..."));});
        QObject::connect(older,&QPushButton::clicked,view,[this]{if(visible.more&&!visible.indices.empty()){if(timeline_mode)offset+=page_size;else cursor=key(current.rows[visible.indices.back()]);render();}});QObject::connect(first,&QPushButton::clicked,view,[this]{cursor.reset();offset=0;render();});
        QObject::connect(table,&QTableWidget::itemSelectionChanged,view,[this]{const auto* e=selected();details->setPlainText(e?normalized_preview_text(QByteArray::fromStdString(events::json(*e))):QString{});
            if(timeline_mode){relation->clear();if(e){const auto idx=visible.indices[static_cast<std::size_t>(table->currentRow())];plot->highlight(idx);const auto links=timeline::related(current.rows,idx);for(auto i:links.indices){const auto& linked=current.rows[i];relation->addItem(type_name(linked.origin.source)+QStringLiteral(" · ")+str(linked.origin.record),QVariant::fromValue(static_cast<qulonglong>(i)));}relation_label->setText(QStringLiteral("%1 explicitly related records in sample · %2 referenced records not matched (filtered, unavailable, removed or outside sample; not proof of deletion). No IP-only or adjacency joins.").arg(static_cast<qulonglong>(links.indices.size())).arg(static_cast<qulonglong>(links.unmatched)));}else{plot->highlight({});relation_label->clear();}}
            buttons();});
        if(timeline_mode){plot->choose=[this](std::size_t i){select_index(i);};
            QObject::connect(clock,&QComboBox::currentIndexChanged,view,[this](int){reset_clock();});
            QObject::connect(fit,&QPushButton::clicked,view,[this]{reset_clock();});
            QObject::connect(zoom_in,&QPushButton::clicked,view,[this]{if(range){range=timeline::zoom(*range,true);offset=0;render();}});
            QObject::connect(zoom_out,&QPushButton::clicked,view,[this]{if(range){range=timeline::zoom(*range,false);offset=0;render();}});
            QObject::connect(earlier,&QPushButton::clicked,view,[this]{if(range){range=timeline::pan(*range,false);offset=0;render();}});
            QObject::connect(later,&QPushButton::clicked,view,[this]{if(range){range=timeline::pan(*range,true);offset=0;render();}});
            QObject::connect(relation,&QComboBox::currentIndexChanged,view,[this](int){buttons();});
            QObject::connect(jump,&QPushButton::clicked,view,[this]{if(relation->currentIndex()>=0){const auto idx=static_cast<std::size_t>(relation->currentData().toULongLong());if(idx>=current.rows.size())return;if(std::find(chronological.begin(),chronological.end(),idx)==chronological.end()){const auto next=current.rows[idx].time.epoch_ms?timeline::Clock::observation:timeline::Clock::untimed;const QSignalBlocker block(clock);clock->setCurrentIndex(static_cast<int>(next));range=timeline::extent(current.rows,next);offset=0;render();}select_index(idx);}});
            QObject::connect(research,&QPushButton::clicked,view,[this]{if(const auto* e=selected();e&&anchor(*e)){selected_target=*e;start(Operation::research_context,applied);}});
        }
        QObject::connect(recheck,&QPushButton::clicked,view,[this]{if(const auto* e=selected()){selected_target=*e;start(Operation::check,applied);}});
        QObject::connect(open,&QPushButton::clicked,view,[this]{if(const auto* e=selected()){selected_target=*e;start(Operation::open_packet,applied);}});
        QObject::connect(save,&QPushButton::clicked,view,[this]{export_targets.clear();for(auto i:visible.indices)if(current.rows[i].exportable())export_targets.push_back(current.rows[i]);if(export_targets.empty())return;
            if(QMessageBox::question(view,QStringLiteral("Approve filtered page export"),QStringLiteral("Export %1 eligible retained records from this displayed page; %2 temporary/derived/unsupported rows omitted. Private IPs, local paths, scoped identity and provenance may be included. Each record will be rechecked; any changed/unavailable record refuses the whole export. No upload or encryption.").arg(static_cast<qulonglong>(export_targets.size())).arg(static_cast<qulonglong>(visible.indices.size()-export_targets.size())),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes)return;
            export_dir=QFileDialog::getExistingDirectory(view,QStringLiteral("Select private export directory"));if(!export_dir.isEmpty())start(Operation::export_page,applied);
        });
        QObject::connect(&poll,&QTimer::timeout,view,[this]{if(!job.valid()||job.wait_for(std::chrono::seconds(0))!=std::future_status::ready)return;poll.stop();try{auto result=job.get();if(result.cancelled){status_message(status,StatusTone::notice,QStringLiteral("Cancelled; no new results published."));buttons();return;}
            if(operation==Operation::query){current=std::move(result);if(timeline_mode){range=timeline::extent(current.rows,mode());reversals=timeline::conflicts(current.rows);offset=0;}QStringList lines;for(const auto& c:current.coverage)lines.append(str(c.label)+QStringLiteral(": ")+str(c.status)+QStringLiteral(" · examined %1%2").arg(static_cast<qulonglong>(c.examined)).arg(c.partial?QStringLiteral(" · PARTIAL"):QString{}));coverage->setPlainText(lines.join(QLatin1Char('\n')));render();}
            else if(operation==Operation::export_page){const bool unchanged=std::all_of(export_targets.begin(),export_targets.end(),[&](const auto& e){return exact(result.rows,e)!=nullptr;});if(!unchanged)status_message(status,StatusTone::warning,QStringLiteral("Export refused: record changed, expired, removed, unavailable or outside refreshed sample. Refresh search."));else{const auto path=write_page(export_targets,export_dir);status_message(status,path.isEmpty()?StatusTone::error:StatusTone::success,path.isEmpty()?QStringLiteral("Export refused: unable to create complete private file."):QStringLiteral("Private filtered page exported: ")+path);}export_targets.clear();}
            else if(selected_target){const auto* e=exact(result.rows,*selected_target);if(!e)status_message(status,StatusTone::warning,QStringLiteral("Selected evidence changed, expired, deleted, unavailable or outside refreshed sample; no substitution. Refresh search."));else if(operation==Operation::research_context){if(const auto a=anchor(*e))show_observation_research(view,storage,*a,str(e->origin.scope+" / "+e->origin.record));}else if(operation==Operation::open_packet){const auto* n=std::get_if<events::Network>(&e->payload);const auto pos=e->origin.record.find(':');std::int64_t id{};if(n&&pos!=std::string::npos&&std::from_chars(e->origin.record.data(),e->origin.record.data()+pos,id).ec==std::errc{}&&id>0){if(on_accept)on_accept();inspect(str(e->origin.scope),n->a,id,n->vlan);}}else{status_message(status,StatusTone::success,QStringLiteral("Exact normalized source record matched at recheck; not original authenticity."));if(const auto* n=std::get_if<events::Network>(&e->payload);n&&e->origin.source==Source::saved_packet){bool unavailable=false;const auto path=storage.find_evidence(str(n->segment),unavailable);status->setText(status->text()+(path.isEmpty()?(unavailable?QStringLiteral(" Raw PCAP location unavailable."):QStringLiteral(" Raw PCAP missing from configured locations.")):QStringLiteral(" Raw PCAP located; bytes not verified.")));}}selected_target.reset();}
        }catch(const std::exception&){status_message(status,StatusTone::error,QStringLiteral("Source query failed; no new evidence published."));}buttons();});
        QObject::connect(correlations,&QTableWidget::itemSelectionChanged,view,[this]{
            const int row=correlations->currentRow();
            if(row<0||static_cast<std::size_t>(row)>=current_correlations.size())return;
            const auto& g=current_correlations[static_cast<std::size_t>(row)];
            if(g.rows.empty())return;
            const auto target=g.rows.front();
            const auto it=std::find(visible.indices.begin(),visible.indices.end(),target);
            if(it!=visible.indices.end()){const int r=static_cast<int>(it-visible.indices.begin());table->selectRow(r);table->setCurrentCell(r,0);}
            else status_message(status,StatusTone::notice,QStringLiteral("First correlation constituent is outside the current result page; page to it before selection."));
        });
        QObject::connect(asset_table,&QTableWidget::itemSelectionChanged,view,[this]{
            const int row=asset_table->currentRow();
            if(row<0||static_cast<std::size_t>(row)>=current_associations.size())return;
            const auto& g=current_associations[static_cast<std::size_t>(row)];
            if(g.rows.empty())return;
            const auto target=g.rows.front();
            const auto it=std::find(visible.indices.begin(),visible.indices.end(),target);
            if(it!=visible.indices.end()){const int r=static_cast<int>(it-visible.indices.begin());table->selectRow(r);table->setCurrentCell(r,0);}
            else status_message(status,StatusTone::notice,QStringLiteral("First association constituent is outside the current result page; page to it before selection."));
        });
        QObject::connect(hunt_session,&QPushButton::clicked,view,[this]{
            std::optional<Key> selected_key;
            if(const auto* event=selected())selected_key=key(*event);
            std::optional<Filter> apply_search;
            show_hunt_session(view,storage,applied,selected_key,pivot_address(),apply_search);
            if(apply_search){fill_form(*apply_search);status_message(status,StatusTone::notice,QStringLiteral("Saved search loaded into the form; press Search / refresh to run it. No automatic acquisition."));}
        });
        QObject::connect(pivot_search,&QPushButton::clicked,view,[this]{
            const auto pivot=pivot_address();
            if(!pivot)return;
            address->setText(str(address_text(*pivot)));
            status_message(status,StatusTone::notice,QStringLiteral("Pivot address loaded into the Exact IP filter; press Search / refresh to run it. No automatic acquisition."));
        });
        QObject::connect(pivot_assets,&QPushButton::clicked,view,[this]{
            const auto pivot=pivot_address();
            if(!pivot)return;
            show_asset_history(view,storage,QString{},str(address_text(*pivot)));
        });
        QObject::connect(risk_review,&QPushButton::clicked,view,[this]{show_risk_review(view,storage,current.rows);});
        if(on_close){QObject::connect(close,&QPushButton::clicked,view,[this]{on_close();});}else close->hide();
        buttons();
    }
    ~Impl(){if(stop)stop->store(true);if(job.valid())job.wait();}

    timeline::Clock mode() const{return static_cast<timeline::Clock>(clock->currentIndex());}
    std::optional<ObservationAnchor> anchor(const Event& e) const{
        if(!e.time.epoch_ms)return {};
        if(e.origin.source==Source::saved_packet){if(const auto* n=std::get_if<events::Network>(&e.payload)){ObservationAnchor a{n->a,n->b,n->vlan,*e.time.epoch_ms};if(supported_association(a))return a;}}
        if(e.origin.source==Source::history||e.origin.source==Source::saved_finding||e.origin.source==Source::live_alert){if(const auto* f=std::get_if<events::FindingData>(&e.payload);f&&f->destination){ObservationAnchor a{f->source,*f->destination,f->vlan,*e.time.epoch_ms};if(supported_association(a))return a;}}
        return {};
    }
    const Event* selected() const{const int row=table->currentRow();if(row<0||table->selectedItems().isEmpty()||static_cast<std::size_t>(row)>=visible.indices.size())return nullptr;return &current.rows[visible.indices[static_cast<std::size_t>(row)]];}
    std::optional<Address> pivot_address() const{const auto* event=selected();return event?hunt::pivot_address(*event):std::optional<Address>{};}
    void buttons(){const bool busy=job.valid();table->setEnabled(!busy);correlations->setEnabled(!busy);asset_table->setEnabled(!busy);const auto* e=selected();run->setEnabled(!busy);cancel->setEnabled(busy);older->setEnabled(!busy&&visible.more);first->setEnabled(!busy&&(timeline_mode?offset>0:cursor.has_value()));recheck->setEnabled(!busy&&e);open->setEnabled(!busy&&e&&e->origin.source==Source::saved_packet&&static_cast<bool>(inspect));save->setEnabled(!busy&&std::any_of(visible.indices.begin(),visible.indices.end(),[this](auto i){return current.rows[i].exportable();}));
        if(timeline_mode){clock->setEnabled(!busy);plot->setEnabled(!busy);fit->setEnabled(!busy);for(auto* b:{zoom_in,zoom_out,earlier,later})b->setEnabled(!busy&&range.has_value()&&mode()!=timeline::Clock::untimed);jump->setEnabled(!busy&&relation->currentIndex()>=0);research->setEnabled(!busy&&e&&anchor(*e).has_value());}
        risk_review->setEnabled(!busy&&!current.rows.empty());
        hunt_session->setEnabled(!busy);
        pivot_search->setEnabled(!busy&&pivot_address().has_value());
        pivot_assets->setEnabled(!busy&&pivot_address().has_value());
    }
    void render_correlations(){
        if(timeline_mode)return;
        CorrelationInput input;input.rows=&current.rows;
        for(const auto& c:current.coverage)if(c.source)input.coverage.push_back({c.source,c.partial});
        const auto report=correlate(input);
        current_correlations=report.groups;
        const auto fmt=[](const CorrelationGroup& g,std::int64_t t){if(g.basis==events::TimeBasis::session_relative||g.basis==events::TimeBasis::derived_session)return QStringLiteral("Session +%1 ms").arg(static_cast<qulonglong>(t));return QDateTime::fromMSecsSinceEpoch(t,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
        const QSignalBlocker blocked(correlations);
        correlations->clearContents();correlations->setRowCount(static_cast<int>(current_correlations.size()));
        for(std::size_t i=0;i<current_correlations.size();++i){
            const auto& g=current_correlations[i];
            const QStringList cols{str(address_text(g.address)),g.vlan?QString::number(*g.vlan):QStringLiteral("unknown"),QString::fromLatin1(events::basis_name(g.basis)),str(g.scope),fmt(g,g.first_ms),fmt(g,g.last_ms),QString::number(static_cast<qulonglong>(g.rows.size())),(g.partial?QStringLiteral("PARTIAL · "):QString{})+str(g.note)};
            for(int col=0;col<cols.size();++col)correlations->setItem(static_cast<int>(i),col,new QTableWidgetItem(cols[col]));
        }
        correlations->clearSelection();correlations->setCurrentItem(nullptr);
        correlation_status->setText(QStringLiteral("%1 groups · %2 events examined · %3 omitted (unknown time or no shared address)%4. Windows are sequential and non-overlapping; no causation inferred.").arg(static_cast<qulonglong>(current_correlations.size())).arg(static_cast<qulonglong>(report.events_examined)).arg(static_cast<qulonglong>(report.omitted)).arg(report.truncated?QStringLiteral(" · TRUNCATED"):QString{}));
    }
    static QString claim_text(ClaimStatus status,const std::vector<AssetClaim>& claims){
        if(status==ClaimStatus::no_claim)return QStringLiteral("AMBIGUOUS: no scoped claim");
        if(status==ClaimStatus::conflicting_claims)return QStringLiteral("AMBIGUOUS: %1 conflicting scoped claims").arg(static_cast<qulonglong>(claims.size()));
        if(claims.empty())return QStringLiteral("single scoped claim");
        const auto& c=claims.front();
        return QStringLiteral("single: %1 %2 (%3)").arg(str(c.kind)).arg(str(c.mac)).arg(str(c.scope));
    }
    void render_asset_correlations(){
        if(timeline_mode)return;
        CorrelationInput input;input.rows=&current.rows;
        for(const auto& c:current.coverage)if(c.source)input.coverage.push_back({c.source,c.partial});
        const auto report=asset_correlate(input);
        current_associations=report.associations;
        const auto fmt=[](const AssetAssociation& g,std::int64_t t){if(g.basis==events::TimeBasis::session_relative||g.basis==events::TimeBasis::derived_session)return QStringLiteral("Session +%1 ms").arg(static_cast<qulonglong>(t));return QDateTime::fromMSecsSinceEpoch(t,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
        const QSignalBlocker blocked(asset_table);
        asset_table->clearContents();asset_table->setRowCount(static_cast<int>(current_associations.size()));
        for(std::size_t i=0;i<current_associations.size();++i){
            const auto& g=current_associations[i];
            const QStringList cols{str(address_text(g.a)),claim_text(g.a_status,g.a_claims),str(address_text(g.b)),claim_text(g.b_status,g.b_claims),g.vlan?QString::number(*g.vlan):QStringLiteral("unknown"),QString::fromLatin1(events::basis_name(g.basis)),str(g.scope),fmt(g,g.first_ms),fmt(g,g.last_ms),QString::number(static_cast<qulonglong>(g.rows.size()))+QStringLiteral(" · ")+(g.partial?QStringLiteral("PARTIAL · "):QString{})+str(g.note)};
            for(int col=0;col<cols.size();++col)asset_table->setItem(static_cast<int>(i),col,new QTableWidgetItem(cols[col]));
        }
        asset_table->clearSelection();asset_table->setCurrentItem(nullptr);
        asset_status->setText(QStringLiteral("%1 associations · %2 communication candidates · %3 ambiguous endpoint claims · %4 omitted%5. Identity labels are scoped claims, not verified identity.").arg(static_cast<qulonglong>(current_associations.size())).arg(static_cast<qulonglong>(report.candidates)).arg(static_cast<qulonglong>(report.ambiguous_addresses)).arg(static_cast<qulonglong>(report.omitted)).arg(report.truncated?QStringLiteral(" · TRUNCATED"):QString{}));
    }
    void render(){if(timeline_mode){chronological=timeline::ordered(current.rows,mode(),range);offset=std::min(offset,chronological.size());const auto end=std::min(chronological.size(),offset+page_size);visible.indices.assign(chronological.begin()+static_cast<std::ptrdiff_t>(offset),chronological.begin()+static_cast<std::ptrdiff_t>(end));visible.more=end<chronological.size();
        plot->present(timeline::markers(current.rows,chronological,mode(),range),reversals);
        const auto fmt=[](std::int64_t t){return QDateTime::fromMSecsSinceEpoch(t,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
        const auto unknown=timeline::ordered(current.rows,timeline::Clock::untimed).size();
        time_label->setText((range?fmt(range->first)+QStringLiteral(" — ")+fmt(range->last):QStringLiteral("No UTC axis in this view"))+QStringLiteral(" · %1 in view / %2 sampled · %3 without occurrence UTC · %4 source-order reversal markers in sample. Click a marker repeatedly to cycle; blank intervals are not coverage guarantees.").arg(static_cast<qulonglong>(chronological.size())).arg(static_cast<qulonglong>(current.rows.size())).arg(static_cast<qulonglong>(unknown)).arg(static_cast<qulonglong>(reversals.size())));
        relation->clear();relation_label->setText(QStringLiteral("Select a row to inspect explicit sampled relationships."));}
        else {visible=page(current.rows,applied,cursor);}const QSignalBlocker blocked(table);table->clearContents();table->setRowCount(static_cast<int>(visible.indices.size()));details->clear();for(std::size_t i=0;i<visible.indices.size();++i){const auto& e=current.rows[visible.indices[i]];const auto f=fields(e);const auto receipt=timeline_mode&&mode()==timeline::Clock::receipt?timeline::time(e,mode()):std::nullopt;
        const auto shown_time=receipt?QDateTime::fromMSecsSinceEpoch(*receipt,QTimeZone::utc()).toString(Qt::ISODateWithMs):timestamp(e);
        const auto basis=receipt?QStringLiteral("Import receipt (not event UTC)"):QString::fromLatin1(events::basis_name(e.time.basis));
        const QStringList cols{shown_time,basis+(timeline_mode&&reversals.contains(visible.indices[i])?QStringLiteral(" / CLOCK REVERSAL"):QString{}),type_name(e.origin.source),disposition(e.origin.source),description(e),f.a?str(address_text(*f.a)):QStringLiteral("—"),f.b?str(address_text(*f.b)):QStringLiteral("—"),str(f.rule)+(f.level.empty()?QString{}:QStringLiteral(" / ")+str(f.level)),str(f.scope),str(e.origin.record)};for(int col=0;col<cols.size();++col)table->setItem(static_cast<int>(i),col,new QTableWidgetItem(cols[col]));}table->clearSelection();table->setCurrentItem(nullptr);table->scrollToTop();status_message(status,StatusTone::neutral,QStringLiteral("%1 rows on page · %2 matching rows in bounded search snapshot · %3 · see source coverage above; no match is not a safety verdict.").arg(static_cast<qulonglong>(visible.indices.size())).arg(static_cast<qulonglong>(current.rows.size())).arg(visible.more?QStringLiteral("More sampled results"):QStringLiteral("End of sampled results")));render_correlations();render_asset_correlations();buttons();}
    void start(Operation op,const Filter& filter){if(job.valid())return;operation=op;stop=std::make_shared<std::atomic_bool>(false);try{auto request=snapshot(storage,traffic,alerts,filter);job=std::async(std::launch::async,[request=std::move(request),flag=stop]() mutable{json_sources(request,*flag);return search(request,*flag);});status_message(status,StatusTone::notice,QStringLiteral("Reading bounded source samples in background..."));poll.start();buttons();}catch(const std::exception&){status_message(status,StatusTone::error,QStringLiteral("Could not start query"));buttons();}}
    void select_index(std::size_t i){const auto it=std::find(chronological.begin(),chronological.end(),i);if(it==chronological.end()){status_message(status,StatusTone::notice,QStringLiteral("Related record outside current clock/range. Select another clock or fit sampled times."));return;}const auto pos=static_cast<std::size_t>(it-chronological.begin());if(offset!=pos/page_size*page_size){offset=pos/page_size*page_size;render();}table->selectRow(static_cast<int>(pos-offset));table->setFocus();}
    void reset_clock(){range=timeline::extent(current.rows,mode());offset=0;render();}
    void adjust_split(int delta){const auto sizes=results_split->sizes();const int total=sizes[0]+sizes[1];if(total<=0)return;const int percent=std::clamp(sizes[0]*100/total+delta,25,75);results_split->setSizes({total*percent/100,total-total*percent/100});split_changed=true;}
    void fill_form(const Filter& filter){
        source->setCurrentIndex(filter.source?source->findData(static_cast<int>(*filter.source)):0);
        const auto utc_field=[](std::int64_t ms){return QDateTime::fromMSecsSinceEpoch(ms,QTimeZone::utc()).toString(Qt::ISODateWithMs);};
        from->setText(filter.from?utc_field(*filter.from):QString{});
        to->setText(filter.to?utc_field(*filter.to):QString{});
        address->setText(filter.address?str(address_text(*filter.address)):QString{});
        family->setText(filter.family?QString::number(*filter.family):QString{});
        vlan->setText(filter.vlan?QString::number(*filter.vlan):QString{});
        protocol->setText(filter.protocol?QString::number(*filter.protocol):QString{});
        port->setText(filter.port?QString::number(*filter.port):QString{});
        severity->setText(filter.severity?QString::number(*filter.severity):QString{});
        mac->setText(str(filter.mac));rule->setText(str(filter.rule));scope->setText(str(filter.scope));reference->setText(str(filter.reference));
        level->setCurrentIndex(filter.level.empty()?0:filter.level=="Review"?1:2);
    }
    bool consume_split_changed(){const bool changed=split_changed;split_changed=false;return changed;}
    int result_share() const{const auto sizes=results_split->sizes();const int total=sizes[0]+sizes[1];if(total<=0)return -1;return std::clamp(sizes[0]*100/total,25,75);}
    void apply_result_share(int percent){const auto sizes=results_split->sizes();const int total=sizes[0]+sizes[1];if(total<=0)return;const int clamped=std::clamp(percent,25,75);results_split->setSizes({total*clamped/100,total-total*clamped/100});}
};

EventExplorerView::EventExplorerView(QWidget* parent,Storage& storage,TrafficPage& traffic,AlertsPage& alerts,std::function<void(const QString&,Address,std::int64_t,unsigned)> inspect,const explorer::Filter& initial,bool timeline_mode,std::function<void()> on_close,std::function<void()> on_accept,std::function<void()> on_split_moved)
    :QWidget(parent),impl_(std::make_unique<Impl>(this,storage,traffic,alerts,std::move(inspect),initial,timeline_mode,std::move(on_close),std::move(on_accept),std::move(on_split_moved))){}
EventExplorerView::~EventExplorerView()=default;
bool EventExplorerView::consume_split_changed(){return impl_->consume_split_changed();}
int EventExplorerView::result_share() const{return impl_->result_share();}
void EventExplorerView::apply_result_share(int percent){impl_->apply_result_share(percent);}

void show_event_explorer(QWidget* parent,Storage& storage,TrafficPage& traffic,AlertsPage& alerts,const std::function<void(const QString&,Address,std::int64_t,unsigned)>& inspect,const explorer::Filter& initial,bool timeline_mode){
    QDialog dialog(parent);dialog.setObjectName(timeline_mode?QStringLiteral("investigativeTimelineDialog"):QStringLiteral("eventExplorerDialog"));dialog.setWindowTitle(timeline_mode?QStringLiteral("Investigative timeline"):QStringLiteral("Unified event explorer"));dialog.resize(1320,timeline_mode?950:760);
    auto* layout=new QVBoxLayout(&dialog);
    auto* view=new EventExplorerView(&dialog,storage,traffic,alerts,inspect,initial,timeline_mode,[&dialog]{dialog.reject();},[&dialog]{dialog.accept();});
    layout->addWidget(view);
    prepare_accessible_dialog(&dialog,true);dialog.exec();
    if(view->consume_split_changed()){const int share=view->result_share();if(share>=0){storage.workspace_layout.result_share=share;storage.persist();}}
}
}
