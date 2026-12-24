// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#pragma once
#include "dashboard_model.hpp"
#include "anomaly_model.hpp"
#include "status_message.hpp"
#include "alert_history.hpp"
#include "operational_audit.hpp"
#include "packet_index.hpp"
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QGridLayout>
#include <QGroupBox>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QTimeZone>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFontMetrics>
#include <QSizePolicy>
#include <QStringList>
#include <QLineF>
#include <functional>
#include <future>
#include <limits>

namespace ks::dashboard {
inline QString number(std::uint64_t n){return QString::number(static_cast<qulonglong>(n));}
inline QString utc(std::int64_t at){return QDateTime::fromMSecsSinceEpoch(at,QTimeZone::utc()).toString(Qt::ISODateWithMs);}
inline constexpr std::array<const char*,4> protocols{"TCP","UDP","ICMP / ICMPv6","Other IP"};
struct Stored {
    QString history_state{QStringLiteral("Not sampled")},packet_state{QStringLiteral("Not sampled")},catalog_state{QStringLiteral("Not sampled")};
    bool history_available{},packet_available{};
    RuleSample history;
    std::array<unsigned,4> incidents{};
    PacketSample packets;
    std::array<std::int64_t,4> receipts{};
    std::int64_t sampled_at{};
};
// Paths originate only in the already configured/validated storage selections.
// The worker returns aggregates only, never endpoints, digests, or paths.
inline Stored read_stored(const std::string& history_path,const std::string& packet_path,const std::string& audit_path,std::int64_t cutoff){
    Stored out;std::string error;
    if(!history_path.empty()){
        const auto page=read_alert_history(history_path);
        if(page.error.empty()){
            out.history_available=true;out.history_state=page.more?QStringLiteral("Partial: newest 200 retained alert rows"):QStringLiteral("Retained alert rows (not lifetime totals)");
            for(const auto& row:page.rows){
                std::optional<std::int64_t> at;
                if(row.started_ms>0&&row.elapsed_ms<=static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()-row.started_ms))at=row.started_ms+static_cast<std::int64_t>(row.elapsed_ms);
                out.history.add(row.rule,at);++out.incidents[static_cast<std::size_t>(row.state)];
            }
        }else out.history_state=QStringLiteral("Unavailable / unreadable");
    }else out.history_state=QStringLiteral("No available retained alert store");
    if(!packet_path.empty()){
        PacketQuery q;q.cutoff_us=cutoff;
        const auto rows=query_packets(packet_path,q,error);
        if(rows){out.packet_available=true;out.packet_state=rows->size()==200?QStringLiteral("Partial: 200 newest inserted rows in Traffic selection"):QStringLiteral("Retained rows in Traffic selection (up to 200)");
            for(const auto& row:*rows)out.packets.add(row.protocol,row.ip_bytes,row.time_us/1000);
        }else out.packet_state=QStringLiteral("Unavailable / unreadable");
    }else out.packet_state=QStringLiteral("No available selected packet index");
    if(!audit_path.empty()){
        error.clear();const auto rows=audit::imports(audit_path,0,error);
        if(error.empty()){
            out.catalog_state=QStringLiteral("Latest receipt per catalog within newest %1 receipts; not upstream coverage").arg(rows.size());
            for(const auto& r:rows){auto& at=out.receipts[static_cast<std::size_t>(r.catalog-1)];at=std::max(at,r.at);}
        }else out.catalog_state=QStringLiteral("Import receipt history unavailable");
    }else out.catalog_state=QStringLiteral("No available import receipt store");
    out.sampled_at=QDateTime::currentMSecsSinceEpoch();return out;
}
struct Snapshot {
    bool active{},measured{},saved_available{};
    QString source,scope,mode,measurement,inventory,health,recording,storage,notices,packet_scope;
    StatusTone health_tone{StatusTone::neutral};
    QString flow,alerts,findings;
    std::array<std::uint64_t,4> packet_protocols{},packet_bytes{};
    RuleSample live_rules,saved_rules;
    Series series;
    Stored stored;
    std::int64_t at{};
};
// Painter uses only bounded numeric aggregates. Missing data never renders a zero bar/line.
class Chart final : public QWidget {
public:
    explicit Chart(QWidget* parent):QWidget(parent){setMinimumHeight(std::max(145,fontMetrics().height()*8));setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Preferred);}
    void bars(QStringList names,std::vector<std::uint64_t> values,QString caption){
        names_=std::move(names);values_=std::move(values);caption_=std::move(caption);lines_.clear();line_mode_=false;update_access();update();
    }
    struct Point{double x{},y{};bool gap{};};
    void lines(QStringList names,std::vector<std::vector<Point>> points,QString caption){
        names_=std::move(names);lines_=std::move(points);caption_=std::move(caption);values_.clear();line_mode_=true;update_access();update();
    }
protected:
    void paintEvent(QPaintEvent*)override{
        QPainter p(this);p.setRenderHint(QPainter::Antialiasing);const auto pal=palette();p.fillRect(rect(),pal.brush(QPalette::Base));p.setPen(pal.color(QPalette::Text));
        const auto fm=p.fontMetrics();const int h=fm.height()+4;
        const QRect top(8,3,std::max(0,width()-16),h);p.drawText(top,Qt::AlignLeft|Qt::AlignVCenter,fm.elidedText(caption_,Qt::ElideRight,top.width()));
        if((line_mode_&&std::all_of(lines_.begin(),lines_.end(),[](const auto& line){return line.empty();}))||(!line_mode_&&values_.empty())){
            p.drawText(rect().adjusted(8,h, -8,-8),Qt::AlignCenter,QStringLiteral("No available measurements"));return;
        }
        if(line_mode_){
            double peak=1;for(const auto& line:lines_)for(const auto& pt:line)peak=std::max(peak,pt.y);
            QRectF plot(54,h+10,std::max(1,width()-66),std::max(1,height()-3*h-15));
            p.setPen(pal.color(QPalette::Mid));p.drawRect(plot);p.drawLine(QLineF(plot.left(),plot.center().y(),plot.right(),plot.center().y()));
            p.setPen(pal.color(QPalette::Text));p.drawText(QRectF(0,plot.top(),50,h),Qt::AlignRight,QString::number(peak,'g',3));p.drawText(QRectF(0,plot.bottom()-h,50,h),Qt::AlignRight,QStringLiteral("0"));
            const std::array styles{Qt::SolidLine,Qt::DashLine,Qt::DotLine};
            const std::array tones{StatusTone::neutral,StatusTone::warning,StatusTone::error};
            QStringList legend;
            for(std::size_t i=0;i<lines_.size();++i){
                const auto color=status_color(tones[i%3],pal.color(QPalette::Base),pal.color(QPalette::Text));p.setPen(QPen(color,2,styles[i%3]));
                std::optional<QPointF> previous;
                for(const auto& pt:lines_[i]){const QPointF pos(plot.left()+pt.x*plot.width(),plot.bottom()-pt.y/peak*plot.height());if(previous&&!pt.gap)p.drawLine(*previous,pos);else p.drawPoint(pos);previous=pos;}
                legend.append(names_.value(static_cast<qsizetype>(i))+QStringLiteral(" (%1)").arg(i%3==0?QStringLiteral("solid"):i%3==1?QStringLiteral("dash"):QStringLiteral("dot")));
            }
            p.setPen(pal.color(QPalette::Text));p.drawText(QRect(8,height()-2*h,width()-16,h),Qt::AlignLeft,QStringLiteral("Older                                      Latest"));p.drawText(QRect(8,height()-h,width()-16,h),Qt::AlignLeft,fm.elidedText(legend.join(QStringLiteral("  ·  ")),Qt::ElideRight,width()-16));
        }else{
            const auto maximum=std::max<std::uint64_t>(1,*std::max_element(values_.begin(),values_.end()));
            const int row_h=std::max(1,(height()-h-8)/static_cast<int>(values_.size()));const int name_w=std::max(1,width()*42/100),bar_w=std::max(1,width()-name_w-80);
            for(std::size_t i=0;i<values_.size();++i){const int y=h+static_cast<int>(i)*row_h;const QRect name(8,y,name_w-8,row_h);p.setPen(pal.color(QPalette::Text));p.drawText(name,Qt::AlignLeft|Qt::AlignVCenter,fm.elidedText(names_.value(static_cast<qsizetype>(i)),Qt::ElideRight,name.width()));
                p.fillRect(QRectF(name_w,y+3,static_cast<double>(bar_w)*static_cast<double>(values_[i])/static_cast<double>(maximum),std::max(1,row_h-6)),pal.brush(QPalette::Highlight));p.drawText(QRect(name_w+bar_w+5,y,70,row_h),Qt::AlignLeft|Qt::AlignVCenter,number(values_[i]));}
        }
    }
private:
    void update_access(){QStringList desc{caption_};if(line_mode_){for(std::size_t i=0;i<lines_.size();++i)if(!lines_[i].empty())desc.append(names_.value(static_cast<qsizetype>(i))+QStringLiteral(" latest plotted: ")+QString::number(lines_[i].back().y,'g',6));}else for(std::size_t i=0;i<values_.size();++i)desc.append(names_.value(static_cast<qsizetype>(i))+QStringLiteral(": ")+number(values_[i]));setAccessibleName(desc.join(QStringLiteral("; ")));setToolTip(QStringLiteral("<qt>")+desc.join(QLatin1Char('\n')).toHtmlEscaped().replace(QLatin1Char('\n'),QStringLiteral("<br>"))+QStringLiteral("</qt>"));}
    QStringList names_;QString caption_;std::vector<std::uint64_t> values_;std::vector<std::vector<Point>> lines_;bool line_mode_{};
};
class Panel final : public QWidget {
public:
    explicit Panel(QWidget* parent,bool redacted=false):QWidget(parent),redacted_(redacted){
        auto* layout=new QVBoxLayout(this);auto* controls=new QHBoxLayout;
        auto* heading=new QLabel(redacted?QStringLiteral("KnetSentry · Local SOC wallboard"):QStringLiteral("SOC overview"),this);auto font=heading->font();font.setPointSize(font.pointSize()+6);font.setBold(true);heading->setFont(font);controls->addWidget(heading,1);
        pause_=new QCheckBox(QStringLiteral("Pause visual updates"),this);pause_->setObjectName(QStringLiteral("socPause"));controls->addWidget(pause_);
        if(!redacted){refresh_=new QPushButton(QStringLiteral("Refresh retained samples"),this);refresh_->setObjectName(QStringLiteral("socRefresh"));controls->addWidget(refresh_);auto* wall=new QPushButton(QStringLiteral("Full-screen wallboard"),this);wall->setObjectName(QStringLiteral("socWallboard"));controls->addWidget(wall);connect(wall,&QPushButton::clicked,this,[this]{if(wallboard)wallboard();});connect(refresh_,&QPushButton::clicked,this,[this]{if(refresh)refresh();});}
        else{auto* close=new QPushButton(QStringLiteral("Exit wallboard (Esc)"),this);controls->addWidget(close);connect(close,&QPushButton::clicked,this,[this]{window()->close();});}
        layout->addLayout(controls);stamp_=new QLabel(this);stamp_->setObjectName(QStringLiteral("socStamp"));stamp_->setWordWrap(true);stamp_->setTextFormat(Qt::PlainText);layout->addWidget(stamp_);
        auto* grid=new QGridLayout;
        const std::array titles{"Capture / scope","Observed addresses","Flows and alerts","Capture / storage health","Retained alerts and incidents","Intelligence / notices"};
        for(std::size_t i=0;i<titles.size();++i){auto* box=new QGroupBox(QString::fromLatin1(titles[i]),this);auto* col=new QVBoxLayout(box);headlines_[i]=new QLabel(box);headlines_[i]->setObjectName(QStringLiteral("socHeadline%1").arg(i));headlines_[i]->setTextFormat(Qt::PlainText);headlines_[i]->setWordWrap(true);auto emphasis=headlines_[i]->font();emphasis.setPointSize(emphasis.pointSize()+2);emphasis.setBold(true);headlines_[i]->setFont(emphasis);col->addWidget(headlines_[i]);cards_[i]=new QLabel(box);cards_[i]->setWordWrap(true);cards_[i]->setTextFormat(Qt::PlainText);cards_[i]->setObjectName(QStringLiteral("socCard%1").arg(i));col->addWidget(cards_[i]);grid->addWidget(box,static_cast<int>(i/3),static_cast<int>(i%3));}
        layout->addLayout(grid);
        if(redacted)layout->setAlignment(grid,Qt::AlignTop);
        auto* filter=new QHBoxLayout;window_=new QComboBox(this);window_->addItems({QStringLiteral("5 minutes"),QStringLiteral("15 minutes"),QStringLiteral("60 minutes")});window_->setObjectName(QStringLiteral("socWindow"));filter->addWidget(new QLabel(QStringLiteral("Chart window"),this));filter->addWidget(window_);
        metric_=new QComboBox(this);metric_->addItems({QStringLiteral("IP bytes"),QStringLiteral("Packets")});metric_->setAccessibleName(QStringLiteral("Live rate metric"));filter->addWidget(metric_);
        direction_=new QComboBox(this);direction_->addItems({QStringLiteral("All directions"),QStringLiteral("Inbound"),QStringLiteral("Outbound"),QStringLiteral("LAN")});direction_->setAccessibleName(QStringLiteral("Live direction"));filter->addWidget(direction_);
        source_=new QComboBox(this);source_->addItems({QStringLiteral("Live session"),QStringLiteral("Saved analysis"),QStringLiteral("Retained alert sample")});source_->setObjectName(QStringLiteral("socRuleSource"));source_->setAccessibleName(QStringLiteral("Rule and alert chart source"));filter->addWidget(source_);filter->addStretch();layout->addLayout(filter);
        auto* traffic_filter=new QHBoxLayout;traffic_filter->addWidget(new QLabel(QStringLiteral("Traffic chart source"),this));packet_source_=new QComboBox(this);packet_source_->addItems({QStringLiteral("Live session (rates / protocols)"),QStringLiteral("Retained packet sample (time / protocols)")});packet_source_->setObjectName(QStringLiteral("socProtocolSource"));packet_source_->setAccessibleName(QStringLiteral("Traffic chart source"));traffic_filter->addWidget(packet_source_);traffic_filter->addStretch();layout->addLayout(traffic_filter);
        auto* charts=new QGridLayout;rate_=new Chart(this);rate_->setObjectName(QStringLiteral("socRateChart"));distribution_=new Chart(this);distribution_->setObjectName(QStringLiteral("socProtocolChart"));trend_=new Chart(this);trend_->setObjectName(QStringLiteral("socTrendChart"));rules_=new Chart(this);rules_->setObjectName(QStringLiteral("socRuleChart"));rules_->setMinimumHeight(200);
        charts->addWidget(rate_,0,0);charts->addWidget(distribution_,0,1);charts->addWidget(trend_,1,0);charts->addWidget(rules_,1,1);charts->setColumnStretch(0,1);charts->setColumnStretch(1,1);layout->addLayout(charts,redacted?1:0);
        anomaly_=new QLabel(this);anomaly_->setObjectName(QStringLiteral("socAnomaly"));anomaly_->setWordWrap(true);anomaly_->setTextFormat(Qt::PlainText);anomaly_->setAccessibleName(QStringLiteral("Session-local anomaly screening"));layout->addWidget(anomaly_);
        if(redacted){for(auto* chart:{rate_,distribution_,trend_,rules_})chart->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Expanding);}
        if(!redacted){auto* drill=new QHBoxLayout;for(const auto& entry:{std::pair{QStringLiteral("Inspect Traffic"),2},std::pair{QStringLiteral("Inspect Intelligence"),4},std::pair{QStringLiteral("Storage settings"),5}}){auto* b=new QPushButton(entry.first,this);drill->addWidget(b);connect(b,&QPushButton::clicked,this,[this,index=entry.second]{if(navigate)navigate(index);});}auto* rule_button=new QPushButton(QStringLiteral("Inspect selected alert source"),this);rule_button->setObjectName(QStringLiteral("socInspectRules"));drill->addWidget(rule_button);connect(rule_button,&QPushButton::clicked,this,[this]{if(inspect_rules)inspect_rules(source_->currentIndex());});layout->addLayout(drill);}
        for(auto* combo:{window_,metric_,direction_,source_,packet_source_})connect(combo,&QComboBox::currentIndexChanged,this,[this]{render();});
        connect(pause_,&QCheckBox::toggled,this,[this](bool paused){if(refresh_)refresh_->setEnabled(!paused);render_stamp();});
    }
    std::function<void()> wallboard,refresh;
    std::function<void(int)> navigate,inspect_rules;
    bool paused()const{return pause_->isChecked();}
    void present(const Snapshot& value){if(paused())return;data_=value;if(redacted_){data_.source.clear();data_.scope.clear();data_.packet_scope.clear();}render();}
private:
    void render_stamp(){const auto at=data_.stored.sampled_at;const bool stale=at&&(data_.at<at||data_.at-at>30000);stamp_->setText((paused()?QStringLiteral("PAUSED · display frozen; capture continues · "):QString{})+QStringLiteral("Display sample: %1 · Retained sample: %2%3 · Bounded observations, not a safety or coverage verdict.").arg(data_.at?utc(data_.at):QStringLiteral("not sampled"),at?utc(at):QStringLiteral("not sampled"),stale?QStringLiteral(" (stale / clock changed)"):QString{}));}
    void card(std::size_t index,const QString& text,StatusTone tone=StatusTone::neutral){
        status_message(headlines_[index],tone,text.section(QLatin1Char('\n'),0,0));
        status_message(cards_[index],tone,text.section(QLatin1Char('\n'),1));
    }
    void render(){
        render_stamp();const auto& s=data_;const auto& h=s.stored;
        card(0,(s.active?(s.measured?QStringLiteral("Active · observed capture"):QStringLiteral("Active · awaiting / stale measurement")):QStringLiteral("Stopped · no live rates"))+QStringLiteral("\n")+s.mode+QStringLiteral(" · coverage unverified\n")+s.measurement+(redacted_?QStringLiteral("\nSource / scope identifiers hidden"):QStringLiteral("\n")+s.source+QStringLiteral("\n")+s.scope));
        card(1,s.inventory);card(2,s.flow+QStringLiteral("\n")+s.alerts+QStringLiteral("\n")+s.findings);
        card(3,s.health+QStringLiteral("\n")+s.recording+QStringLiteral("\n")+s.storage,s.health_tone);
        card(4,h.history_state+(h.history_available?QStringLiteral("\n%1 alert rows · %2 open · %3 investigating · %4 resolved").arg(h.history.total).arg(h.incidents[1]).arg(h.incidents[2]).arg(h.incidents[3]):QString{}));
        QStringList catalog{h.catalog_state};const std::array names{"CVE","CPE","Match","ATT&CK"};for(std::size_t i=0;i<names.size();++i)catalog.append(QString::fromLatin1(names[i])+QStringLiteral(": ")+(h.receipts[i]?utc(h.receipts[i]):QStringLiteral("unknown")));catalog.append(s.notices);card(5,catalog.join(QLatin1Char('\n')));
        const auto minutes=std::array<unsigned,3>{5,15,60}[static_cast<std::size_t>(window_->currentIndex())];const double span=minutes*60000.0;
        std::vector<std::vector<Chart::Point>> lines;QStringList legends;const std::array directions{"Inbound","Outbound","LAN"};
        for(std::size_t i=0;i<3;++i){if(direction_->currentIndex()&&direction_->currentIndex()!=static_cast<int>(i+1))continue;std::vector<Chart::Point> points;std::uint64_t previous{};
            if(s.active&&s.measured)for(const auto& row:s.series.rows()){const auto age=s.series.end()-row.end_ms;if(static_cast<double>(age)>span)continue;const double value=static_cast<double>(metric_->currentIndex()?row.delta.packets[i]:row.delta.bytes[i])*1000.0/static_cast<double>(row.duration_ms);points.push_back({1.0-static_cast<double>(age)/span,value,previous!=row.end_ms-row.duration_ms});previous=row.end_ms;}
            legends.append(QString::fromLatin1(directions[i]));lines.push_back(std::move(points));}
        rate_->lines(legends,std::move(lines),QStringLiteral("Live interval rates · %1/s · %2 min · gaps unmeasured").arg(metric_->currentText()).arg(minutes));
        const bool retained=packet_source_->currentIndex()!=0;direction_->setEnabled(!retained);
        if(retained){std::vector<Chart::Point> points;if(!h.packets.times.empty()){const auto bins=event_minutes(h.packets.times,minutes);for(std::size_t i=0;i<bins.size();++i)points.push_back({static_cast<double>(i)/static_cast<double>(bins.size()-1),static_cast<double>(bins[i]),false});}
            rate_->lines({QStringLiteral("Sample packets / minute")},{std::move(points)},h.packets.times.empty()?QStringLiteral("No sampled packet timestamps"):QStringLiteral("Sample packets / UTC minute · ends %1").arg(utc(*std::max_element(h.packets.times.begin(),h.packets.times.end()))));}
        std::vector<std::uint64_t> protocol_values;QStringList protocol_names;
        const auto& counts=retained?(metric_->currentIndex()?h.packets.protocols:h.packets.bytes):(metric_->currentIndex()?s.packet_protocols:s.packet_bytes);
        if(retained?h.packet_available:(s.active&&s.measured))for(std::size_t i=0;i<protocols.size();++i){protocol_names.append(QString::fromLatin1(protocols[i]));protocol_values.push_back(counts[i]);}
        distribution_->bars(protocol_names,std::move(protocol_values),(retained?h.packet_state+(h.packet_available?QStringLiteral(" · %1 packets").arg(h.packets.times.size()):QString{})+(!redacted_&&!s.packet_scope.isEmpty()?QStringLiteral(" · ")+s.packet_scope:QString{}):QStringLiteral("Live session protocol totals"))+QStringLiteral(" · ")+(metric_->currentIndex()?QStringLiteral("packets"):QStringLiteral("IP bytes")));
        const int source_index=source_->currentIndex();const auto& sample=source_index==0?s.live_rules:source_index==1?s.saved_rules:h.history;
        const auto ranking=sample.ranked();
        QStringList rule_names;std::vector<std::uint64_t> rule_values;unsigned other=0;for(std::size_t i=0;i<ranking.size();++i){const auto [count,index]=ranking[i];if(i>=7){other+=count;continue;}rule_names.append(index<rule_registry.size()?QString::fromLatin1(rule_registry[index].key):QStringLiteral("Unknown rule"));rule_values.push_back(count);}if(other){rule_names.append(QStringLiteral("Other displayed rules"));rule_values.push_back(other);}
        rules_->bars(rule_names,std::move(rule_values),source_->currentText()+((source_index==0?(s.active&&s.measured):source_index==1?s.saved_available:h.history_available)?QStringLiteral(" · %1 sampled rule rows (top 7 + other)").arg(sample.total):QStringLiteral(" · unavailable")));
        std::vector<Chart::Point> points;
        if(source_index==0){std::uint64_t previous{};if(s.active&&s.measured)for(const auto& row:s.series.rows()){const auto age=s.series.end()-row.end_ms;if(static_cast<double>(age)>span)continue;points.push_back({1.0-static_cast<double>(age)/span,static_cast<double>(row.delta.alerts),previous!=row.end_ms-row.duration_ms});previous=row.end_ms;}}
        else if(!sample.times.empty()){const auto bins=event_minutes(sample.times,minutes);for(std::size_t i=0;i<bins.size();++i)points.push_back({static_cast<double>(i)/static_cast<double>(bins.size()-1),static_cast<double>(bins[i]),false});}
        trend_->lines({source_index==0?QStringLiteral("Emitted / interval"):QStringLiteral("Sample rows / minute")},{std::move(points)},source_index==0?QStringLiteral("Live detector emissions · interval counts"):sample.times.empty()?QStringLiteral("No sampled event timestamps"):QStringLiteral("Sample counts / UTC minute · ends %1").arg(utc(*std::max_element(sample.times.begin(),sample.times.end()))));
        const auto fmt=[](double v){return QString::number(v,'g',4);};
        const auto section=[&](const anomaly::Report& report,const QString& name,const QString& unit,std::int64_t age_base,std::int64_t age_unit,const QString& age_suffix){
            if(!report.baseline.sufficient)return QStringLiteral("%1: insufficient session-local baseline (%2 usable of %3 examined, need %4); nothing flagged").arg(name).arg(static_cast<qulonglong>(report.baseline.samples)).arg(static_cast<qulonglong>(report.examined)).arg(static_cast<qulonglong>(report.options.min_baseline));
            QStringList out{QStringLiteral("%1: median %2 · MAD %3 · threshold %4 %5 · %6 examined · %7 flagged%8").arg(name).arg(fmt(report.baseline.median)).arg(fmt(report.baseline.mad)).arg(fmt(report.baseline.threshold)).arg(unit).arg(static_cast<qulonglong>(report.examined)).arg(static_cast<qulonglong>(report.flags.size())).arg(report.truncated?QStringLiteral(" · TRUNCATED"):QString{})};
            std::size_t shown=0;
            for(const auto& flag:report.flags){
                if(shown>=2){out.append(QStringLiteral("  · … %1 more flagged").arg(static_cast<qulonglong>(report.flags.size()-shown)));break;}
                const QString when=flag.at_ms>0?QStringLiteral("T-%1%2").arg((age_base-flag.at_ms)/age_unit).arg(age_suffix):QStringLiteral("index %1").arg(static_cast<qulonglong>(flag.index));
                out.append(QStringLiteral("  · %1 · %2 %3 vs median %4%5").arg(when).arg(fmt(flag.value)).arg(unit).arg(fmt(flag.median)).arg(flag.median>0?QStringLiteral(" · %1× median").arg(fmt(flag.multiple)):QStringLiteral(" · zero baseline")));
                ++shown;
            }
            return out.join(QLatin1Char('\n'));
        };
        QStringList screen{QStringLiteral("Anomaly screen · deterministic session-local robust baseline only: flag when value > median + max(6×MAD, 2×median, +1); no historical baseline, no new collection, no persistence")};
        if(s.active&&s.measured){
            const auto metric=metric_->currentIndex()?anomaly::Metric::packets_total:anomaly::Metric::bytes_total;
            const auto end=static_cast<std::int64_t>(s.series.end());
            screen.append(section(anomaly::screen_series(s.series,metric),QStringLiteral("Live ")+QString::fromLatin1(anomaly::metric_name(metric)),metric_->currentIndex()?QStringLiteral("packets/s"):QStringLiteral("bytes/s"),end,1000,QStringLiteral("s")));
            screen.append(section(anomaly::screen_series(s.series,anomaly::Metric::alerts),QStringLiteral("Live ")+QString::fromLatin1(anomaly::metric_name(anomaly::Metric::alerts)),QStringLiteral("alerts/interval"),end,1000,QStringLiteral("s")));
        }else screen.append(QStringLiteral("Live series: no active measured session; nothing screened"));
        if(packet_source_->currentIndex()!=0){
            if(h.packets.times.empty())screen.append(QStringLiteral("Retained packet sample: no sampled timestamps; nothing screened"));
            else{const auto latest=*std::max_element(h.packets.times.begin(),h.packets.times.end());screen.append(section(anomaly::screen_buckets(event_minutes(h.packets.times,minutes),latest),QStringLiteral("Retained packet sample"),QStringLiteral("packets/min"),latest,60000,QStringLiteral("min")));}
        }
        screen.append(QStringLiteral("Limitations: explainable screening aid, not a safety, coverage or intrusion verdict; screened values are part of their own baseline so sustained level shifts may not flag, while brief spikes against a stable baseline are the primary detection case; gradual trends inflate spread and may mask changes; single-unit blips against a zero baseline do not flag by design; flow summaries are cumulative session counters without a retained time series and are not screened; retained alert-history frequency is not screened in this increment"));
        anomaly_->setText(screen.join(QLatin1Char('\n')));
    }
    bool redacted_{};Snapshot data_;QCheckBox* pause_{};QPushButton* refresh_{};QLabel* stamp_{};std::array<QLabel*,6> cards_{},headlines_{};QComboBox *window_{},*metric_{},*direction_{},*source_{},*packet_source_{};Chart *rate_{},*distribution_{},*trend_{},*rules_{};QLabel* anomaly_{};
};
}
