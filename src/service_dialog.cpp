// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "table_copy_menu.hpp"
#include "keyboard_navigation.hpp"
#include "service_dialog.hpp"
#include "normalized_dialog.hpp"
#include "cve_page.hpp"
#include "remediation_dialog.hpp"
#include <QComboBox>
#include <QVariant>
#include <QFileInfo>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QSizePolicy>
#include <QSignalBlocker>
#include <QMessageBox>
#include <QScreen>
#include <QUuid>
#include <QTimeZone>
#include <QStringList>
#include <array>
#include <algorithm>
#include <chrono>
#include <utility>
namespace ks {
namespace {
constexpr std::array<quint16,19> inspection_ports{21,22,25,53,80,110,139,143,443,445,554,631,3389,8000,8080,8443,8888,9100,5900};
QString q(const std::string& s) {return QString::fromStdString(s);}
void cell(QTableWidget* table,int row,int column,const QString& value) {auto* item=new QTableWidgetItem(value); item->setToolTip(value.toHtmlEscaped()); table->setItem(row,column,item);}
void setup(QTableWidget* table,const QStringList& columns) {install_table_copy_menu(table);table->setColumnCount(static_cast<int>(columns.size())); table->setHorizontalHeaderLabels(columns); table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setSelectionMode(QAbstractItemView::SingleSelection); table->horizontalHeader()->setStretchLastSection(true); table->setWordWrap(false);}
}
ServiceDialog::ServiceDialog(const Lan& lan,Ip target,const QString& path,const std::map<quint16,ServiceObservation>& saved,const QDateTime& saved_at,QWidget* parent,std::function<bool()> current,const QString& cpe_path,Storage* storage,const QString& history_key,const QString& asset_scope)
    :QDialog(parent),current_(std::move(current)),lan_(lan),target_(target),path_(path),cpe_path_(cpe_path),storage_(storage),history_key_(history_key),asset_scope_(asset_scope),observations_(saved),observed_at_(saved_at) {
    setWindowTitle(QStringLiteral("Services and CVE applicability: ")+q(ipv4(target_)));
    if(screen()) resize(qMax(360,qMin(1160,screen()->availableGeometry().width()-40)),qMax(300,qMin(820,screen()->availableGeometry().height()-60)));
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel(QStringLiteral("TCP inspection targets only this selected LAN address. Scan checks 19 TCP ports sequentially. Fixed HTTP HEAD on 80, 8000, 8080, 8888; TLS on 443 and 8443, with HEAD only after certificate validation against the selected IP. No certificate bypass, credentials, redirects or exploit attempts. Remote responses are unverified claims."),this);
    note->setWordWrap(true); layout->addWidget(note);
    auto* controls=new QHBoxLayout; scan_=new QPushButton(QStringLiteral("Approve and inspect selected device…"),this); scan_->setObjectName(QStringLiteral("inspectServices")); stop_=new QPushButton(QStringLiteral("Stop inspection / assessment"),this); stop_->setObjectName(QStringLiteral("stopServiceInspection")); controls->setObjectName(QStringLiteral("serviceInspectionControls"));
    history_button_=new QPushButton(QStringLiteral("View saved software history…"),this); history_button_->setObjectName(QStringLiteral("viewSoftwareHistory"));
    for(auto* button:{scan_,stop_,history_button_}) {
        button->setSizePolicy(QSizePolicy::Fixed,QSizePolicy::Fixed); controls->addWidget(button,0,Qt::AlignTop);
    }
    history_status_=new QLabel(history_key_.isEmpty()?QStringLiteral("History unavailable: no scoped MAC association. Live inspection remains available."):QStringLiteral("Completed inspections and returned DNS-SD claims are saved locally under the last observed MAC; indexed retention applies."),this);
    history_status_->setObjectName(QStringLiteral("softwareHistoryStatus")); history_status_->setTextFormat(Qt::PlainText); history_status_->setWordWrap(true); history_status_->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Preferred); controls->addWidget(history_status_,1); layout->addLayout(controls); mark_status(history_status_,history_key_.isEmpty()?StatusTone::warning:StatusTone::notice);
    connect(history_button_,&QPushButton::clicked,this,[this]{show_history();});
    scan_status_=new QLabel(this); scan_status_->setWordWrap(true); scan_status_->setTextFormat(Qt::PlainText); layout->addWidget(scan_status_);
    services_=new QTableWidget(this); services_->setObjectName(QStringLiteral("serviceObservations")); setup(services_,{QStringLiteral("TCP port"),QStringLiteral("Observation"),QStringLiteral("Protocol"),QStringLiteral("Reported CPE product"),QStringLiteral("Version"),QStringLiteral("Response evidence")}); layout->addWidget(services_,1);
    browse_button_=new QPushButton(QStringLiteral("Approve DNS-SD advertisement lookup…"),this);
    browse_button_->setObjectName(QStringLiteral("browseDeviceAdvertisements")); layout->addWidget(browse_button_);
    advertisements_=new QPlainTextEdit(this); advertisements_->setObjectName(QStringLiteral("deviceAdvertisements")); advertisements_->setReadOnly(true);
    // Reserve an actual layout row: Ignored can under-allocate the preview and
    // let its enforced widget height overlap the following assessment label.
    advertisements_->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Fixed);
    advertisements_->setFixedHeight(qMax(75,advertisements_->minimumSizeHint().height()));
    status_message(advertisements_,StatusTone::notice,QStringLiteral("No lookup performed. Advertisements are responder claims, not verified installed services.")); layout->addWidget(advertisements_);
    connect(browse_button_,&QPushButton::clicked,this,[this]{
        if(browsing_||scanning_||busy()||!target_current()||!lan_.scope.contains(target_)||!still_available(lan_)) return;
        if(QMessageBox::question(this,QStringLiteral("Approve DNS-SD lookup"),QStringLiteral("Send ten link-local multicast service-type queries, then up to 32 SRV/TXT queries for discovered instances on the selected LAN? Only replies from %1 will be displayed. Advertised endpoints are never contacted. Returned claims may be saved locally under the last observed MAC. If asset history was requested, a scoped reference to each saved observation is also retained. Approve only an authorized LAN.").arg(q(ipv4(target_))),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
        browsing_=true; if(storage_&&!history_key_.isEmpty())status_message(history_status_,StatusTone::notice,QStringLiteral("Lookup running; no history saved yet.")); status_message(advertisements_,StatusTone::notice,QStringLiteral("Looking for advertised instances and SRV/TXT details (up to 28 seconds of query windows)…")); update_controls();
        browse_.start(QHostAddress(lan_.scope.local),target_,lan_.index,[this](QStringList rows,bool complete){
            browsing_=false;
            if(!target_current()||!still_available(lan_)) {status_message(advertisements_,StatusTone::warning,QStringLiteral("Device association changed; results discarded.")); update_controls(); return;}
            status_message(advertisements_,!complete?StatusTone::warning:rows.isEmpty()?StatusTone::notice:StatusTone::success,QStringLiteral("%1 · UTC %2 · unverified responder claims; advertised endpoints not contacted; absence proves nothing.\n%3").arg(complete?QStringLiteral("Bounded lookup finished"):QStringLiteral("Partial / unavailable"),QDateTime::currentDateTimeUtc().toString(Qt::ISODate),rows.isEmpty()?QStringLiteral("No matching advertisements observed"):rows.join(QLatin1Char('\n')))); save_dns_history(rows,complete); update_controls();
        },[this]{return target_current()&&lan_.scope.contains(target_)&&still_available(lan_);});
    });
    auto* assessment_note=new QLabel(QStringLiteral("Choose a reported or dictionary product. Research product CVEs without a version, or assess an independently established exact version. Both are offline research; product associations and upstream version leads do not prove installed software or vulnerability."),this); assessment_note->setObjectName(QStringLiteral("deviceAssessmentDescription")); assessment_note->setWordWrap(true); layout->addWidget(assessment_note);
    dictionary_=new QPushButton(QStringLiteral("Choose product from local CPE dictionary…"),this); dictionary_->setObjectName(QStringLiteral("chooseDeviceCpe")); layout->addWidget(dictionary_);
    connect(dictionary_,&QPushButton::clicked,this,[this]{choose_cpe();});
    auto* input=new QHBoxLayout;
    part_=new QComboBox(this); part_->setObjectName(QStringLiteral("cpePart"));
    part_->addItem(QStringLiteral("Application (a)"),QStringLiteral("a")); part_->addItem(QStringLiteral("OS / firmware (o)"),QStringLiteral("o")); part_->addItem(QStringLiteral("Hardware (h)"),QStringLiteral("h")); input->addWidget(part_);
    connect(part_,&QComboBox::currentIndexChanged,this,[this]{manual_=true; dictionary_candidate_=false; historical_candidate_=false; invalidate_assessment();});
    vendor_=new QLineEdit(this); vendor_->setObjectName(QStringLiteral("cpeVendor")); vendor_->setPlaceholderText(QStringLiteral("CPE vendor (lowercase)")); product_=new QLineEdit(this); product_->setObjectName(QStringLiteral("cpeProduct")); product_->setPlaceholderText(QStringLiteral("CPE product (lowercase)")); version_=new QLineEdit(this); version_->setObjectName(QStringLiteral("cpeVersion")); version_->setPlaceholderText(QStringLiteral("Exact version"));
    for(auto* field:{vendor_,product_,version_}) {field->setMaxLength(80); input->addWidget(field); connect(field,&QLineEdit::textChanged,this,[this,field]{manual_=true; historical_candidate_=false; if(field!=version_) dictionary_candidate_=false; invalidate_assessment();});}
    layout->addLayout(input); provenance_=new QLabel(this); provenance_->setTextFormat(Qt::PlainText); layout->addWidget(provenance_);
    auto* assess_controls=new QHBoxLayout; evaluate_=new QPushButton(QStringLiteral("Assess local CVEs"),this); evaluate_->setObjectName(QStringLiteral("assessLocalCves")); continue_=new QPushButton(QStringLiteral("Continue catalog scan"),this); research_=new QPushButton(QStringLiteral("Open selected CVE in Intelligence"),this); research_->setObjectName(QStringLiteral("researchDeviceCve")); product_research_=new QPushButton(QStringLiteral("Research product CVEs (any version)"),this); product_research_->setObjectName(QStringLiteral("researchProductCves")); assess_controls->addWidget(product_research_); assess_controls->addWidget(evaluate_); assess_controls->addWidget(continue_); assess_controls->addWidget(research_); layout->addLayout(assess_controls);
    index_button_=new QPushButton(QStringLiteral("Prepare / refresh local CVE product index…"),this); index_button_->setObjectName(QStringLiteral("prepareCveProductIndex")); layout->addWidget(index_button_);
    connect(index_button_,&QPushButton::clicked,this,[this]{prepare_index();});
    assessment_status_=new QLabel(this); assessment_status_->setObjectName(QStringLiteral("deviceAssessmentStatus")); assessment_status_->setWordWrap(true); assessment_status_->setTextFormat(Qt::PlainText); layout->addWidget(assessment_status_);
    candidates_=new QTableWidget(this); candidates_->setObjectName(QStringLiteral("applicabilityResults")); setup(candidates_,{QStringLiteral("CVE"),QStringLiteral("Assessment"),QStringLiteral("CVSS / source"),QStringLiteral("NVD CPE criteria")}); layout->addWidget(candidates_,1);
    auto* result_controls=new QHBoxLayout; result_controls->setObjectName(QStringLiteral("serviceResultControls")); result_controls->setSpacing(8);
    criteria_detail_=new QPushButton(QStringLiteral("View selected match criteria and conditions…"),this); criteria_detail_->setObjectName(QStringLiteral("viewMatchCriteria")); result_controls->addWidget(criteria_detail_,1);
    connect(criteria_detail_,&QPushButton::clicked,this,[this]{
        if(busy()||!target_current()||candidates_->currentRow()<0) return;
        const auto* item=candidates_->item(candidates_->currentRow(),3); if(!item) return;
        QDialog dialog(this); dialog.setWindowTitle(QStringLiteral("NVD match criteria and configuration context")); dialog.resize(900,600);
        auto* content=new QVBoxLayout(&dialog);
        auto* info=new QLabel(QStringLiteral("Source criteria and bounds, not verified device applicability. Copy a public matchCriteriaId to Intelligence → Match Criteria to research its official dictionary associations. Configuration excerpts may be incomplete; open the original CVE for full context."),&dialog);info->setWordWrap(true);content->addWidget(info);
        auto* details=new QPlainTextEdit(&dialog);details->setObjectName(QStringLiteral("matchCriteriaDetails"));details->setReadOnly(true);details->setPlainText(item->data(Qt::UserRole).toString());content->addWidget(details);
        auto* close=new QPushButton(QStringLiteral("Close"),&dialog);content->addWidget(close);connect(close,&QPushButton::clicked,&dialog,&QDialog::accept);prepare_accessible_dialog(&dialog);dialog.exec();
    });
    remediation_=new QPushButton(QStringLiteral("Research selected remediation…"),this); remediation_->setObjectName(QStringLiteral("researchDeviceRemediation")); result_controls->addWidget(remediation_,1); layout->addLayout(result_controls);
    connect(remediation_,&QPushButton::clicked,this,[this]{
        if(busy()||!target_current()||candidates_->currentRow()<0)return;
        const auto row=candidates_->currentRow();const auto* id=candidates_->item(row,0);const auto* criteria=candidates_->item(row,3);const auto* classification=candidates_->item(row,1);
        if(!id||!criteria||!classification)return;
        show_remediation(this,path_,id->text(),QStringLiteral("SELECTED RESEARCH CONTEXT (from the last assessment; not a verified installation)\n")+provenance_->text()+QStringLiteral("\n")+classification->text()+QStringLiteral("\nProduct: %1:%2:%3 | %4\n").arg(part_->currentData().toString(),vendor_->text(),product_->text(),research_mode_==cve::ResearchMode::product_only?QStringLiteral("Version not evaluated"):QStringLiteral("Supplied version: ")+version_->text())+criteria->data(Qt::UserRole).toString());
    });
    // QDialog retains its standard title-bar close and Escape rejection paths.
    connect(scan_,&QPushButton::clicked,this,[this]{start_scan();}); connect(stop_,&QPushButton::clicked,this,[this]{if(busy()){stop_assessment_.store(true); status_message(assessment_status_,StatusTone::notice,QStringLiteral("Stopping the local catalog operation…"));} else if(browsing_) {browse_.cancel(); browsing_=false; status_message(advertisements_,StatusTone::notice,QStringLiteral("Advertisement lookup cancelled.")); if(storage_&&!history_key_.isEmpty())status_message(history_status_,StatusTone::notice,QStringLiteral("Cancelled lookup not saved.")); update_controls();} else stop_scan();});
    connect(evaluate_,&QPushButton::clicked,this,[this]{assess(false);}); connect(product_research_,&QPushButton::clicked,this,[this]{assess(false,cve::ResearchMode::product_only);}); connect(continue_,&QPushButton::clicked,this,[this]{assess(true,research_mode_);});
    connect(research_,&QPushButton::clicked,this,[this]{if(!target_current()) {invalidate_assessment(); status_message(assessment_status_,StatusTone::warning,QStringLiteral("Device association changed; results discarded.")); return;} const auto row=candidates_->currentRow(); if(row>=0&&candidates_->item(row,0)){research_id_=candidates_->item(row,0)->text(); accept();}});
    connect(candidates_,&QTableWidget::currentCellChanged,this,[this](int,int,int,int){update_controls();});
    connect(services_,&QTableWidget::cellClicked,this,[this](int row,int){
        const auto* item=services_->item(row,0); if(!item) return; const auto it=observations_.find(static_cast<quint16>(item->text().toUInt()));
        if(it==observations_.end()||!it->second.service.product) {
            if(!manual_) {vendor_->clear(); product_->clear(); version_->clear(); manual_=true; dictionary_candidate_=false; historical_candidate_=false; invalidate_assessment();}
            return;
        }
        const auto& p=*it->second.service.product;
        const QSignalBlocker a(vendor_), b(product_), c(version_), d(part_); part_->setCurrentIndex(0); vendor_->setText(q(p.vendor)); product_->setText(q(p.name)); version_->setText(q(p.version)); manual_=false; dictionary_candidate_=false; historical_candidate_=false; invalidate_assessment();
    });
    poll_.setInterval(50); connect(&poll_,&QTimer::timeout,this,[this]{complete_assessment();});
    render_services(); invalidate_assessment();
}
ServiceDialog::~ServiceDialog(){browse_.cancel(); probe_.cancel(); poll_.stop(); stop_assessment_.store(true); if(job_.valid()) job_.wait(); if(index_job_.valid()) index_job_.wait();}
bool ServiceDialog::target_current() const {return !current_||current_();}
void ServiceDialog::choose_cpe(){
    if(browsing_||scanning_||busy()||!target_current()) return;
    if(cpe_path_.isEmpty()||!QFileInfo::exists(cpe_path_)) {status_box(this,StatusTone::warning,QStringLiteral("Local CPE dictionary"),QStringLiteral("Populate Intelligence → CPE first. The existing CVE catalog is independent.")); return;}
    QDialog picker(this); picker.setWindowTitle(QStringLiteral("Offline CPE product research")); picker.resize(width(),height());
    auto* layout=new QVBoxLayout(&picker); auto* page=new CvePage(cpe_path_,&picker,CvePage::Catalog::cpe_picker); layout->addWidget(page);
    auto* use=new QPushButton(QStringLiteral("Use selected part/vendor/product (leave version blank)"),&picker); layout->addWidget(use);
    auto* cancel=new QPushButton(QStringLiteral("Cancel"),&picker); layout->addWidget(cancel);
    std::optional<identity::Product> choice;
    connect(cancel,&QPushButton::clicked,&picker,&QDialog::reject);
    connect(use,&QPushButton::clicked,&picker,[&]{
        choice=page->selected_cpe();
        if(!choice) {status_box(&picker,StatusTone::warning,QStringLiteral("Choose product"),QStringLiteral("Select an active entry with supported literal vendor/product identifiers and wait for local loading to finish.")); return;}
        picker.accept();
    });
    prepare_accessible_dialog(&picker);
    if(picker.exec()!=QDialog::Accepted||!choice||!target_current()) return;
    const QSignalBlocker a(vendor_),b(product_),c(version_),d(part_);
    part_->setCurrentIndex(part_->findData(q(choice->part))); vendor_->setText(q(choice->vendor)); product_->setText(q(choice->name)); version_->clear(); manual_=true; dictionary_candidate_=true; historical_candidate_=false; invalidate_assessment();
}
void ServiceDialog::start_scan(){
    if(browsing_||scanning_||busy()||!target_current()||!lan_.scope.contains(target_)||!still_available(lan_)) return;
    if(QMessageBox::question(this,QStringLiteral("Approve selected device inspection"),QStringLiteral("Inspect %1 on %2? Only approve a device you own or are authorized to assess. TCP connections, TLS handshakes on 443/8443 and limited HTTP/HTTPS HEAD requests will be sent to this address. HTTPS requires successful certificate validation. Completed observations may be saved locally under the last observed MAC; indexed retention applies. If asset history was requested, scoped references to saved observations are also retained.").arg(q(ipv4(target_)),lan_.label),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    if(!target_current()||!still_available(lan_)) return;
    observations_.clear(); observed_at_=QDateTime::currentDateTimeUtc(); next_=0; ++scan_epoch_; scanning_=true;
    if(storage_&&!history_key_.isEmpty())status_message(history_status_,StatusTone::notice,QStringLiteral("Inspection running; no history saved yet."));
    part_->setCurrentIndex(0); vendor_->clear(); product_->clear(); version_->clear(); manual_=true; dictionary_candidate_=false; historical_candidate_=false; invalidate_assessment(); render_services(); next_port();
}
void ServiceDialog::next_port(){
    if(!scanning_) return;
    if(!target_current()||!still_available(lan_)||!lan_.scope.contains(target_)){stop_scan(); status_message(scan_status_,StatusTone::warning,QStringLiteral("Interface changed. Partial observations only; approve a new inspection.")); return;}
    if(next_>=inspection_ports.size()){scanning_=false; save_tcp_history(); render_services(); update_controls(); return;}
    const auto port=inspection_ports[next_++];
    probe_.start(QHostAddress(lan_.scope.local),QHostAddress(target_),port,[this,port](ServiceObservation observation){
        if(!scanning_) return;
        if(!target_current()||!still_available(lan_)){stop_scan(); status_message(scan_status_,StatusTone::warning,QStringLiteral("Interface changed. Partial observations only.")); return;}
        observations_[port]=std::move(observation); render_services(); QTimer::singleShot(50,this,[this,epoch=scan_epoch_]{if(epoch==scan_epoch_) next_port();});
    },(port==443||port==8443)?ServiceTransport::https:ServiceTransport::plain);
}
void ServiceDialog::stop_scan(){if(scanning_&&storage_&&!history_key_.isEmpty())status_message(history_status_,StatusTone::warning,QStringLiteral("Partial / stopped TCP inspection not saved.")); ++scan_epoch_; scanning_=false; probe_.cancel(); render_services(); update_controls();}
void ServiceDialog::render_services(){
    services_->setRowCount(0);
    for(const auto& [port,obs]:observations_){const int row=services_->rowCount(); services_->insertRow(row); cell(services_,row,0,QString::number(port)); cell(services_,row,1,obs.outcome==Outcome::open?QStringLiteral("Open"):obs.outcome==Outcome::refused?QStringLiteral("Refused"):QStringLiteral("No response / unknown")); cell(services_,row,2,obs.service.protocol.empty()?QStringLiteral("Unknown"):q(obs.service.protocol)); if(obs.service.product){const auto& p=*obs.service.product; cell(services_,row,3,q(p.vendor+" / "+p.name)); cell(services_,row,4,q(p.version));} cell(services_,row,5,q(obs.service.evidence));}
    services_->resizeColumnsToContents();
    const bool tls_issue=std::any_of(observations_.begin(),observations_.end(),[](const auto& entry){return entry.second.service.protocol=="TLS attempt";});
    status_message(scan_status_,scanning_?StatusTone::notice:!observed_at_.isValid()?StatusTone::notice:observations_.size()==inspection_ports.size()&&!tls_issue?StatusTone::success:StatusTone::warning,observed_at_.isValid()?QStringLiteral("%1 / %2 ports observed · %3 · %4 (UTC; session evidence, not verified software)").arg(static_cast<qulonglong>(observations_.size())).arg(static_cast<qulonglong>(inspection_ports.size())).arg(scanning_?QStringLiteral("Running"):observations_.size()==inspection_ports.size()?QStringLiteral("Finished"):QStringLiteral("Partial / stopped"),observed_at_.toString(Qt::ISODate)):QStringLiteral("No service inspection performed. Port hints are not product identification."));
    if(tls_issue&&!scanning_)scan_status_->setText(scan_status_->text()+QStringLiteral(" · TLS verification/handshake incomplete; review response evidence."));
}
void ServiceDialog::save_tcp_history(){
    if(!storage_||history_key_.isEmpty())return;
    if(!target_current()||!still_available(lan_)||observations_.size()!=inspection_ports.size())return;
    const auto at=QDateTime::currentMSecsSinceEpoch();
    const auto batch=QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
    std::vector<SoftwareRow> rows;
    for(const auto& [port,obs]:observations_){
        SoftwareRow row{at,batch+"-"+std::to_string(port),ipv4(target_),"TCP inspection",static_cast<int>(port),
            obs.outcome==Outcome::open?"Open":obs.outcome==Outcome::refused?"Refused":"Unknown",obs.service.protocol,{},{},{},obs.service.evidence};
        if(obs.service.product){const auto& product=*obs.service.product;row.vendor=product.vendor;row.product=product.name;row.version=product.version;}
        rows.push_back(std::move(row));
    }
    const bool saved=storage_->save_history(history_key_,rows,asset_scope_); status_message(history_status_,saved?StatusTone::success:StatusTone::error,saved?QStringLiteral("Completed TCP inspection saved to historical inventory."):QStringLiteral("TCP inspection not saved: indexed storage unavailable or write refused. Session observations remain visible."));
}
void ServiceDialog::save_dns_history(const QStringList& rows,bool complete){
    if(!storage_||history_key_.isEmpty()||!target_current()||!still_available(lan_))return;
    const SoftwareRow row{QDateTime::currentMSecsSinceEpoch(),QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(),ipv4(target_),"DNS-SD",0,
        complete?"Bounded lookup finished":"Partial / unavailable","DNS-SD",{},{},{},rows.join(QLatin1Char('\n')).toStdString()};
    if(rows.isEmpty()){status_message(history_status_,StatusTone::notice,QStringLiteral("No returned DNS-SD claims to save."));return;}
    const bool saved=storage_->save_history(history_key_,{row},asset_scope_); status_message(history_status_,saved?StatusTone::success:StatusTone::error,saved?QStringLiteral("DNS-SD responder claims saved to historical inventory."):QStringLiteral("DNS-SD claims not saved: indexed storage unavailable or evidence budget exceeded."));
}
void ServiceDialog::show_history(){
    if(!storage_||history_key_.isEmpty()||scanning_||browsing_||busy()||!target_current())return;
    QDialog history(this); history.setWindowTitle(QStringLiteral("Historical software and service observations")); history.resize(width(),height());
    auto* layout=new QVBoxLayout(&history);
    auto* note=new QLabel(QStringLiteral("Local history for the last observed MAC on this LAN. Records are not current presence, verified installed software, or vulnerability findings. IP addresses can change. Missing drives and expired records may limit coverage."),&history);note->setWordWrap(true);layout->addWidget(note);
    auto* status=new QLabel(&history);status->setTextFormat(Qt::PlainText);status->setWordWrap(true);layout->addWidget(status);
    auto* search=new QHBoxLayout;auto* filter_vendor=new QLineEdit(&history);auto* filter_product=new QLineEdit(&history);auto* apply_filter=new QPushButton(QStringLiteral("Filter / reset"),&history);filter_vendor->setPlaceholderText(QStringLiteral("Exact reported vendor (optional)"));filter_product->setPlaceholderText(QStringLiteral("Exact reported product (optional)"));filter_vendor->setMaxLength(80);filter_product->setMaxLength(80);search->addWidget(filter_vendor);search->addWidget(filter_product);search->addWidget(apply_filter);layout->addLayout(search);
    auto* table=new QTableWidget(&history);table->setObjectName(QStringLiteral("softwareHistoryRows"));setup(table,{QStringLiteral("Observed UTC"),QStringLiteral("Observed IP"),QStringLiteral("Source"),QStringLiteral("Port"),QStringLiteral("Observation"),QStringLiteral("Protocol"),QStringLiteral("Vendor"),QStringLiteral("Product"),QStringLiteral("Version")});layout->addWidget(table,2);
    auto* evidence=new QPlainTextEdit(&history);evidence->setReadOnly(true);layout->addWidget(evidence,1);
    auto* buttons=new QHBoxLayout;auto* latest=new QPushButton(QStringLiteral("Latest"),&history);auto* next=new QPushButton(QStringLiteral("Older observations"),&history);auto* use=new QPushButton(QStringLiteral("Research selected historical product"),&history);use->setObjectName(QStringLiteral("researchHistoricalProduct"));auto* close=new QPushButton(QStringLiteral("Close"),&history);buttons->addWidget(latest);buttons->addWidget(next);buttons->addWidget(use);buttons->addWidget(close);layout->addLayout(buttons);
    SoftwarePage page;SoftwareFilter filter;std::optional<identity::Product> choice;
    auto selected_product=[&]()->std::optional<identity::Product>{const auto index=table->currentRow();if(index<0||static_cast<std::size_t>(index)>=page.rows.size())return {};const auto& row=page.rows[static_cast<std::size_t>(index)];identity::Product product{row.vendor,row.product,row.version};if(row.source!="TCP inspection"||row.outcome!="Open"||!identity::valid_product(product))return {};return product;};
    auto load=[&](const SoftwareCursor& before){
        if(!target_current()){page={};status_message(status,StatusTone::warning,QStringLiteral("Device association changed. Close this view."));table->setRowCount(0);evidence->clear();use->setEnabled(false);next->setEnabled(false);return;}
        page=storage_->history(history_key_,before,filter);table->setRowCount(0);evidence->clear();use->setEnabled(false);
        for(const auto& row:page.rows){const int index=table->rowCount();table->insertRow(index);cell(table,index,0,QDateTime::fromMSecsSinceEpoch(row.at,QTimeZone::utc()).toString(Qt::ISODateWithMs));cell(table,index,1,q(row.address));cell(table,index,2,q(row.source));cell(table,index,3,row.port?QString::number(row.port):QStringLiteral("—"));cell(table,index,4,q(row.outcome));cell(table,index,5,q(row.protocol));cell(table,index,6,q(row.vendor));cell(table,index,7,q(row.product));cell(table,index,8,q(row.version));}
        table->resizeColumnsToContents();next->setEnabled(page.more&&!page.rows.empty());status_message(status,page.error.empty()?StatusTone::success:StatusTone::warning,QStringLiteral("%1 observation(s) on this page · %2%3").arg(static_cast<qulonglong>(page.rows.size())).arg(page.more?QStringLiteral("More retained history"):QStringLiteral("End of available history"),page.error.empty()?QString{}:QStringLiteral(" · Incomplete: ")+q(page.error)));
    };
    connect(table,&QTableWidget::currentCellChanged,&history,[&](int index,int,int,int){if(index>=0&&static_cast<std::size_t>(index)<page.rows.size()){const auto& row=page.rows[static_cast<std::size_t>(index)];evidence->setPlainText(QStringLiteral("Observation ID: ")+q(row.id)+QStringLiteral("\n")+q(row.evidence));}else evidence->clear();use->setEnabled(selected_product().has_value());});
    connect(apply_filter,&QPushButton::clicked,&history,[&]{
        const SoftwareFilter wanted{filter_vendor->text().trimmed().toStdString(),filter_product->text().trimmed().toStdString()};
        if(wanted.vendor.empty()!=wanted.product.empty()){status_box(&history,StatusTone::warning,QStringLiteral("Product filter"),QStringLiteral("Enter both exact reported identifiers, or clear both to show all history."));return;}
        filter=wanted;load({});
    });
    connect(latest,&QPushButton::clicked,&history,[&]{load({});});connect(next,&QPushButton::clicked,&history,[&]{if(!page.rows.empty()){const auto& last=page.rows.back();load({last.at,last.id});}});
    connect(use,&QPushButton::clicked,&history,[&]{choice=selected_product();if(choice&&target_current())history.accept();});connect(close,&QPushButton::clicked,&history,&QDialog::reject);
    auto* normalized=new QPushButton(QStringLiteral("Preview normalized software observation..."),&history);layout->insertWidget(layout->count()-1,normalized);
    connect(normalized,&QPushButton::clicked,&history,[&]{const auto index=table->currentRow();if(!target_current()||table->selectedItems().isEmpty()||index<0||static_cast<std::size_t>(index)>=page.rows.size())return;show_normalized(&history,events::software(page.rows[static_cast<std::size_t>(index)],history_key_.toUtf8().toStdString()));});
    load({});prepare_accessible_dialog(&history);const auto result=history.exec();
    disconnect(table,nullptr,&history,nullptr);
    if(result!=QDialog::Accepted||!choice||!target_current())return;
    const QSignalBlocker a(vendor_),b(product_),c(version_),d(part_);part_->setCurrentIndex(0);vendor_->setText(q(choice->vendor));product_->setText(q(choice->name));version_->setText(q(choice->version));manual_=false;dictionary_candidate_=false;historical_candidate_=true;invalidate_assessment();
}
void ServiceDialog::invalidate_assessment(){
    more_=false; cursor_=0; candidates_->setRowCount(0); status_message(assessment_status_,StatusTone::notice,QStringLiteral("No assessment for this input.")); status_message(provenance_,StatusTone::notice,historical_candidate_?QStringLiteral("Identity source: historical server response (unverified; not current installed version)"):dictionary_candidate_?QStringLiteral("Identity source: operator-selected dictionary candidate; version must be independently established."):manual_?QStringLiteral("Identity source: user-entered (not verified by KnetSentry)"):QStringLiteral("Identity source: selected server response (unverified)")); update_controls();
}
void ServiceDialog::assess(bool continuation,cve::ResearchMode mode){
    if(browsing_||scanning_||busy()||!target_current()||(continuation&&!more_)) return;
    identity::Product p{vendor_->text().trimmed().toStdString(),product_->text().trimmed().toStdString(),version_->text().trimmed().toStdString(),part_->currentData().toString().toStdString()};
    const auto validated=mode==cve::ResearchMode::product_only?identity::Product{p.vendor,p.name,"1",p.part}:p; if(mode==cve::ResearchMode::product_only)p.version.clear();
    if(!identity::valid_product(validated)){status_message(assessment_status_,StatusTone::warning,QStringLiteral("Choose a literal lowercase CPE part/vendor/product; version-specific assessment also requires an exact version. Wildcards are unsupported.")); return;}
    research_mode_=mode;
    if(!continuation) {cursor_=0; candidates_->setRowCount(0);}
    else candidates_->setRowCount(0);
    stop_assessment_.store(false); job_=std::async(std::launch::async,[path=path_.toStdString(),p,cursor=cursor_,mode,this]{return cve::assess(path,p,cursor,&stop_assessment_,mode);});
    status_message(assessment_status_,StatusTone::notice,QStringLiteral("Reading local catalog in a bounded background pass…")); poll_.start(); update_controls();
}
void ServiceDialog::prepare_index(){
    if(browsing_||scanning_||busy()||path_.isEmpty()||!target_current()) return;
    if(QMessageBox::question(this,QStringLiteral("Prepare local CVE product index"),QStringLiteral("Build or refresh a derived index inside the existing local CVE database? This reads the catalog, writes additional index tables and needs free storage space. Original CVE records are unchanged. No network requests. Stop preserves committed batches; the original scan remains available until the index is current."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    invalidate_assessment(); stop_assessment_.store(false); index_progress_.store(0);
    index_job_=std::async(std::launch::async,[path=path_.toStdString(),this]{return cve::prepare_product_index(path,&stop_assessment_,&index_progress_);});
    status_message(assessment_status_,StatusTone::notice,QStringLiteral("Preparing local product index…")); poll_.start(); update_controls();
}
void ServiceDialog::complete_assessment(){
    if(index_job_.valid()) {
        if(index_job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) {
            if(!stop_assessment_.load()) status_message(assessment_status_,StatusTone::notice,QStringLiteral("Preparing local product index · %1 records committed this run…").arg(static_cast<qulonglong>(index_progress_.load())));
            return;
        }
        const auto built=index_job_.get(); poll_.stop();
        status_message(assessment_status_,built.ready?StatusTone::success:built.cancelled?StatusTone::notice:StatusTone::error,QStringLiteral("%1 · %2 records committed this run. %3").arg(built.ready?QStringLiteral("Product index ready at completion"):built.cancelled?QStringLiteral("Index preparation stopped; resume with Prepare / refresh"):QStringLiteral("Index preparation incomplete; original scan available")).arg(static_cast<qulonglong>(built.processed)).arg(q(built.error)));
        update_controls(); return;
    }
    if(!job_.valid()||job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) return;
    const auto result=job_.get(); poll_.stop();
    if(!target_current()) {invalidate_assessment(); status_message(assessment_status_,StatusTone::warning,QStringLiteral("Device association changed; results discarded.")); return;}
    cursor_=result.next; more_=result.more&&result.error.empty();
    candidates_->setRowCount(0); for(const auto& candidate:result.rows){const int row=candidates_->rowCount(); candidates_->insertRow(row); cell(candidates_,row,0,q(candidate.id)); cell(candidates_,row,1,result.product_only?QStringLiteral("Product association: applicability undetermined"):candidate.version_match?QStringLiteral("Potential upstream version match"):QStringLiteral("Manual review: conditions unknown")); cell(candidates_,row,2,q(candidate.score)); cell(candidates_,row,3,q(candidate.criteria)); candidates_->item(row,3)->setData(Qt::UserRole,q(candidate.details));}
    candidates_->resizeColumnsToContents();
    status_message(assessment_status_,!result.error.empty()?StatusTone::error:!result.indexed||more_?StatusTone::warning:StatusTone::success,(result.product_only?QStringLiteral("Product-only research; version not evaluated; applicability undetermined. "):QString{})+(historical_candidate_&&!result.product_only?QStringLiteral("Historical reported version only; current applicability undetermined. "):QString{})+(result.indexed?QStringLiteral("Indexed lookup · "):QStringLiteral("Catalog scan (index absent or not current) — use Prepare / refresh local CVE product index for faster research · "))+QStringLiteral("%1 candidate(s) on this page · %2 records examined this pass · %3. No match is not a clean-device guarantee. Catalog updates between pages may affect results. %4").arg(static_cast<qulonglong>(result.rows.size())).arg(result.examined).arg(!result.error.empty()?QStringLiteral("Incomplete / failed"):more_?QStringLiteral("Partial: continue to inspect more records"):(result.indexed?QStringLiteral("Reached end of indexed product candidates"):QStringLiteral("Reached end of current catalog")),q(result.error))); update_controls();
}
void ServiceDialog::update_controls(){
    const bool idle=!browsing_&&!scanning_&&!busy(); scan_->setEnabled(idle); history_button_->setEnabled(idle&&storage_&&!history_key_.isEmpty()); browse_button_->setEnabled(idle); stop_->setEnabled(browsing_||scanning_||busy()); evaluate_->setEnabled(idle&&!path_.isEmpty()); product_research_->setEnabled(idle&&!path_.isEmpty()); criteria_detail_->setEnabled(idle&&candidates_->currentRow()>=0); remediation_->setEnabled(idle&&candidates_->currentRow()>=0); index_button_->setEnabled(idle&&!path_.isEmpty()); continue_->setEnabled(idle&&more_); research_->setEnabled(idle&&candidates_->currentRow()>=0); services_->setEnabled(idle); part_->setEnabled(idle); dictionary_->setEnabled(idle&&!cpe_path_.isEmpty()); for(auto* field:{vendor_,product_,version_}) field->setEnabled(idle);
}
}
