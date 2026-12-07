// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "service_dialog.hpp"
#include "cve_page.hpp"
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
#include <QSignalBlocker>
#include <QMessageBox>
#include <QScreen>
#include <QStringList>
#include <array>
#include <chrono>
#include <utility>
namespace ks {
namespace {
constexpr std::array<quint16,19> inspection_ports{21,22,25,53,80,110,139,143,443,445,554,631,3389,8000,8080,8443,8888,9100,5900};
QString q(const std::string& s) {return QString::fromStdString(s);}
void cell(QTableWidget* table,int row,int column,const QString& value) {auto* item=new QTableWidgetItem(value); item->setToolTip(value.toHtmlEscaped()); table->setItem(row,column,item);}
void setup(QTableWidget* table,const QStringList& columns) {table->setColumnCount(static_cast<int>(columns.size())); table->setHorizontalHeaderLabels(columns); table->setEditTriggers(QAbstractItemView::NoEditTriggers); table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setSelectionMode(QAbstractItemView::SingleSelection); table->horizontalHeader()->setStretchLastSection(true); table->setWordWrap(false);}
}
ServiceDialog::ServiceDialog(const Lan& lan,Ip target,const QString& path,const std::map<quint16,ServiceObservation>& saved,const QDateTime& saved_at,QWidget* parent,std::function<bool()> current,const QString& cpe_path)
    :QDialog(parent),current_(std::move(current)),lan_(lan),target_(target),path_(path),cpe_path_(cpe_path),observations_(saved),observed_at_(saved_at) {
    setWindowTitle(QStringLiteral("Services and CVE applicability — ")+q(ipv4(target_)));
    if(screen()) resize(qMax(360,qMin(1160,screen()->availableGeometry().width()-40)),qMax(300,qMin(820,screen()->availableGeometry().height()-60)));
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel(QStringLiteral("TCP inspection targets only this selected LAN address. Scan checks 19 TCP ports sequentially. Fixed HTTP HEAD on 80, 8000, 8080, 8888; TLS on 443 and 8443, with HEAD only after certificate validation against the selected IP. No certificate bypass, credentials, redirects or exploit attempts. Remote responses are unverified claims."),this);
    note->setWordWrap(true); layout->addWidget(note);
    auto* controls=new QHBoxLayout; scan_=new QPushButton(QStringLiteral("Approve and inspect selected device…"),this); scan_->setObjectName(QStringLiteral("inspectServices")); stop_=new QPushButton(QStringLiteral("Stop inspection / assessment"),this); controls->addWidget(scan_); controls->addWidget(stop_); controls->addStretch(); layout->addLayout(controls);
    scan_status_=new QLabel(this); scan_status_->setWordWrap(true); scan_status_->setTextFormat(Qt::PlainText); layout->addWidget(scan_status_);
    services_=new QTableWidget(this); services_->setObjectName(QStringLiteral("serviceObservations")); setup(services_,{QStringLiteral("TCP port"),QStringLiteral("Observation"),QStringLiteral("Protocol"),QStringLiteral("Reported CPE product"),QStringLiteral("Version"),QStringLiteral("Response evidence")}); layout->addWidget(services_,1);
    browse_button_=new QPushButton(QStringLiteral("Approve DNS-SD advertisement lookup…"),this);
    browse_button_->setObjectName(QStringLiteral("browseDeviceAdvertisements")); layout->addWidget(browse_button_);
    advertisements_=new QPlainTextEdit(this); advertisements_->setObjectName(QStringLiteral("deviceAdvertisements")); advertisements_->setReadOnly(true); advertisements_->setMaximumHeight(210);
    advertisements_->setPlainText(QStringLiteral("No lookup performed. Advertisements are responder claims, not verified installed services.")); layout->addWidget(advertisements_);
    connect(browse_button_,&QPushButton::clicked,this,[this]{
        if(browsing_||scanning_||job_.valid()||!target_current()||!lan_.scope.contains(target_)||!still_available(lan_)) return;
        if(QMessageBox::question(this,QStringLiteral("Approve DNS-SD lookup"),QStringLiteral("Send ten link-local multicast service-type queries, then up to 32 SRV/TXT queries for discovered instances on the selected LAN? Only replies from %1 will be displayed. Advertised endpoints are never contacted. Approve only an authorized LAN.").arg(q(ipv4(target_))),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
        browsing_=true; advertisements_->setPlainText(QStringLiteral("Looking for advertised instances and SRV/TXT details (up to 28 seconds of query windows)…")); update_controls();
        browse_.start(QHostAddress(lan_.scope.local),target_,lan_.index,[this](QStringList rows,bool complete){
            browsing_=false;
            if(!target_current()) {advertisements_->setPlainText(QStringLiteral("Device association changed; results discarded.")); update_controls(); return;}
            advertisements_->setPlainText(QStringLiteral("%1 · UTC %2 · unverified responder claims; advertised endpoints not contacted; absence proves nothing.\n%3").arg(complete?QStringLiteral("Bounded lookup finished"):QStringLiteral("Partial / unavailable"),QDateTime::currentDateTimeUtc().toString(Qt::ISODate),rows.isEmpty()?QStringLiteral("No matching advertisements observed"):rows.join(QLatin1Char('\n')))); update_controls();
        },[this]{return target_current()&&lan_.scope.contains(target_)&&still_available(lan_);});
    });
    auto* assessment_note=new QLabel(QStringLiteral("Select an identified service to prefill a CPE product/version, or choose a local dictionary identity and enter an independently known exact version. Assessment uses the local CVE catalog only; a match is an upstream version lead, not proof of a vulnerable service or installed package. Verify vendor advisories, patches and deployment conditions."),this); assessment_note->setWordWrap(true); layout->addWidget(assessment_note);
    dictionary_=new QPushButton(QStringLiteral("Choose product from local CPE dictionary…"),this); dictionary_->setObjectName(QStringLiteral("chooseDeviceCpe")); layout->addWidget(dictionary_);
    connect(dictionary_,&QPushButton::clicked,this,[this]{choose_cpe();});
    auto* input=new QHBoxLayout;
    part_=new QComboBox(this); part_->setObjectName(QStringLiteral("cpePart"));
    part_->addItem(QStringLiteral("Application (a)"),QStringLiteral("a")); part_->addItem(QStringLiteral("OS / firmware (o)"),QStringLiteral("o")); part_->addItem(QStringLiteral("Hardware (h)"),QStringLiteral("h")); input->addWidget(part_);
    connect(part_,&QComboBox::currentIndexChanged,this,[this]{manual_=true; dictionary_candidate_=false; invalidate_assessment();});
    vendor_=new QLineEdit(this); vendor_->setObjectName(QStringLiteral("cpeVendor")); vendor_->setPlaceholderText(QStringLiteral("CPE vendor (lowercase)")); product_=new QLineEdit(this); product_->setObjectName(QStringLiteral("cpeProduct")); product_->setPlaceholderText(QStringLiteral("CPE product (lowercase)")); version_=new QLineEdit(this); version_->setObjectName(QStringLiteral("cpeVersion")); version_->setPlaceholderText(QStringLiteral("Exact version"));
    for(auto* field:{vendor_,product_,version_}) {field->setMaxLength(80); input->addWidget(field); connect(field,&QLineEdit::textChanged,this,[this,field]{manual_=true; if(field!=version_) dictionary_candidate_=false; invalidate_assessment();});}
    layout->addLayout(input); provenance_=new QLabel(this); provenance_->setTextFormat(Qt::PlainText); layout->addWidget(provenance_);
    auto* assess_controls=new QHBoxLayout; evaluate_=new QPushButton(QStringLiteral("Assess local CVEs"),this); evaluate_->setObjectName(QStringLiteral("assessLocalCves")); continue_=new QPushButton(QStringLiteral("Continue catalog scan"),this); research_=new QPushButton(QStringLiteral("Open selected CVE in Intelligence"),this); research_->setObjectName(QStringLiteral("researchDeviceCve")); assess_controls->addWidget(evaluate_); assess_controls->addWidget(continue_); assess_controls->addWidget(research_); layout->addLayout(assess_controls);
    assessment_status_=new QLabel(this); assessment_status_->setWordWrap(true); assessment_status_->setTextFormat(Qt::PlainText); layout->addWidget(assessment_status_);
    candidates_=new QTableWidget(this); candidates_->setObjectName(QStringLiteral("applicabilityResults")); setup(candidates_,{QStringLiteral("CVE"),QStringLiteral("Assessment"),QStringLiteral("CVSS / source"),QStringLiteral("NVD CPE criteria")}); layout->addWidget(candidates_,1);
    auto* close_button=new QPushButton(QStringLiteral("Close"),this); layout->addWidget(close_button);
    connect(close_button,&QPushButton::clicked,this,&QDialog::reject);
    connect(scan_,&QPushButton::clicked,this,[this]{start_scan();}); connect(stop_,&QPushButton::clicked,this,[this]{if(job_.valid()){stop_assessment_.store(true); assessment_status_->setText(QStringLiteral("Stopping the local assessment…"));} else if(browsing_) {browse_.cancel(); browsing_=false; advertisements_->setPlainText(QStringLiteral("Advertisement lookup cancelled.")); update_controls();} else stop_scan();});
    connect(evaluate_,&QPushButton::clicked,this,[this]{assess(false);}); connect(continue_,&QPushButton::clicked,this,[this]{assess(true);});
    connect(research_,&QPushButton::clicked,this,[this]{if(!target_current()) {invalidate_assessment(); assessment_status_->setText(QStringLiteral("Device association changed; results discarded.")); return;} const auto row=candidates_->currentRow(); if(row>=0&&candidates_->item(row,0)){research_id_=candidates_->item(row,0)->text(); accept();}});
    connect(candidates_,&QTableWidget::currentCellChanged,this,[this](int,int,int,int){update_controls();});
    connect(services_,&QTableWidget::cellClicked,this,[this](int row,int){
        const auto* item=services_->item(row,0); if(!item) return; const auto it=observations_.find(static_cast<quint16>(item->text().toUInt()));
        if(it==observations_.end()||!it->second.service.product) {
            if(!manual_) {vendor_->clear(); product_->clear(); version_->clear(); manual_=true; dictionary_candidate_=false; invalidate_assessment();}
            return;
        }
        const auto& p=*it->second.service.product;
        const QSignalBlocker a(vendor_), b(product_), c(version_), d(part_); part_->setCurrentIndex(0); vendor_->setText(q(p.vendor)); product_->setText(q(p.name)); version_->setText(q(p.version)); manual_=false; dictionary_candidate_=false; invalidate_assessment();
    });
    poll_.setInterval(50); connect(&poll_,&QTimer::timeout,this,[this]{complete_assessment();});
    render_services(); invalidate_assessment();
}
ServiceDialog::~ServiceDialog(){browse_.cancel(); probe_.cancel(); poll_.stop(); stop_assessment_.store(true); if(job_.valid()) job_.wait();}
bool ServiceDialog::target_current() const {return !current_||current_();}
void ServiceDialog::choose_cpe(){
    if(browsing_||scanning_||job_.valid()||!target_current()) return;
    if(cpe_path_.isEmpty()||!QFileInfo::exists(cpe_path_)) {QMessageBox::information(this,QStringLiteral("Local CPE dictionary"),QStringLiteral("Populate Intelligence → CPE first. The existing CVE catalog is independent.")); return;}
    QDialog picker(this); picker.setWindowTitle(QStringLiteral("Offline CPE product research")); picker.resize(width(),height());
    auto* layout=new QVBoxLayout(&picker); auto* page=new CvePage(cpe_path_,&picker,CvePage::Catalog::cpe_picker); layout->addWidget(page);
    auto* use=new QPushButton(QStringLiteral("Use selected part/vendor/product (leave version blank)"),&picker); layout->addWidget(use);
    auto* cancel=new QPushButton(QStringLiteral("Cancel"),&picker); layout->addWidget(cancel);
    std::optional<identity::Product> choice;
    connect(cancel,&QPushButton::clicked,&picker,&QDialog::reject);
    connect(use,&QPushButton::clicked,&picker,[&]{
        choice=page->selected_cpe();
        if(!choice) {QMessageBox::information(&picker,QStringLiteral("Choose product"),QStringLiteral("Select an active entry with supported literal vendor/product identifiers and wait for local loading to finish.")); return;}
        picker.accept();
    });
    if(picker.exec()!=QDialog::Accepted||!choice||!target_current()) return;
    const QSignalBlocker a(vendor_),b(product_),c(version_),d(part_);
    part_->setCurrentIndex(part_->findData(q(choice->part))); vendor_->setText(q(choice->vendor)); product_->setText(q(choice->name)); version_->clear(); manual_=true; dictionary_candidate_=true; invalidate_assessment();
}
void ServiceDialog::start_scan(){
    if(browsing_||scanning_||job_.valid()||!target_current()||!lan_.scope.contains(target_)||!still_available(lan_)) return;
    if(QMessageBox::question(this,QStringLiteral("Approve selected device inspection"),QStringLiteral("Inspect %1 on %2? Only approve a device you own or are authorized to assess. TCP connections, TLS handshakes on 443/8443 and limited HTTP/HTTPS HEAD requests will be sent to this address. HTTPS requires successful certificate validation.").arg(q(ipv4(target_)),lan_.label),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    if(!target_current()||!still_available(lan_)) return;
    observations_.clear(); observed_at_=QDateTime::currentDateTimeUtc(); next_=0; scanning_=true;
    part_->setCurrentIndex(0); vendor_->clear(); product_->clear(); version_->clear(); manual_=true; dictionary_candidate_=false; invalidate_assessment(); render_services(); next_port();
}
void ServiceDialog::next_port(){
    if(!scanning_) return;
    if(!target_current()||!still_available(lan_)||!lan_.scope.contains(target_)){stop_scan(); scan_status_->setText(QStringLiteral("Interface changed. Partial observations only; approve a new inspection.")); return;}
    if(next_>=inspection_ports.size()){scanning_=false; render_services(); update_controls(); return;}
    const auto port=inspection_ports[next_++];
    probe_.start(QHostAddress(lan_.scope.local),QHostAddress(target_),port,[this,port](ServiceObservation observation){
        if(!scanning_) return;
        if(!target_current()||!still_available(lan_)){stop_scan(); scan_status_->setText(QStringLiteral("Interface changed. Partial observations only.")); return;}
        observations_[port]=std::move(observation); render_services(); QTimer::singleShot(50,this,[this]{next_port();});
    },(port==443||port==8443)?ServiceTransport::https:ServiceTransport::plain);
}
void ServiceDialog::stop_scan(){scanning_=false; probe_.cancel(); render_services(); update_controls();}
void ServiceDialog::render_services(){
    services_->setRowCount(0);
    for(const auto& [port,obs]:observations_){const int row=services_->rowCount(); services_->insertRow(row); cell(services_,row,0,QString::number(port)); cell(services_,row,1,obs.outcome==Outcome::open?QStringLiteral("Open"):obs.outcome==Outcome::refused?QStringLiteral("Refused"):QStringLiteral("No response / unknown")); cell(services_,row,2,obs.service.protocol.empty()?QStringLiteral("Unknown"):q(obs.service.protocol)); if(obs.service.product){const auto& p=*obs.service.product; cell(services_,row,3,q(p.vendor+" / "+p.name)); cell(services_,row,4,q(p.version));} cell(services_,row,5,q(obs.service.evidence));}
    services_->resizeColumnsToContents();
    scan_status_->setText(observed_at_.isValid()?QStringLiteral("%1 / %2 ports observed · %3 · %4 (UTC; session evidence, not verified software)").arg(static_cast<qulonglong>(observations_.size())).arg(static_cast<qulonglong>(inspection_ports.size())).arg(scanning_?QStringLiteral("Running"):observations_.size()==inspection_ports.size()?QStringLiteral("Finished"):QStringLiteral("Partial / stopped"),observed_at_.toString(Qt::ISODate)):QStringLiteral("No service inspection performed. Port hints are not product identification."));
}
void ServiceDialog::invalidate_assessment(){
    more_=false; cursor_=0; candidates_->setRowCount(0); assessment_status_->setText(QStringLiteral("No assessment for this input.")); provenance_->setText(dictionary_candidate_?QStringLiteral("Identity source: operator-selected dictionary candidate; version must be independently established."):manual_?QStringLiteral("Identity source: user-entered (not verified by KnetSentry)"):QStringLiteral("Identity source: selected server response (unverified)")); update_controls();
}
void ServiceDialog::assess(bool continuation){
    if(browsing_||scanning_||job_.valid()||!target_current()||(continuation&&!more_)) return;
    identity::Product p{vendor_->text().trimmed().toStdString(),product_->text().trimmed().toStdString(),version_->text().trimmed().toStdString(),part_->currentData().toString().toStdString()};
    if(!identity::valid_product(p)){assessment_status_->setText(QStringLiteral("Choose the CPE part and enter a literal lowercase vendor/product and independently known exact version; wildcards are unsupported.")); return;}
    if(!continuation) {cursor_=0; candidates_->setRowCount(0);}
    else candidates_->setRowCount(0);
    stop_assessment_.store(false); job_=std::async(std::launch::async,[path=path_.toStdString(),p,cursor=cursor_,this]{return cve::assess(path,p,cursor,&stop_assessment_);});
    assessment_status_->setText(QStringLiteral("Reading local catalog in a bounded background pass…")); poll_.start(); update_controls();
}
void ServiceDialog::complete_assessment(){
    if(!job_.valid()||job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) return;
    const auto result=job_.get(); poll_.stop();
    if(!target_current()) {invalidate_assessment(); assessment_status_->setText(QStringLiteral("Device association changed; results discarded.")); return;}
    cursor_=result.next; more_=result.more&&result.error.empty();
    candidates_->setRowCount(0); for(const auto& candidate:result.rows){const int row=candidates_->rowCount(); candidates_->insertRow(row); cell(candidates_,row,0,q(candidate.id)); cell(candidates_,row,1,candidate.version_match?QStringLiteral("Potential upstream version match"):QStringLiteral("Manual review — conditions unknown")); cell(candidates_,row,2,q(candidate.score)); cell(candidates_,row,3,q(candidate.criteria));}
    candidates_->resizeColumnsToContents();
    assessment_status_->setText(QStringLiteral("%1 candidate(s) on this page · %2 records examined this pass · %3. No match is not a clean-device guarantee. Catalog updates between pages may affect results. %4").arg(static_cast<qulonglong>(result.rows.size())).arg(result.examined).arg(!result.error.empty()?QStringLiteral("Incomplete / failed"):more_?QStringLiteral("Partial — continue to inspect more records"):QStringLiteral("Reached end of current catalog"),q(result.error))); update_controls();
}
void ServiceDialog::update_controls(){
    const bool idle=!browsing_&&!scanning_&&!job_.valid(); scan_->setEnabled(idle); browse_button_->setEnabled(idle); stop_->setEnabled(browsing_||scanning_||job_.valid()); evaluate_->setEnabled(idle&&!path_.isEmpty()); continue_->setEnabled(idle&&more_); research_->setEnabled(idle&&candidates_->currentRow()>=0); services_->setEnabled(idle); part_->setEnabled(idle); dictionary_->setEnabled(idle&&!cpe_path_.isEmpty()); for(auto* field:{vendor_,product_,version_}) field->setEnabled(idle);
}
}
