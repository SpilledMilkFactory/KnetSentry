// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "table_copy_menu.hpp"
#include "attack_page.hpp"
#include <QCryptographicHash>
#include <QDateTime>
#include <QByteArrayView>
#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStorageInfo>
#include <QTableWidget>
#include <QTemporaryFile>
#include <QUrl>
#include <QVBoxLayout>
#include <QStringList>
#include <chrono>
namespace ks {
namespace { QString q(const std::string& s) { return QString::fromStdString(s); } }
AttackPage::AttackPage(const QString& path,QWidget* parent):QWidget(parent),path_(path) {
    auto* layout=new QVBoxLayout(this);
    auto* note=new QLabel(QStringLiteral("MITRE ATT&CK®: offline adversary behavior knowledge. Imported knowledge is not detection coverage or proof of an attack. Download one complete versioned domain at a time; offline import accepts official STIX 2.1 collection JSON."),this); note->setWordWrap(true); layout->addWidget(note);
    auto* location=new QLabel(path_.isEmpty()?QStringLiteral("Portable ATT&CK storage unavailable"):path_,this); location->setTextFormat(Qt::PlainText); location->setWordWrap(true); location->setTextInteractionFlags(Qt::TextSelectableByMouse); layout->addWidget(location); if(path_.isEmpty())mark_status(location,StatusTone::error);
    auto* controls=new QHBoxLayout;
    domain_=new QComboBox(this); domain_->addItem(QStringLiteral("Enterprise"),QStringLiteral("enterprise-attack")); domain_->addItem(QStringLiteral("Mobile"),QStringLiteral("mobile-attack")); domain_->addItem(QStringLiteral("ICS"),QStringLiteral("ics-attack")); domain_->setObjectName(QStringLiteral("attackDomain"));
    import_=new QPushButton(QStringLiteral("Import STIX collection…"),this); import_->setObjectName(QStringLiteral("importAttack"));
    download_=new QPushButton(QStringLiteral("Download selected domain v20.1…"),this); stop_button_=new QPushButton(QStringLiteral("Stop"),this);
    controls->addWidget(domain_); controls->addWidget(import_); controls->addWidget(download_); controls->addWidget(stop_button_); controls->addStretch(); layout->addLayout(controls);
    status_=new QLabel(QStringLiteral("No import in this session."),this); status_->setTextFormat(Qt::PlainText); status_->setWordWrap(true); status_->setObjectName(QStringLiteral("attackStatus")); layout->addWidget(status_); mark_status(status_,StatusTone::notice);
    auto* filters=new QHBoxLayout; term_=new QLineEdit(this); term_->setMaxLength(256); term_->setPlaceholderText(QStringLiteral("ATT&CK ID, name or description")); term_->setObjectName(QStringLiteral("attackTerm"));
    type_=new QComboBox(this); type_->addItem(QStringLiteral("All object types"),QString{}); type_->addItem(QStringLiteral("Techniques / sub-techniques"),QStringLiteral("attack-pattern")); type_->addItem(QStringLiteral("Tactics"),QStringLiteral("x-mitre-tactic")); type_->addItem(QStringLiteral("Mitigations"),QStringLiteral("course-of-action")); type_->addItem(QStringLiteral("Groups"),QStringLiteral("intrusion-set")); type_->addItem(QStringLiteral("Software (malware)"),QStringLiteral("malware")); type_->addItem(QStringLiteral("Software (tools)"),QStringLiteral("tool")); type_->addItem(QStringLiteral("Campaigns"),QStringLiteral("campaign")); type_->addItem(QStringLiteral("Detection strategies"),QStringLiteral("x-mitre-detection-strategy")); type_->addItem(QStringLiteral("Analytics"),QStringLiteral("x-mitre-analytic")); type_->addItem(QStringLiteral("Relationships"),QStringLiteral("relationship")); type_->setCurrentIndex(1);
    historical_=new QCheckBox(QStringLiteral("Include revoked/deprecated"),this); search_=new QPushButton(QStringLiteral("Search local ATT&CK"),this); search_->setObjectName(QStringLiteral("searchAttack")); next_=new QPushButton(QStringLiteral("Next 100"),this);
    filters->addWidget(term_,1); filters->addWidget(type_); filters->addWidget(historical_); filters->addWidget(search_); filters->addWidget(next_); layout->addLayout(filters);
    catalog_=new QLabel(this); catalog_->setTextFormat(Qt::PlainText); catalog_->setWordWrap(true); layout->addWidget(catalog_);
    table_=new QTableWidget(0,5,this); install_table_copy_menu(table_); table_->setObjectName(QStringLiteral("attackCatalog")); table_->setHorizontalHeaderLabels({QStringLiteral("ATT&CK ID"),QStringLiteral("STIX type"),QStringLiteral("Name"),QStringLiteral("Status"),QStringLiteral("Description (excerpt)")}); table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setSelectionMode(QAbstractItemView::SingleSelection); table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->horizontalHeader()->setStretchLastSection(true); table_->setColumnWidth(2,280); layout->addWidget(table_,2);
    detail_=new QPlainTextEdit(this); detail_->setObjectName(QStringLiteral("attackDetail")); detail_->setReadOnly(true); detail_->setPlaceholderText(QStringLiteral("Select an object to inspect its source JSON and related objects.")); layout->addWidget(detail_,1); detail_loader_.bind(detail_);
    auto* legal=new QPushButton(QStringLiteral("MITRE ATT&CK license and disclaimers"),this); layout->addWidget(legal); connect(legal,&QPushButton::clicked,this,[this]{QMessageBox box(this); box.setWindowTitle(QStringLiteral("MITRE ATT&CK terms")); box.setTextFormat(Qt::PlainText); box.setText(q(attack::license_text())); box.exec();});
    network_=new QNetworkAccessManager(this);
    connect(import_,&QPushButton::clicked,this,[this]{const auto file=QFileDialog::getOpenFileName(this,QStringLiteral("Import official ATT&CK STIX 2.1 collection"),{},QStringLiteral("JSON (*.json)")); if(!file.isEmpty()&&QMessageBox::question(this,QStringLiteral("Replace selected domain?"),QStringLiteral("Import this collection and replace the selected domain after successful validation? Other domains and CVEs are unchanged."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)==QMessageBox::Yes) import_file(file);});
    connect(download_,&QPushButton::clicked,this,[this]{download();});
    connect(stop_button_,&QPushButton::clicked,this,[this]{stopped_=true; if(stop_) stop_->store(true); if(reply_) reply_->abort(); stop_button_->setEnabled(false);});
    connect(search_,&QPushButton::clicked,this,[this]{search();}); connect(next_,&QPushButton::clicked,this,[this]{search(true);}); connect(term_,&QLineEdit::returnPressed,this,[this]{search();});
    connect(domain_,&QComboBox::currentIndexChanged,this,[this]{clear_results(); search();});
    connect(type_,&QComboBox::currentIndexChanged,this,[this]{clear_results();}); connect(historical_,&QCheckBox::toggled,this,[this]{clear_results();}); connect(term_,&QLineEdit::textChanged,this,[this]{clear_results();});
    connect(table_,&QTableWidget::itemSelectionChanged,this,[this]{detail();});
    poll_.setInterval(50); connect(&poll_,&QTimer::timeout,this,[this]{finish();});
    deadline_.setSingleShot(true); connect(&deadline_,&QTimer::timeout,this,[this]{failed_=true; if(reply_) reply_->abort();});
    busy(false); search();
}
AttackPage::~AttackPage() { poll_.stop(); deadline_.stop(); if(stop_) stop_->store(true); if(reply_) { disconnect(reply_,nullptr,this,nullptr); reply_->abort(); } if(job_.valid()) job_.wait(); }
QString AttackPage::domain() const {return domain_->currentData().toString();}
bool AttackPage::writable() { const QFileInfo target(path_),dir(target.absolutePath()); QStorageInfo disk(dir.absoluteFilePath()); if(path_.isEmpty()||target.isSymLink()||dir.isSymLink()||!dir.isDir()||!dir.isWritable()||!disk.isReady()||!disk.isValid()||disk.bytesAvailable()<128LL*1024*1024) { status_message(status_,StatusTone::error,QStringLiteral("Portable ATT&CK storage unavailable or below 128 MiB reserve.")); return false; } return true; }
void AttackPage::busy(bool value) {if(value) detail_loader_.invalidate(); else if(busy_) QTimer::singleShot(0,this,[this]{detail();}); busy_=value; const bool ready=!value&&!path_.isEmpty(); domain_->setEnabled(!value); type_->setEnabled(!value); term_->setEnabled(!value); historical_->setEnabled(!value); import_->setEnabled(ready); download_->setEnabled(ready); search_->setEnabled(ready); next_->setEnabled(ready&&more_); table_->setEnabled(!value); stop_button_->setEnabled(value&&(reply_||stop_));}
void AttackPage::clear_results() {const QSignalBlocker block(table_); table_->setRowCount(0); detail_loader_.invalidate(); cursor_.clear(); more_=false; next_->setEnabled(false); status_message(catalog_,StatusTone::notice,QStringLiteral("Search the selected local domain."));}
void AttackPage::search(bool next) {
    if(busy_) return;
    if(path_.isEmpty()||!QFileInfo::exists(path_)) {clear_results(); status_message(catalog_,StatusTone::warning,QStringLiteral("No local ATT&CK catalog yet.")); return;}
    if(!next) {clear_results(); active_domain_=domain(); active_term_=term_->text(); active_type_=type_->currentData().toString(); active_historical_=historical_->isChecked();}
    busy(true); job_=std::async(std::launch::async,[path=path_.toStdString(),d=active_domain_.toStdString(),t=active_term_.toStdString(),type=active_type_.toStdString(),h=active_historical_,after=cursor_.toStdString()]{Result r; r.searched=attack::search(path,d,t,type,h,after); return r;}); poll_.start();
}
void AttackPage::detail() {
    if(busy_) return;
    const auto rows=table_->selectionModel()->selectedRows(0);
    if(rows.isEmpty()) {detail_loader_.invalidate(); return;}
    const auto id=rows.front().data(Qt::UserRole).toString();
    const auto selected_domain=domain();
    detail_loader_.request(selected_domain+QLatin1Char('/')+id,[path=path_.toStdString(),d=selected_domain.toStdString(),id=id.toStdString()] {
        std::string error; const auto record=attack::detail(path,d,id,error);
        return SourceDetailLoader::Result{q(record),q(error)};
    });
}
void AttackPage::show_technique(const QString& id) { if(busy_) {pending_technique_=id; return;} {const QSignalBlocker a(domain_),b(type_),c(term_),d(historical_); domain_->setCurrentIndex(0); type_->setCurrentIndex(1); historical_->setChecked(false); term_->setText(id);} search(); }
void AttackPage::import_file(const QString& file) {if(busy_||!writable()) return; const QFileInfo info(file); if(!info.isFile()||info.size()<=0||info.size()>static_cast<qint64>(attack::max_bundle)) {status_message(status_,StatusTone::warning,QStringLiteral("Select a STIX JSON collection up to 128 MiB."));return;} start_import(file,{});}
void AttackPage::start_import(const QString& file,const std::string& version) {if(version.empty()&&operational_event)operational_event(audit::Kind::catalog_started,4);stop_=std::make_shared<std::atomic_bool>(false); stopped_=false; busy(true); status_message(status_,StatusTone::notice,QStringLiteral("Importing domain atomically in background…")); job_=std::async(std::launch::async,[path=path_.toStdString(),file=file.toStdString(),d=domain().toStdString(),stop=stop_,version]{Result r; r.kind=Result::Kind::imported; QCryptographicHash hash(QCryptographicHash::Sha256);qint64 bytes=0;
        r.imported=attack::import_bundle(path,file,d,*stop,version,[&](std::string_view chunk){hash.addData(QByteArrayView(chunk.data(),static_cast<qsizetype>(chunk.size())));bytes+=static_cast<qint64>(chunk.size());});
        if(r.imported.error.empty())r.receipt={0,QDateTime::currentMSecsSinceEpoch(),bytes,4,hash.result().toHex().toStdString()};
        return r;}); poll_.start();}
void AttackPage::download() {
    if(busy_||!writable()) return;
    if(QMessageBox::question(this,QStringLiteral("Download public ATT&CK data?"),QStringLiteral("Download the selected v20.1 domain from MITRE's official GitHub repository over HTTPS, replacing its local domain only after successful import? No LAN data is sent."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    if(operational_event)operational_event(audit::Kind::catalog_started,4);
    file_=std::make_unique<QTemporaryFile>(QDir(QFileInfo(path_).absolutePath()).filePath(QStringLiteral(".attack-download-XXXXXX"))); if(!file_->open()) {file_.reset();status_message(status_,StatusTone::error,QStringLiteral("Cannot create portable download file."));return;}
    stopped_=failed_=false; const auto d=domain(); QNetworkRequest req(QUrl(QStringLiteral("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/%1/%1-20.1.json").arg(d))); req.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy); req.setAttribute(QNetworkRequest::CookieLoadControlAttribute,QNetworkRequest::Manual); req.setAttribute(QNetworkRequest::CookieSaveControlAttribute,QNetworkRequest::Manual); req.setTransferTimeout(30000);
    reply_=network_->get(req); reply_->setReadBufferSize(128*1024); busy(true); status_message(status_,StatusTone::notice,QStringLiteral("Downloading selected domain…"));
    connect(reply_,&QNetworkReply::readyRead,this,[this]{drain();}); connect(reply_,&QNetworkReply::finished,this,[this]{finish_download();}); deadline_.start(300000);
}
void AttackPage::drain() {if(!reply_||failed_||stopped_||!reply_->isOpen()) return; while(reply_->bytesAvailable()>0) {const auto chunk=reply_->read(65536); if(chunk.isEmpty()||file_->size()+chunk.size()>static_cast<qint64>(attack::max_bundle)||file_->write(chunk)!=chunk.size()) {failed_=true; reply_->abort(); return;}} status_message(status_,StatusTone::notice,QStringLiteral("Downloaded %1 bytes…").arg(file_->size()));}
void AttackPage::finish_download() {
    deadline_.stop(); auto* r=reply_; if(!r) return; const auto code=r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    // Do not call read on an aborted reply or recursively abort from its finished callback.
    if(!failed_&&!stopped_&&r->error()==QNetworkReply::NoError&&code==200&&r->isOpen()) {while(r->bytesAvailable()>0) {const auto chunk=r->read(65536); if(chunk.isEmpty()||file_->size()+chunk.size()>static_cast<qint64>(attack::max_bundle)||file_->write(chunk)!=chunk.size()){failed_=true;break;}}}
    reply_=nullptr; r->deleteLater();
    if(failed_||stopped_||r->error()!=QNetworkReply::NoError||code!=200||!file_->flush()||file_->size()==0) {if(operational_event)operational_event(audit::Kind::catalog_fault,4);status_message(status_,stopped_?StatusTone::notice:StatusTone::error,stopped_?QStringLiteral("Download stopped; previous catalog retained."):QStringLiteral("Download failed or exceeded bounds; previous catalog retained (HTTP %1).").arg(code)); file_.reset(); busy(false); return;}
    const auto filename=file_->fileName(); file_->close(); if(!writable()) {file_.reset(); busy(false);return;} start_import(filename,"20.1");
}
void AttackPage::finish() {
    if(!job_.valid()||job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) return;
    poll_.stop(); Result r; try {r=job_.get();} catch(const std::exception& e) {r.error=e.what();} stop_.reset(); file_.reset(); busy(false);
    if(!r.error.empty()) status_message(status_,StatusTone::error,q(r.error));
    else if(r.kind==Result::Kind::imported) {if(r.imported.error.empty()&&import_receipt)import_receipt(r.receipt);else if(operational_event)operational_event(r.imported.error.empty()?audit::Kind::catalog_completed:audit::Kind::catalog_fault,4);status_message(status_,r.imported.error.empty()?StatusTone::success:StatusTone::error,r.imported.error.empty()?QStringLiteral("Imported version %1: %2 objects. Other domains unchanged.").arg(q(r.imported.version)).arg(r.imported.count):QStringLiteral("Import failed; previous domain retained: ")+q(r.imported.error)); clear_results(); search(); return;}
    else {
        const QSignalBlocker block(table_); table_->setRowCount(0); detail_loader_.invalidate(); cursor_.clear(); more_=false;
        if(!r.searched.error.empty()) status_message(catalog_,StatusTone::error,QStringLiteral("Catalog unavailable: ")+q(r.searched.error));
        else if(r.searched.version.empty()) status_message(catalog_,StatusTone::warning,QStringLiteral("Selected domain not imported."));
        else {table_->setRowCount(static_cast<int>(r.searched.rows.size())); int i=0; for(const auto& row:r.searched.rows) {const QStringList cells{q(row.external),q(row.type),q(row.name),q(row.state),q(row.description)}; for(int col=0;col<cells.size();++col) {auto* item=new QTableWidgetItem(cells[col]); if(col==0) item->setData(Qt::UserRole,q(row.id)); table_->setItem(i,col,item);} ++i;} more_=r.searched.more; if(!r.searched.rows.empty()) cursor_=q(r.searched.rows.back().id); status_message(catalog_,StatusTone::success,QStringLiteral("Version %1 · %2 stored objects · %3 displayed%4").arg(q(r.searched.version)).arg(r.searched.count).arg(table_->rowCount()).arg(more_?QStringLiteral(" · more available"):QString{}));}
        busy(false);
    }
    if(!pending_technique_.isEmpty()) {const auto id=pending_technique_; pending_technique_.clear(); show_technique(id);}
}
}
