// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "status_message.hpp"
#include "cve_page.hpp"
#include "remediation_dialog.hpp"
#include "cve_retry.hpp"
#include <QAbstractItemView>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStorageInfo>
#include <QTableWidget>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>
#include <chrono>
#include <algorithm>
#include <limits>
#include <utility>
#include <QStringList>
namespace ks {
namespace {
QString q(const std::string& value) { return QString::fromStdString(value); }
constexpr auto limit = static_cast<qint64>(cve::max_page_bytes);
}
CvePage::CvePage(const QString& path, QWidget* parent, Catalog mode, const QString& dictionary_path) : QWidget(parent), path_(path), dictionary_path_(dictionary_path), mode_(mode) {
    auto* layout = new QVBoxLayout(this);
    auto* title = new QLabel((is_cpe()?QStringLiteral("CPE intelligence — official product dictionary"):QStringLiteral("CVE intelligence — local vulnerability catalog")), this);
    if(is_match()) title->setText(QStringLiteral("CPE Match Criteria — official NVD dictionary associations"));
    auto font = title->font(); font.setBold(true); font.setPointSize(font.pointSize() + 4); title->setFont(font); layout->addWidget(title);
    auto* warning = new QLabel(QStringLiteral("Research only: a CVE or CPE match is not proof that a device is vulnerable. No device, packet, hostname or MAC data is sent to NVD. The catalog is only as complete and current as the pages you import."), this);
    if(is_match()) warning->setText(QStringLiteral("Targeted public Match Criteria research. UUIDs link CVE criteria to official dictionary names, not installed products. Local records may be incomplete or stale. No automatic requests."));
    if(local_only()) warning->setText(QStringLiteral("Offline product research only. Search by model or public product terms. Choose an active dictionary identity; enter the independently verified version separately. No network requests are made here."));
    warning->setTextFormat(Qt::PlainText); warning->setWordWrap(true); layout->addWidget(warning);
    auto* location = new QLabel(path_.isEmpty() ? (is_cpe()?QStringLiteral("Portable CPE storage unavailable"):QStringLiteral("Portable CVE storage unavailable")) : path_, this);
    location->setTextFormat(Qt::PlainText); location->setWordWrap(true); location->setTextInteractionFlags(Qt::TextSelectableByMouse); layout->addWidget(location); if(path_.isEmpty())mark_status(location,StatusTone::error);
    auto* box = new QGroupBox(QStringLiteral("Populate or update the local catalog"), this); auto* controls = new QVBoxLayout(box);
    auto* file_row = new QHBoxLayout;
    import_ = new QPushButton(QStringLiteral("Import NVD JSON page…"), box); import_->setObjectName((is_cpe()?QStringLiteral("importCpePage"):QStringLiteral("importCvePage"))); if(is_match()) import_->setObjectName(QStringLiteral("importMatchPage")); file_row->addWidget(import_); file_row->addStretch(); controls->addLayout(file_row);
    auto* web_row = new QHBoxLayout;
    remote_term_ = new QLineEdit(box); remote_term_->setPlaceholderText((is_cpe()?QStringLiteral("Public product keyword"):QStringLiteral("Public CVE ID or product keyword"))); remote_term_->setMaxLength(128); if(is_match()) remote_term_->setPlaceholderText(QStringLiteral("Public matchCriteriaId UUID or CVE ID"));
    offset_ = new QSpinBox(box); offset_->setRange(0, std::numeric_limits<int>::max()); offset_->setPrefix(QStringLiteral("Offset: "));
    fetch_ = new QPushButton(QStringLiteral("Fetch NVD page (HTTPS)…"), box);
    web_row->addWidget(remote_term_, 1); web_row->addWidget(offset_); web_row->addWidget(fetch_); controls->addLayout(web_row);
    auto* note = new QLabel((is_cpe()?QStringLiteral("Fetch individual pages or explicitly start a full paginated CPE dictionary download. No automatic Internet access or API key. Full downloads may require gigabytes of disk and a long time."):QStringLiteral("Fetch individual pages or explicitly start a full paginated CVE download. No automatic Internet access or API key. Full downloads may require gigabytes of disk and a long time.")), box);
    if(is_match()) note->setText(QStringLiteral("Fetch a bounded page by public matchCriteriaId or CVE ID. Use the reported next offset for additional pages. Import saved API JSON pages offline. No full-catalog download is required."));
    note->setWordWrap(true); controls->addWidget(note);
    auto* bulk_row = new QHBoxLayout;
    bulk_button_ = new QPushButton((is_cpe()?QStringLiteral("Download full CPE dictionary…"):QStringLiteral("Download full CVE catalog…")), box); bulk_button_->setObjectName((is_cpe()?QStringLiteral("downloadCpeCatalog"):QStringLiteral("downloadCveCatalog")));
    update_button_ = new QPushButton(QStringLiteral("Update last 30 days…"), box);
    stop_button_ = new QPushButton(QStringLiteral("Stop download"), box);
    bulk_row->addWidget(bulk_button_); bulk_row->addWidget(update_button_); bulk_row->addWidget(stop_button_); bulk_row->addStretch(); controls->addLayout(bulk_row);
    auto* bulk_note = new QLabel(QStringLiteral("Full download uses the Offset field (0 starts from the beginning). Record the next offset to resume later; NVD can change between requests, so a finished pass is not a verified point-in-time mirror. Temporary failures retry the same page with bounded backoff. The 30-day update does not cover longer gaps."), box);
    if(is_match()) {bulk_button_->setObjectName(QStringLiteral("unusedMatchBulk"));bulk_button_->hide();update_button_->hide();bulk_note->hide();stop_button_->setText(QStringLiteral("Stop request"));}
    bulk_note->setWordWrap(true); controls->addWidget(bulk_note); layout->addWidget(box); if(local_only()) box->hide();
    status_ = new QLabel(QStringLiteral("No import performed in this session."), this); status_->setWordWrap(true); status_->setTextFormat(Qt::PlainText); layout->addWidget(status_); mark_status(status_,StatusTone::notice);
    auto* local = new QHBoxLayout;
    term_ = new QLineEdit(this); term_->setMaxLength(256); term_->setPlaceholderText((is_cpe()?QStringLiteral("Search local CPE name, title or UUID (space-separated terms)"):QStringLiteral("Search local CVE ID, description or record text")));
    search_ = new QPushButton(QStringLiteral("Search local catalog"), this); search_->setObjectName((is_cpe()?QStringLiteral("searchCpeCatalog"):QStringLiteral("searchCveCatalog"))); next_ = new QPushButton(QStringLiteral("Next 100"), this); next_->setEnabled(false);
    if(is_match()){term_->setPlaceholderText(QStringLiteral("Search local match UUID or CPE criterion"));search_->setObjectName(QStringLiteral("searchMatchCatalog"));}
    local->addWidget(term_, 1); local->addWidget(search_); local->addWidget(next_); layout->addLayout(local);
    catalog_ = new QLabel(QStringLiteral("Local catalog not loaded."), this); catalog_->setTextFormat(Qt::PlainText); catalog_->setWordWrap(true); layout->addWidget(catalog_);
    table_ = new QTableWidget(0, 6, this); table_->setObjectName((is_cpe()?QStringLiteral("cpeCatalog"):QStringLiteral("cveCatalog")));
    table_->setHorizontalHeaderLabels({is_cpe()?QStringLiteral("CPE UUID"):QStringLiteral("CVE ID"), QStringLiteral("Status"), is_cpe()?QStringLiteral("Created (UTC)"):QStringLiteral("Published (UTC)"), QStringLiteral("Modified (UTC)"), is_cpe()?QStringLiteral("CPE 2.3 name"):QStringLiteral("CVSS / source"), is_cpe()?QStringLiteral("Title (excerpt)"):QStringLiteral("Description (excerpt)")});
    if(is_match()){table_->setObjectName(QStringLiteral("matchCatalog"));table_->setHorizontalHeaderLabels({QStringLiteral("Match UUID"),QStringLiteral("Status"),QStringLiteral("Created (UTC)"),QStringLiteral("Modified (UTC)"),QStringLiteral("Match string"),QStringLiteral("Dictionary links")});}
    table_->setEditTriggers(QAbstractItemView::NoEditTriggers); table_->setSelectionBehavior(QAbstractItemView::SelectRows); table_->setSelectionMode(QAbstractItemView::SingleSelection); table_->horizontalHeader()->setStretchLastSection(true); table_->setWordWrap(false);
    layout->addWidget(table_, 2);
    if(!is_cpe()&&!is_match()) {
        auto* guidance=new QPushButton(QStringLiteral("Research selected remediation…"),this);guidance->setObjectName(QStringLiteral("researchCatalogRemediation"));guidance->setEnabled(false);layout->addWidget(guidance);
        connect(table_,&QTableWidget::currentCellChanged,this,[this,guidance](int row,int,int,int){guidance->setEnabled(!busy_&&!bulk_&&row>=0&&table_->item(row,0));});
        connect(guidance,&QPushButton::clicked,this,[this]{if(busy_||bulk_)return;const auto* item=table_->item(table_->currentRow(),0);if(item)show_remediation(this,path_,item->text(),QStringLiteral("Catalog-only research; no device or installed version established."));});
    }
    detail_ = new QPlainTextEdit(this); detail_->setObjectName((is_cpe()?QStringLiteral("cpeDetail"):QStringLiteral("cveDetail"))); detail_->setReadOnly(true); detail_->setPlaceholderText((is_cpe()?QStringLiteral("Select a CPE to view its source dictionary entry, including available titles, references and replacement names. A dictionary entry is not evidence of installed hardware, software or firmware."):QStringLiteral("Select a CVE to view its source record, including available metrics, references and CPE configuration. This catalog view is research only; use Network → Inspect services and CVEs for a bounded product/version assessment."))); if(is_match()){detail_->setObjectName(QStringLiteral("matchDetail"));detail_->setPlaceholderText(QStringLiteral("Select a record to inspect its official match string, range, relationship timestamp and CPE name/UUID pairs. Search a CPE name UUID in the CPE dictionary. No match is proof of device applicability."));} layout->addWidget(detail_, 1);
    auto* attribution = new QLabel(is_cpe()?QStringLiteral("This product uses data from the NVD API but is not endorsed or certified by the NVD. Dictionary names are research candidates, not device identification."):QStringLiteral("This product uses data from the NVD API but is not endorsed or certified by the NVD. Source records are retained as imported; CVSS is not a device-specific risk score."), this); if(is_match()) attribution->setText(QStringLiteral("This product uses data from the NVD API but is not endorsed or certified by the NVD. Associated dictionary names are research evidence only.")); attribution->setWordWrap(true); layout->addWidget(attribution);
    if(!local_only()) network_ = new QNetworkAccessManager(this);
    connect(import_, &QPushButton::clicked, this, [this] { const auto file=QFileDialog::getOpenFileName(this,(is_match()?QStringLiteral("Import saved NVD Match Criteria API 2.0 JSON page"):is_cpe()?QStringLiteral("Import saved NVD CPE API 2.0 JSON page"):QStringLiteral("Import saved NVD CVE API 2.0 JSON page")),{},QStringLiteral("JSON (*.json);;All files (*)")); if(!file.isEmpty()) import_file(file); });
    connect(search_, &QPushButton::clicked, this, [this] { start_search(false); });
    connect(term_, &QLineEdit::returnPressed, this, [this] { start_search(false); });
    connect(next_, &QPushButton::clicked, this, [this] { start_search(true); });
    connect(fetch_, &QPushButton::clicked, this, [this] { fetch(); });
    connect(bulk_button_, &QPushButton::clicked, this, [this] { begin_bulk(false); });
    connect(update_button_, &QPushButton::clicked, this, [this] { begin_bulk(true); });
    bulk_timer_.setSingleShot(true); connect(&bulk_timer_, &QTimer::timeout, this, [this] { bulk_page(); });
    connect(stop_button_, &QPushButton::clicked, this, [this] {
        stopping_=true; stop_button_->setEnabled(false); bulk_timer_.stop();
        if(reply_) reply_->abort();
        else if(!job_.valid()) end_bulk(QStringLiteral("Download stopped"));
        else status_message(status_,StatusTone::notice,QStringLiteral("Stopping after the current page transaction…"));
    });
    connect(remote_term_, &QLineEdit::textChanged, this, [this] { offset_->setValue(0); });
    connect(table_, &QTableWidget::cellClicked, this, [this](int,int) { start_detail(); });
    connect(table_, &QTableWidget::currentCellChanged, this, [this](int row,int,int previous,int) { if(row!=previous) start_detail(); });
    poll_.setInterval(50); connect(&poll_, &QTimer::timeout, this, [this] { complete(); });
    set_busy(false);
    if (!path_.isEmpty() && QFileInfo::exists(path_) && !is_cpe() && !is_match()) start_search(false);
    else if (!path_.isEmpty() && QFileInfo::exists(path_)) status_message(catalog_,StatusTone::notice,QStringLiteral("Local dictionary available. Search to browse."));
    else status_message(catalog_,StatusTone::warning,QStringLiteral("No local catalog yet. Import or fetch a page to begin."));
}
CvePage::~CvePage() {
    poll_.stop(); bulk_timer_.stop();
    if(reply_) { disconnect(reply_, nullptr, this, nullptr); reply_->abort(); }
    if(job_.valid()) job_.wait();
    if(active_remote_==this) active_remote_=nullptr;
}
void CvePage::set_busy(bool busy) {
    busy_=busy; const bool ready=!busy&&!bulk_&&!path_.isEmpty();
    bulk_button_->setEnabled(ready&&!is_match()); update_button_->setEnabled(ready&&!is_match()); stop_button_->setEnabled((bulk_||(is_match()&&reply_))&&!stopping_);
    import_->setEnabled(ready); search_->setEnabled(ready); fetch_->setEnabled(ready); next_->setEnabled(ready&&more_);
    remote_term_->setEnabled(ready); offset_->setEnabled(ready); term_->setEnabled(ready); table_->setEnabled(ready); if(auto* guidance=findChild<QPushButton*>(QStringLiteral("researchCatalogRemediation"))) guidance->setEnabled(ready&&table_->currentRow()>=0&&table_->item(table_->currentRow(),0));
}
bool CvePage::remote_available() {
    if(local_only()) return false;
    if(active_remote_&&active_remote_!=this) {status_message(status_,StatusTone::warning,QStringLiteral("Another NVD catalog download is active. Stop it before starting another.")); return false;}
    return true;
}
bool CvePage::usable_for_import() {
    if(local_only()) return false;
    const QFileInfo target(path_), parent(target.absolutePath()); const QStorageInfo volume(parent.absoluteFilePath());
    if(path_.isEmpty() || target.isSymLink() || !parent.isDir() || !parent.isWritable() || parent.isSymLink() || !volume.isValid() || !volume.isReady() || volume.bytesAvailable()<128LL*1024*1024) {
        status_message(status_,StatusTone::error,QStringLiteral("Portable intelligence storage unavailable or below the 128 MiB reserve. No alternate directory is used.")); return false;
    }
    return true;
}
void CvePage::import_file(const QString& filename) {
    if(busy_||bulk_||!usable_for_import()) return;
    const QFileInfo info(filename); if(!info.isFile()||info.size()<=0||info.size()>limit) { status_message(status_,StatusTone::warning,QStringLiteral("Select an uncompressed NVD JSON page of at most 16 MiB.")); return; }
    set_busy(true); status_message(status_,StatusTone::notice,QStringLiteral("Importing local NVD JSON page…"));
    const auto path=path_.toStdString();
    job_=std::async(std::launch::async,[path,filename,cpe_mode=is_cpe(),match_mode=is_match()] {
        Result r; r.kind=Result::Kind::imported;
        QFile file(filename);
        if(!file.open(QIODevice::ReadOnly)) r.imported.error="Cannot read JSON file";
        else { const auto data=file.read(limit+1); if(file.error()!=QFileDevice::NoError||data.size()>limit||!file.atEnd()) r.imported.error="JSON page unreadable or too large"; else r.imported=match_mode?cpe_match::import_page(path,data.toStdString()):cpe_mode?cpe::import_page(path,data.toStdString()):cve::import_page(path,data.toStdString()); }
        return r;
    }); poll_.start();
}
void CvePage::start_import(QByteArray bytes, int offset, int count) {
    if(!usable_for_import()) { if(bulk_) end_bulk(QStringLiteral("Storage unavailable"),StatusTone::error); else set_busy(false); return; }
    set_busy(true); status_message(status_,StatusTone::notice,QStringLiteral("Importing downloaded NVD JSON page…"));
    job_=std::async(std::launch::async,[path=path_.toStdString(),bytes=std::move(bytes),offset,count,cpe_mode=is_cpe(),match_mode=is_match()] { Result r; r.kind=Result::Kind::imported; r.imported=match_mode?cpe_match::import_page(path,bytes.toStdString(),offset,count):cpe_mode?cpe::import_page(path,bytes.toStdString(),offset,count):cve::import_page(path,bytes.toStdString(),offset,count); return r; }); poll_.start();
}
std::optional<identity::Product> CvePage::selected_cpe() const {
    if(!is_cpe()||busy_||table_->currentRow()<0) return {};
    const auto* state=table_->item(table_->currentRow(),1); const auto* name=table_->item(table_->currentRow(),4);
    if(!state||!name||state->text()!=QStringLiteral("Active")) return {};
    return cpe::selection(name->text().toStdString());
}
bool CvePage::show_cve(const QString& id) {
    if(is_cpe()||is_match()) return false;
    if(busy_||bulk_||path_.isEmpty()||!QFileInfo::exists(path_)) return false;
    term_->setText(id); start_search(false); return true;
}
void CvePage::start_search(bool next) {
    if(busy_||bulk_||path_.isEmpty()) return;
    if(!QFileInfo::exists(path_)) { status_message(catalog_,StatusTone::warning,QStringLiteral("No local catalog yet.")); return; }
    if(!next) { active_term_=term_->text().trimmed(); cursor_.clear(); }
    else if(!more_||active_term_!=term_->text().trimmed()) { status_message(catalog_,StatusTone::warning,QStringLiteral("Search again before continuing with a changed filter.")); return; }
    set_busy(true); status_message(catalog_,StatusTone::notice,QStringLiteral("Searching local catalog…"));
    job_=std::async(std::launch::async,[path=path_.toStdString(),term=active_term_.toStdString(),after=cursor_.toStdString(),cpe_mode=is_cpe(),match_mode=is_match()] { Result r; r.searched=match_mode?cpe_match::search(path,term,after):cpe_mode?cpe::search(path,term,after):cve::search(path,term,after); return r; }); poll_.start();
}
void CvePage::start_detail() {
    if(busy_||bulk_||path_.isEmpty()||table_->currentRow()<0) return;
    auto* item=table_->item(table_->currentRow(),0); if(!item) return;
    detail_->setPlainText(QStringLiteral("Loading source record…")); set_busy(true);
    job_=std::async(std::launch::async,[path=path_.toStdString(),id=item->text().toStdString(),cpe_mode=is_cpe(),match_mode=is_match(),dictionary_path=dictionary_path_.toStdString()] { Result r; r.kind=Result::Kind::detail; r.detail=match_mode?cpe_match::detail(path,id,r.error):cpe_mode?cpe::detail(path,id,r.error):cve::detail(path,id,r.error); if(match_mode&&r.error.empty()) r.dictionary_context=cpe_match::dictionary_context(r.detail,dictionary_path); return r; }); poll_.start();
}
void CvePage::fetch() {
    if(busy_||bulk_||!remote_available()||!usable_for_import()) return;
    const auto term=remote_term_->text().trimmed();
    if(is_match()) {
        const bool uuid=QRegularExpression(QStringLiteral("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")).match(term).hasMatch();
        const bool cve_id=QRegularExpression(QStringLiteral("^CVE-[0-9]{4}-[0-9]{4,19}$")).match(term.toUpper()).hasMatch();
        if(!uuid&&!cve_id){status_message(status_,StatusTone::warning,QStringLiteral("Enter a public Match Criteria UUID or CVE ID."));return;}
        if(uuid&&offset_->value()!=0){status_message(status_,StatusTone::warning,QStringLiteral("Match Criteria UUID lookup requires offset 0."));return;}
        if(const auto wait=request_wait_ms();wait>0){status_message(status_,StatusTone::warning,QStringLiteral("NVD request cooldown: wait %1 more seconds.").arg((wait+999)/1000));return;}
        if(QMessageBox::question(this,QStringLiteral("Fetch official Match Criteria"),QStringLiteral("Send only this public UUID or CVE ID and page offset to NVD over HTTPS? No LAN or device information is sent."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes||!remote_available()) return;
        QUrl url(QStringLiteral("https://services.nvd.nist.gov/rest/json/cpematch/2.0"));QUrlQuery query;
        query.addQueryItem(uuid?QStringLiteral("matchCriteriaId"):QStringLiteral("cveId"),uuid?term:term.toUpper());
        query.addQueryItem(QStringLiteral("resultsPerPage"),QStringLiteral("10"));query.addQueryItem(QStringLiteral("startIndex"),QString::number(offset_->value()));url.setQuery(query);
        stopping_=false;active_remote_=this;request_page(url,offset_->value(),10);return;
    }
    if(term.isEmpty()) { status_message(status_,StatusTone::warning,(is_cpe()?QStringLiteral("Enter a public product keyword, or use Download full CPE dictionary."):QStringLiteral("Enter a public CVE ID or product keyword, or use Download full CVE catalog."))); return; }
    if(const auto wait=request_wait_ms(); wait>0) { status_message(status_,StatusTone::warning,QStringLiteral("NVD request cooldown: wait %1 more seconds.").arg((wait+999)/1000)); return; }
    if(QMessageBox::question(this,(is_cpe()?QStringLiteral("Fetch public CPE intelligence"):QStringLiteral("Fetch public CVE intelligence")),QStringLiteral("Send only the entered public search term and page offset to services.nvd.nist.gov over HTTPS? Do not enter private hostnames, LAN addresses or secrets."),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    QUrl url(is_cpe()?QStringLiteral("https://services.nvd.nist.gov/rest/json/cpes/2.0"):QStringLiteral("https://services.nvd.nist.gov/rest/json/cves/2.0")); QUrlQuery query;
    const bool exact=!is_cpe()&&QRegularExpression(QStringLiteral("^CVE-[0-9]{4}-[0-9]{4,19}$")).match(term.toUpper()).hasMatch();
    if(exact && offset_->value()!=0) { status_message(status_,StatusTone::warning,QStringLiteral("A CVE-ID lookup requires offset 0.")); return; }
    query.addQueryItem(exact?QStringLiteral("cveId"):QStringLiteral("keywordSearch"),exact?term.toUpper():term);
    query.addQueryItem(QStringLiteral("resultsPerPage"),QStringLiteral("100")); query.addQueryItem(QStringLiteral("startIndex"),QString::number(offset_->value())); url.setQuery(query);
    if(!remote_available()) return;
    active_remote_=this; request_page(url,offset_->value(),100);
}
void CvePage::begin_bulk(bool modified) {
    if(is_match()) return;
    if(busy_||bulk_||!remote_available()||!usable_for_import()) return;
    if(QMessageBox::question(this,QStringLiteral("Download public NVD data"), modified ? (is_cpe()?QStringLiteral("Fetch all CPE records modified in the last 30 days from NVD? Only public dates and pagination are sent."):QStringLiteral("Fetch all CVE records modified in the last 30 days from NVD? Only public dates and pagination are sent.")) : (is_cpe()?QStringLiteral("Download all NVD CPE pages starting at the displayed offset? This may require gigabytes of free space and many requests. Only public pagination is sent. You can stop after any page."):QStringLiteral("Download all NVD CVE pages starting at the displayed offset? This may require gigabytes of free space and many requests. Only public pagination is sent. You can stop after any page.")),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
    if(!remote_available()) return;
    active_remote_=this; bulk_=true; stopping_=false; modified_=modified; bulk_count_=is_cpe()?2000:500; bulk_retries_=0; bulk_offset_=modified?0:offset_->value();
    const auto now=QDateTime::currentDateTimeUtc(); modified_start_=now.addDays(-30).toString(Qt::ISODateWithMs); modified_end_=now.toString(Qt::ISODateWithMs);
    set_busy(true);
    if(const auto wait=request_wait_ms(); wait>0) status_message(status_,StatusTone::warning,QStringLiteral("Waiting %1 seconds for NVD request cooldown at offset %2…").arg((wait+999)/1000).arg(bulk_offset_));
    bulk_page();
}
int CvePage::request_wait_ms() const {
    const auto spacing=request_clock_.isValid()?std::max<qint64>(0,cve::request_spacing_ms-request_clock_.elapsed()):0;
    const auto cooldown=retry_clock_.isValid()?std::max<qint64>(0,retry_delay_ms_-retry_clock_.elapsed()):0;
    return static_cast<int>(std::max(spacing,cooldown));
}
void CvePage::bulk_page() {
    if(!bulk_||stopping_) return;
    if(!usable_for_import()) { end_bulk(QStringLiteral("Storage unavailable"),StatusTone::error); return; }
    if(const auto wait=request_wait_ms(); wait>0) { bulk_timer_.start(wait+10); return; }
    QUrl url(is_cpe()?QStringLiteral("https://services.nvd.nist.gov/rest/json/cpes/2.0"):QStringLiteral("https://services.nvd.nist.gov/rest/json/cves/2.0")); QUrlQuery query;
    if(modified_) { query.addQueryItem(QStringLiteral("lastModStartDate"),modified_start_); query.addQueryItem(QStringLiteral("lastModEndDate"),modified_end_); }
    query.addQueryItem(QStringLiteral("resultsPerPage"),QString::number(bulk_count_)); query.addQueryItem(QStringLiteral("startIndex"),QString::number(bulk_offset_)); url.setQuery(query);
    request_page(url,bulk_offset_,bulk_count_);
}
bool CvePage::retry_bulk_page(bool timeout, bool transient, qint64 retry_after, const QString& error) {
    if(!bulk_||stopping_) return false;
    const auto plan=cve::retry_plan(bulk_retries_,bulk_count_,timeout,transient,retry_after);
    if(plan.delay_ms==0) return false;
    ++bulk_retries_; bulk_count_=plan.count;
    retry_delay_ms_=plan.delay_ms; retry_clock_.start();
    status_message(status_,StatusTone::warning,error+QStringLiteral(" Retry %1/%2 in %3 seconds at offset %4 (%5 records per request). Committed pages retained.").arg(bulk_retries_).arg(cve::max_retries).arg(plan.delay_ms/1000).arg(bulk_offset_).arg(bulk_count_));
    bulk_page(); return true;
}
void CvePage::end_bulk(const QString& message, StatusTone tone) {
    bulk_timer_.stop(); bulk_=false; stopping_=false;
    if(active_remote_==this) active_remote_=nullptr;
    if(!modified_) offset_->setValue(bulk_offset_);
    status_message(status_,tone,message+QStringLiteral(" · next offset %1. Committed pages retained.").arg(bulk_offset_));
    set_busy(false); start_search(false);
}
void CvePage::request_page(const QUrl& url, int offset, int count) {
    QNetworkRequest request(url); request.setAttribute(QNetworkRequest::RedirectPolicyAttribute,QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::CookieLoadControlAttribute,QNetworkRequest::Manual); request.setAttribute(QNetworkRequest::CookieSaveControlAttribute,QNetworkRequest::Manual);
    request.setRawHeader("Accept","application/json");
    received_.clear(); too_large_=false; timed_out_=false; set_busy(true); status_message(status_,StatusTone::notice,QStringLiteral("Fetching NVD page at offset %1 over HTTPS…").arg(offset));
    request_clock_.start();
    auto* reply=network_->get(request); reply_=reply; reply->setReadBufferSize(limit+1); if(is_match()) stop_button_->setEnabled(true);
    auto* idle=new QTimer(reply); idle->setSingleShot(true); idle->setTimerType(Qt::PreciseTimer);
    auto deadline=[this,reply] { if(reply_==reply&&reply->isRunning()) { timed_out_=true; reply->abort(); } };
    connect(idle,&QTimer::timeout,this,deadline);
    auto drain=[this,reply,idle] {
        if(too_large_||!reply->isOpen()||reply->error()!=QNetworkReply::NoError||reply->bytesAvailable()==0) return;
        const auto bytes=reply->read(limit+1-received_.size());
        if(!bytes.isEmpty()&&reply->isRunning()) idle->start(cve::inactivity_ms);
        received_+=bytes;
        if(received_.size()>limit) { too_large_=true; if(reply->isRunning()) reply->abort(); }
    };
    connect(reply,&QNetworkReply::readyRead,this,drain);
    idle->start(cve::inactivity_ms);
    QTimer::singleShot(cve::request_deadline_ms,Qt::PreciseTimer,reply,deadline);
    connect(reply,&QNetworkReply::finished,this,[this,reply,idle,drain,offset,count] {
        idle->stop(); drain(); reply_=nullptr;
        if(!bulk_&&active_remote_==this) active_remote_=nullptr;
        const auto http=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const auto network_error=reply->error();
        const bool timeout=timed_out_||network_error==QNetworkReply::TimeoutError;
        const bool ok=!too_large_&&!timeout&&network_error==QNetworkReply::NoError&&http==200;
        const auto error=too_large_?QStringLiteral("NVD page exceeded 16 MiB"):timeout?QStringLiteral("NVD request exceeded its inactivity or total deadline."):QStringLiteral("NVD request failed (HTTP %1): %2.").arg(http).arg(reply->errorString());
        const bool transient=cve::transient_http(http)||((http==0||http==200)&&(timeout||network_error==QNetworkReply::RemoteHostClosedError||network_error==QNetworkReply::TemporaryNetworkFailureError||network_error==QNetworkReply::ConnectionRefusedError));
        qint64 retry_after=0;
        if(reply->hasRawHeader("Retry-After")) {
            const auto value=QString::fromLatin1(reply->rawHeader("Retry-After")).trimmed();
            bool numeric=false; retry_after=value.toLongLong(&numeric);
            if(!numeric) {
                const auto date=QDateTime::fromString(value,Qt::RFC2822Date);
                retry_after=date.isValid()?std::max<qint64>(0,(QDateTime::currentDateTimeUtc().msecsTo(date)+999)/1000):-1;
            }
        }
        reply->deleteLater();
        if(!ok || stopping_) {
            received_.clear();
            if(bulk_) {
                if(too_large_&&!stopping_&&bulk_count_>1) { bulk_count_=std::max(1,bulk_count_/2); status_message(status_,StatusTone::warning,QStringLiteral("Large response; reducing page size at the same offset.")); bulk_page(); return; }
                if(retry_bulk_page(timeout,transient&&!too_large_,retry_after,error)) return;
                const auto reason=retry_after<0||retry_after>cve::max_retry_after_seconds?QStringLiteral(" Server Retry-After is invalid or exceeds five minutes; respect the server delay before resuming."):bulk_retries_>=cve::max_retries?QStringLiteral(" Retry budget exhausted."):QStringLiteral(" No eligible automatic recovery.");
                end_bulk(stopping_?QStringLiteral("Download stopped"):error+reason,stopping_?StatusTone::notice:StatusTone::error);
            } else { const bool cancelled=stopping_;stopping_=false;set_busy(false); status_message(status_,cancelled?StatusTone::notice:StatusTone::error,cancelled?QStringLiteral("Request stopped; no page committed."):error+QStringLiteral(" No automatic retry for individual lookups.")); }
            return;
        }
        auto bytes=std::move(received_); start_import(std::move(bytes),offset,count);
    });
}
void CvePage::show_search(const cve::Search& result) {
    const QSignalBlocker block(table_); if(auto* guidance=findChild<QPushButton*>(QStringLiteral("researchCatalogRemediation")))guidance->setEnabled(false); table_->clearContents(); table_->setRowCount(0); detail_->clear(); more_=false; cursor_.clear();
    if(!result.error.empty()) { status_message(catalog_,StatusTone::error,QStringLiteral("Local search failed: ")+q(result.error)); return; }
    table_->setRowCount(static_cast<int>(result.rows.size()));
    for(int i=0;i<table_->rowCount();++i) {
        const auto& r=result.rows[static_cast<std::size_t>(i)];
        const QStringList cells{q(r.id),q(r.status),q(r.published),q(r.modified),r.score.empty()?QStringLiteral("Not available"):q(r.score),q(r.description)};
        for(int j=0;j<cells.size();++j) {auto* item=new QTableWidgetItem(cells[j]); if(is_cpe()||is_match()) item->setToolTip(cells[j].toHtmlEscaped()); table_->setItem(i,j,item);}
    }
    more_=result.more; if(!result.rows.empty()) cursor_=q(result.rows.back().id);
    if(is_match()){status_message(catalog_,StatusTone::success,QStringLiteral("%1 locally stored Match Criteria records · %2 rows · %3. Targeted cache, not a complete catalog.").arg(static_cast<qlonglong>(result.count)).arg(table_->rowCount()).arg(more_?QStringLiteral("more matches available"):QStringLiteral("end of results")));return;}
    status_message(catalog_,StatusTone::success,(is_cpe()?QStringLiteral("%1 locally stored CPE entries (including deprecated) · %2 matching rows on this page · %3. UUID order, not confidence or version order."):QStringLiteral("%1 locally stored CVEs (all statuses) · %2 matching rows on this page · %3. ID order, not severity or date order.")).arg(static_cast<qlonglong>(result.count)).arg(table_->rowCount()).arg(more_?QStringLiteral("more matches available"):QStringLiteral("end of results")));
}
void CvePage::complete() {
    if(!job_.valid()||job_.wait_for(std::chrono::seconds(0))!=std::future_status::ready) return;
    poll_.stop();
    try {
        auto r=job_.get(); set_busy(false);
        if(r.kind==Result::Kind::imported) {
            if(!r.imported.error.empty()) { const auto error=QStringLiteral("Import failed; no page committed: ")+q(r.imported.error); if(bulk_) end_bulk(error,StatusTone::error); else status_message(status_,StatusTone::error,error); return; }
            if(bulk_) {
                if(r.imported.next>std::numeric_limits<int>::max()) { end_bulk(QStringLiteral("NVD offset exceeded supported range"),StatusTone::error); return; }
                bulk_offset_=static_cast<int>(r.imported.next);
                bulk_retries_=0;
                if(!modified_) offset_->setValue(bulk_offset_);
                if(stopping_||r.imported.next>=r.imported.total) { end_bulk(stopping_?QStringLiteral("Download stopped"):QStringLiteral("NVD reported end of paginated results (not a verified snapshot)"),stopping_?StatusTone::notice:StatusTone::success); return; }
                status_message(status_,StatusTone::success,QStringLiteral("Committed through offset %1 of %2. Waiting for next NVD request…").arg(bulk_offset_).arg(static_cast<qlonglong>(r.imported.total)));
                set_busy(true); bulk_page(); return;
            }
            status_message(status_,StatusTone::success,QStringLiteral("Imported at %1 UTC · %2 received · %3 new/updated · source next offset %4 of %5. Unchanged/older records preserved.").arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate)).arg(r.imported.received).arg(r.imported.changed).arg(static_cast<qlonglong>(r.imported.next)).arg(static_cast<qlonglong>(r.imported.total)));
            // The offset is informational: the imported page may belong to another query.
            start_search(false);
        } else if(r.kind==Result::Kind::detail) {
            mark_status(detail_,StatusTone::neutral); if(!r.error.empty()) status_message(detail_,StatusTone::error,q(r.error));
            else if(is_match()&&r.detail.size()>256*1024) detail_->setPlainText(q(r.dictionary_context)+QStringLiteral("\nSource record:\n")+QString::fromUtf8(r.detail.data(),256*1024)+QStringLiteral("\n[Source display limited; full record retained in cpe_match.sqlite.]"));
            else detail_->setPlainText((is_match()?q(r.dictionary_context)+QStringLiteral("\nSource record:\n"):QString{})+QString::fromUtf8(QJsonDocument::fromJson(QByteArray::fromStdString(r.detail)).toJson(QJsonDocument::Indented)));
        } else { show_search(r.searched); set_busy(false); }
    } catch(const std::exception& e) { const auto error=QStringLiteral("Intelligence operation failed: ")+QString::fromUtf8(e.what()); if(bulk_) end_bulk(error,StatusTone::error); else { set_busy(false); status_message(status_,StatusTone::error,error); } }
}
}
