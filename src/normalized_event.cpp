// SPDX-FileCopyrightText: 2026 Chris Sutton
// SPDX-License-Identifier: MIT
#include "normalized_event.hpp"
#include "rule_review.hpp"
#include <limits>

namespace ks::events {
namespace {
bool text_ok(std::string_view s,std::size_t max=4096) {
    if(s.size()>max)return false;
    // Strict UTF-8, including overlong encodings and surrogate rejection.
    for(std::size_t i=0;i<s.size();) {
        const auto c=static_cast<unsigned char>(s[i++]);
        if(c==0)return false;
        if(c<128)continue;
        unsigned n=0,cp=0,min=0;
        if(c>=0xc2&&c<=0xdf){n=1;cp=c&31u;min=0x80;}
        else if(c>=0xe0&&c<=0xef){n=2;cp=c&15u;min=0x800;}
        else if(c>=0xf0&&c<=0xf4){n=3;cp=c&7u;min=0x10000;}
        else return false;
        if(n>s.size()-i)return false;
        for(unsigned j=0;j<n;++j){const auto b=static_cast<unsigned char>(s[i++]);if((b&0xc0u)!=0x80u)return false;cp=(cp<<6)|(b&63u);}
        if(cp<min||cp>0x10ffffu||(cp>=0xd800u&&cp<=0xdfffu))return false;
    }
    return true;
}
bool key_ok(std::string_view s){return !s.empty()&&text_ok(s);}
bool session_ok(std::string_view s){
    if(s.size()!=36)return false;
    bool nonzero=false;for(std::size_t i=0;i<s.size();++i){const char c=s[i];if(i==8||i==13||i==18||i==23){if(c!='-')return false;}else{if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return false;if(c!='0')nonzero=true;}}
    return nonzero;
}
bool network_ok(unsigned proto,unsigned vlan,std::optional<unsigned> a={},std::optional<unsigned> b={}){
    return proto<=255u&&vlan<=4094u&&(!a||*a<=65535u)&&(!b||*b<=65535u)&&((!a&&!b)||proto==6u||proto==17u);
}
bool same_family(const Address& a,const Address& b){return a.value.index()==b.value.index();}
Time capture_time(std::int64_t us){return {TimeBasis::capture,us/1000,us,{}};}
Time relative(std::uint64_t elapsed,std::int64_t start=0){
    if(start>0&&elapsed<=static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()-start))return {TimeBasis::derived_session,start+static_cast<std::int64_t>(elapsed),{},elapsed};
    return {TimeBasis::session_relative,{},{},elapsed};
}
Event make(Source src,std::string scope,std::string record,Time time,unsigned category,unsigned cls,Payload payload){return {{src,std::move(scope),std::move(record)},time,category,cls,0,0,0,std::move(payload)};}
bool valid_state(IncidentState s){return s==IncidentState::open||s==IncidentState::investigating||s==IncidentState::resolved;}
}
const char* source_name(Source s){switch(s){case Source::saved_packet:return "saved_packet";case Source::live_packet:return "live_packet";case Source::flow:return "flow";case Source::application:return "application";case Source::saved_finding:return "saved_finding";case Source::live_alert:return "live_alert";case Source::history:return "alert_history";case Source::asset:return "asset_snapshot";case Source::software:return "software_observation";case Source::incident:return "incident_transition";case Source::checkpoint:return "capture_checkpoint";case Source::imported_finding:return "imported_log_finding";case Source::scoped_asset:return "scoped_asset_observation";case Source::imported_log:return "imported_log_claim";case Source::operational:return "operational_journal";}return "unknown";}
const char* basis_name(TimeBasis b){switch(b){case TimeBasis::capture:return "capture_clock";case TimeBasis::reported:return "inventory_observation_clock";case TimeBasis::session_relative:return "session_relative";case TimeBasis::derived_session:return "derived_session_utc";case TimeBasis::operator_clock:return "operator_clock";case TimeBasis::checkpoint:return "checkpoint_clock";case TimeBasis::source_claim:return "unverified_source_clock";}return "unknown";}
namespace {
std::string quote(std::string_view s){std::string out="\"";constexpr char hex[]="0123456789abcdef";for(unsigned char c:s){if(c=='"'||c=='\\'){out+='\\';out+=static_cast<char>(c);}else if(c<32u){out+="\\u00";out+=hex[c>>4];out+=hex[c&15u];}else out+=static_cast<char>(c);}out+='"';return out;}
struct Object {
    std::string value="{";
    void field(std::string_view key,std::string val){if(value.size()>1)value+=',';value+=quote(key);value+=':';value+=val;}
    void text(std::string_view key,std::string_view val){field(key,quote(val));}
    template<class T> void number(std::string_view key,T val){field(key,std::to_string(val));}
    template<class T> void maybe(std::string_view key,const std::optional<T>& val){if(val)number(key,*val);}
    void flag(std::string_view key,bool val){field(key,val?"true":"false");}
    std::string finish(){return value+'}';}
};
std::string endpoint(const Address& addr,std::optional<unsigned> port={}){Object out;out.text("ip",address_text(addr));out.maybe("port",port);return out.finish();}
}
bool Event::exportable() const {return origin.source==Source::saved_packet||origin.source==Source::history||origin.source==Source::asset||origin.source==Source::software||origin.source==Source::incident||origin.source==Source::checkpoint;}
std::optional<Event> packet(const IndexedPacket& p,std::string scope,bool live){
    if(!key_ok(scope)||p.id<=0||p.time_us<0||!same_family(p.source,p.destination)||!network_ok(p.protocol,p.vlan,p.source_port,p.destination_port)||p.captured_bytes>p.wire_bytes||p.captured_bytes>65535u||(!live&&(p.ordinal<=0||!key_ok(p.segment)||p.segment.size()>512)))return {};
    Network n{};n.a=p.source;n.b=p.destination;n.protocol=p.protocol;n.vlan=p.vlan;n.a_port=p.source_port;n.b_port=p.destination_port;n.ab=Count{1,p.ip_bytes};n.captured=p.captured_bytes;n.wire=p.wire_bytes;
    if(!live){n.segment=p.segment;n.ordinal=p.ordinal;}
    return make(live?Source::live_packet:Source::saved_packet,std::move(scope),(live?std::to_string(p.id):std::to_string(p.id)+":"+p.segment+":"+std::to_string(p.ordinal)),capture_time(p.time_us),4,4001,std::move(n));
}
std::optional<Event> flow(const FlowRecord& f,std::string session){
    if(!session_ok(session)||!f.id||f.first_ms>f.last_ms||!same_family(f.key.a.address,f.key.b.address)||!network_ok(f.key.protocol,f.key.vlan,f.key.a.port,f.key.b.port)|| (f.ab.tcp_flags&&*f.ab.tcp_flags>255u)||(f.ba.tcp_flags&&*f.ba.tcp_flags>255u))return {};
    Network n{};n.a=f.key.a.address;n.b=f.key.b.address;n.protocol=f.key.protocol;n.vlan=f.key.vlan;n.a_port=f.key.a.port;n.b_port=f.key.b.port;n.ab=f.ab.count;n.ba=f.ba.count;n.ab_flags=f.ab.tcp_flags;n.ba_flags=f.ba.tcp_flags;n.first_elapsed=f.first_ms;
    return make(Source::flow,std::move(session),std::to_string(f.id),relative(f.last_ms),4,4001,std::move(n));
}
std::optional<Event> application(const ApplicationObservation& a,std::string session,bool consent){
    if(!consent||!session_ok(session)||!a.id||!same_family(a.source,a.destination)||!network_ok(a.transport,a.vlan,a.source_port,a.destination_port)||(a.transport!=6u&&a.transport!=17u))return {};
    Network n{};n.a=a.source;n.b=a.destination;n.protocol=a.transport;n.vlan=a.vlan;n.a_port=a.source_port;n.b_port=a.destination_port;
    unsigned cls=4001;
    if(a.metadata.dns){const auto& d=*a.metadata.dns;if(d.type>65535u||d.rcode>15u||(a.source_port!=53u&&a.destination_port!=53u))return {};cls=4003;n.hint="DNS reported header; names omitted";n.dns_type=d.type;n.dns_rcode=d.rcode;n.dns_response=d.response;}
    else if(a.transport==6u&&((a.metadata.protocol=="HTTP segment hint"&&(a.source_port==80u||a.destination_port==80u||a.source_port==8080u||a.destination_port==8080u))||(a.metadata.protocol=="TLS record hint"&&(a.source_port==443u||a.destination_port==443u||a.source_port==8443u||a.destination_port==8443u))))n.hint=a.metadata.protocol;
    else return {};
    return make(Source::application,std::move(session),std::to_string(a.id),relative(a.elapsed_ms),4,cls,std::move(n));
}
std::optional<Event> finding(const Finding& f,std::string index,std::string rule,unsigned protocol){
    if(!key_ok(index)||!key_ok(rule)||static_cast<unsigned>(f.kind)>static_cast<unsigned>(FindingKind::inbound_admin_port)||(protocol!=6u&&protocol!=17u)||f.example_id<=0||f.related_example_id<0||f.first_us<0||f.last_us<f.first_us||!f.count||!network_ok(protocol,f.vlan,{},f.port)|| (f.destination&&!same_family(f.source,f.destination)))return {};
    FindingData d{};d.source=f.source;if(f.destination)d.destination=f.destination;d.vlan=f.vlan;d.protocol=protocol;d.count=f.count;if(f.port)d.port=f.port;d.rule=std::move(rule);d.rule_key=definition(rule_id(f.kind)).key;d.rule_revision=rule_version;d.applied_threshold=f.applied_threshold;d.first_ref=static_cast<std::uint64_t>(f.example_id);d.last_ref=static_cast<std::uint64_t>(f.related_example_id);d.first_us=f.first_us;
    auto id=std::to_string(static_cast<unsigned>(f.kind))+":"+std::to_string(f.example_id)+":"+std::to_string(f.related_example_id)+":"+std::to_string(f.last_us)+":"+std::to_string(f.count)+":"+address_text(f.source)+":"+address_text(f.destination)+":"+std::to_string(f.vlan)+":"+std::to_string(f.port);
    return make(Source::saved_finding,std::move(index),std::move(id),capture_time(f.last_us),2,2004,std::move(d));
}
std::optional<Event> alert(const LiveAlert& a,std::string session,std::int64_t started_ms,bool metadata_consent){
    const bool dns=a.rule==LiveRule::dns_rcode;
    if(!session_ok(session)||!a.id||!a.count||!a.first.observation||!a.last.observation||a.first.elapsed_ms>a.last.elapsed_ms||a.first.application!=dns||a.last.application!=dns||(dns&&!metadata_consent)||!same_family(a.first.source,a.first.destination)||!network_ok(a.first.transport,a.first.vlan,{},a.first.port)||!same_family(a.last.source,a.last.destination)||!network_ok(a.last.transport,a.last.vlan,{},a.last.port)||static_cast<unsigned>(a.rule)>static_cast<unsigned>(LiveRule::dns_rcode))return {};
    FindingData d{};d.source=a.last.source;d.destination=a.last.destination;d.vlan=a.last.vlan;d.protocol=a.last.transport;d.count=a.count;d.port=a.last.port;d.rule=live_rule_title(a.rule);d.rule_key=definition(rule_id(a.rule)).key;d.rule_revision=rule_version;d.applied_threshold=a.count;d.first_ref=a.first.observation;d.last_ref=a.last.observation;d.constituent_a=a.constituent_a;d.constituent_b=a.constituent_b;d.first_evidence=a.first;d.last_evidence=a.last;d.evidence=dns?"Application observation IDs; names omitted":"Accepted packet ordinals; not saved packet IDs";
    auto event=make(Source::live_alert,std::move(session),std::to_string(a.id),relative(a.last.elapsed_ms,started_ms),2,2004,std::move(d));event.activity=1;return event;
}
std::optional<Event> history(const HistoryRow& r,std::string store){
    const auto a=parse_address(r.source),b=parse_address(r.destination);
    // Reject DNS-derived or unknown persisted rule titles, even if a database was edited.
    bool known=false;for(unsigned i=0;i<static_cast<unsigned>(LiveRule::dns_rcode);++i)if(r.rule==live_rule_title(static_cast<LiveRule>(i)))known=true;
    if(!key_ok(store)||!session_ok(r.session)||r.key<=0||!r.alert_id||r.started_ms<=0||!a||!b||!same_family(*a,*b)||!known||!r.count||(r.transport!=6u&&r.transport!=17u)||!network_ok(r.transport,r.vlan))return {};
    FindingData d{};d.source=*a;d.destination=*b;d.vlan=r.vlan;d.protocol=r.transport;d.count=r.count;d.rule=r.rule;for(const auto& entry:rule_registry)if(r.rule==entry.title){d.rule_key=entry.key;d.rule_revision=rule_version;break;}d.applied_threshold=r.count;d.constituent_a=r.constituent_a;d.constituent_b=r.constituent_b;
    // Stored free-form evidence is intentionally not serialized; original row is the locator.
    d.evidence="Original history row retains supporting examples; no payload or free-form evidence copied";
    auto event=make(Source::history,std::move(store),r.session+":"+std::to_string(r.alert_id)+":"+std::to_string(r.key),relative(r.elapsed_ms,r.started_ms),2,2004,std::move(d));event.activity=1;return event;
}
std::optional<Event> asset(const AssetData& a,std::string scope,std::int64_t snapshot_ms){
    if(!key_ok(scope)||!text_ok(a.acquisition_scope,1024)||snapshot_ms<0||!text_ok(a.hostname,1024)||!text_ok(a.hostname_source,320)||!text_ok(a.manufacturer,1024)||(a.last_response_ms&&*a.last_response_ms<0))return {};
    if(!a.mac.empty()&&!normalize_mac(a.mac))return {};
    // Inventory checkpoint, not a claim that a device responded at snapshot time.
    return make(Source::asset,std::move(scope),address_text(a.address)+":"+std::to_string(snapshot_ms),{TimeBasis::checkpoint,snapshot_ms,{},{}},0,0,a);
}
std::optional<Event> software(const SoftwareRow& r,std::string scoped_key){
    const auto addr=parse_address(r.address);
    const bool tcp=r.source=="TCP inspection"&&r.port>0&&(r.outcome=="Open"||r.outcome=="Refused"||r.outcome=="Unknown");
    const bool dns_sd=r.source=="DNS-SD"&&r.port==0&&(r.outcome=="Bounded lookup finished"||r.outcome=="Partial / unavailable")&&r.vendor.empty()&&r.product.empty()&&r.version.empty();
    if((!tcp&&!dns_sd)||!addr||!key_ok(scoped_key)||!key_ok(r.id)||r.at<0||r.port<0||r.port>65535||!key_ok(r.source)||!text_ok(r.outcome,256)||!text_ok(r.protocol,256)||!text_ok(r.vendor,256)||!text_ok(r.product,256)||!text_ok(r.version,256))return {};
    SoftwareData d{*addr,scoped_key,r.source,r.outcome,r.protocol,r.vendor,r.product,r.version,{}};if(r.port)d.port=static_cast<unsigned>(r.port);
    // Partial service/asset observation, not a complete device or software inventory.
    return make(Source::software,std::move(scoped_key),r.id,{TimeBasis::reported,r.at,{},{}},0,0,std::move(d));
}
std::optional<Event> incident(const HistoryRow& r,const IncidentEvent& t,std::string store){
    if(!history(r,store)||t.sequence<=0||t.sequence>r.version||t.at<0||!valid_state(t.state))return {};
    return make(Source::incident,std::move(store),r.session+":"+std::to_string(r.alert_id)+":"+std::to_string(r.key)+":"+std::to_string(t.sequence),{TimeBasis::operator_clock,t.at,{},{}},0,0,IncidentData{r.session,r.alert_id,r.key,t.sequence,t.state});
}
std::optional<Event> imported_finding(const logs::Stored& row,std::string store,const RulePolicy& policy){
    const auto id=imported_rule(row,policy);
    const auto digest_ok=[](std::string_view v){if(v.size()!=64)return false;for(const char ch:v)if(!((ch>='0'&&ch<='9')||(ch>='a'&&ch<='f')))return false;return true;};
    if(!id||!key_ok(store)||!logs::label_ok(row.scope)||row.scope=="-"||!digest_ok(row.record_digest)||!digest_ok(row.file_digest)||row.imported<=0||row.imported>logs::max_time||row.file_bytes<=0||row.file_bytes>static_cast<std::int64_t>(logs::file_limit)||!row.occurrence||row.occurrence>logs::batch_limit)return {};
    const auto& r=row.record;
    ImportedFindingData d{definition(*id).key,row.scope,r.sender,r.application,r.reported,row.record_digest,row.file_digest,row.id,row.imported,row.file_bytes,row.occurrence,static_cast<unsigned>(r.line),r.kind,r.outcome};
    // Source row identity is retained independently of its rule evaluation; no IP or outcome inferred.
    return make(Source::imported_finding,std::move(store),std::to_string(row.id)+":"+row.scope+":"+row.record_digest+":"+std::to_string(row.occurrence),{TimeBasis::source_claim,r.event_ms,{},{}},2,2004,std::move(d));
}
std::optional<Event> checkpoint(std::string session,std::int64_t at_ms,const CheckpointData& data){
    if(!session_ok(session)||at_ms<0||(data.state!="active"&&data.state!="stopped"&&data.state!="error"))return {};
    return make(Source::checkpoint,std::move(session),std::to_string(at_ms),{TimeBasis::checkpoint,at_ms,{},{}},0,0,data);
}
std::optional<Event> scoped_asset(const assets::Observation& row,std::string store){
    if(!key_ok(store)||row.id<=0||!assets::valid(row))return {};
    return make(Source::scoped_asset,std::move(store),std::to_string(row.id)+":"+row.scope+":"+row.reference,{row.kind==assets::Kind::flow?TimeBasis::derived_session:TimeBasis::reported,row.last,{},{}},0,0,ScopedAssetData{row});
}
std::optional<Event> imported_log(const logs::Stored& row,std::string store){
    if(!key_ok(store)||row.id<=0||!logs::valid(row.record)||!logs::label_ok(row.scope)||row.record_digest.size()!=64||row.file_digest.size()!=64||row.imported<=0||!row.occurrence)return {};
    return make(Source::imported_log,std::move(store),std::to_string(row.id)+":"+row.scope+":"+row.record_digest+":"+std::to_string(row.occurrence),{TimeBasis::source_claim,row.record.event_ms,{},{}},0,0,ImportedLogData{row});
}
std::optional<Event> operational(const audit::Entry& row,std::string store){
    if(!key_ok(store)||row.id<=0||row.at<=0||row.detail<0||row.kind<audit::Kind::launch||row.kind>audit::Kind::last)return {};
    return make(Source::operational,std::move(store),std::to_string(row.id),{TimeBasis::operator_clock,row.at,{},{}},0,0,OperationalData{row});
}
std::string json(const Event& e){
    Object top,projection,native,origin;
    top.text("format","knetsentry-ocsf-aligned");top.text("ocsf_version",schema_version);top.number("mapping_revision",mapping_revision);
    projection.number("category_uid",e.category);projection.number("class_uid",e.class_uid);projection.number("activity_id",e.activity);projection.number("type_uid",e.class_uid*100u+e.activity);projection.number("severity_id",e.severity);projection.number("status_id",e.status);projection.maybe("time",e.time.epoch_ms);
    origin.text("source_kind",source_name(e.origin.source));origin.text("scope",e.origin.scope);origin.text("record",e.origin.record);native.field("origin",origin.finish());native.text("time_basis",basis_name(e.time.basis));native.maybe("original_time_us",e.time.exact_us);native.maybe("session_elapsed_ms",e.time.elapsed_ms);native.flag("export_eligible",e.exportable());native.text("mapping",e.class_uid?"partial_class_mapping":"base_extension_only");
    if(const auto* n=std::get_if<Network>(&e.payload)){
        // Flow A/B are canonical, not source/destination or client/server.
        if(e.origin.source==Source::flow){native.field("endpoint_a",endpoint(n->a,n->a_port));native.field("endpoint_b",endpoint(n->b,n->b_port));}
        else{projection.field("src_endpoint",endpoint(n->a,n->a_port));projection.field("dst_endpoint",endpoint(n->b,n->b_port));}
        native.number("ip_protocol",n->protocol);native.number("observed_vlan",n->vlan);
        if(n->ab){native.number("a_to_b_packets",n->ab->packets);native.number("a_to_b_ip_bytes",n->ab->bytes);}if(n->ba){native.number("b_to_a_packets",n->ba->packets);native.number("b_to_a_ip_bytes",n->ba->bytes);}
        native.maybe("captured_bytes",n->captured);native.maybe("wire_bytes",n->wire);native.maybe("a_to_b_tcp_flags",n->ab_flags);native.maybe("b_to_a_tcp_flags",n->ba_flags);native.maybe("first_elapsed_ms",n->first_elapsed);native.maybe("record_ordinal",n->ordinal);if(!n->segment.empty())native.text("pcap_segment",n->segment);if(!n->hint.empty())native.text("protocol_hint",n->hint);native.maybe("dns_type",n->dns_type);native.maybe("dns_rcode",n->dns_rcode);if(n->dns_response)native.flag("dns_response",*n->dns_response);
    }else if(const auto* f=std::get_if<FindingData>(&e.payload)){
        native.text("source_ip",address_text(f->source));if(f->destination)native.text("example_destination_ip",address_text(*f->destination));native.number("observed_vlan",f->vlan);native.number("ip_protocol",f->protocol);native.number("threshold_or_observed_count",f->count);native.maybe("destination_port",f->port);native.text("rule_title",f->rule);if(!f->rule_key.empty()){native.text("rule_id",f->rule_key);native.number("rule_version",f->rule_revision);}if(f->applied_threshold)native.number("applied_threshold",f->applied_threshold);if(!f->evidence.empty())native.text("evidence_kind",f->evidence);if(f->first_ref)native.number("first_example_reference",f->first_ref);if(f->last_ref)native.number("second_example_reference",f->last_ref);if(f->constituent_a)native.number("constituent_a",f->constituent_a);if(f->constituent_b)native.number("constituent_b",f->constituent_b);native.maybe("first_observed_us",f->first_us);
        const auto evidence_json=[](const LiveEvidence& ev){Object o;o.number("reference",ev.observation);o.number("elapsed_ms",ev.elapsed_ms);o.text("source_ip",address_text(ev.source));o.text("destination_ip",address_text(ev.destination));o.number("vlan",ev.vlan);o.number("ip_protocol",ev.transport);o.number("destination_port",ev.port);o.flag("application_observation",ev.application);return o.finish();};
        if(f->first_evidence)native.field("first_evidence",evidence_json(*f->first_evidence));
        if(f->last_evidence)native.field("last_evidence",evidence_json(*f->last_evidence));
    }else if(const auto* a=std::get_if<AssetData>(&e.payload)){
        native.text("observed_ip",address_text(a->address));native.text("reported_mac",a->mac);native.text("reported_hostname",a->hostname);native.text("hostname_source",a->hostname_source);native.text("reported_manufacturer",a->manufacturer);native.maybe("last_response_ms",a->last_response_ms);native.flag("ever_tcp_response",a->ever_tcp);if(!a->acquisition_scope.empty())native.text("acquisition_scope",a->acquisition_scope);
    }else if(const auto* s=std::get_if<SoftwareData>(&e.payload)){
        native.text("observed_ip",address_text(s->address));native.text("scoped_inventory_key",s->scoped_key);native.text("reported_source",s->source);native.text("reported_outcome",s->outcome);native.text("reported_protocol",s->protocol);native.text("reported_vendor",s->vendor);native.text("reported_product",s->product);native.text("reported_version",s->version);native.maybe("service_port",s->port);
    }else if(const auto* i=std::get_if<IncidentData>(&e.payload)){
        native.text("capture_session",i->session);native.number("alert_id",i->alert_id);native.number("history_key",i->history_key);native.number("transition_sequence",i->sequence);native.text("operator_state",i->state==IncidentState::open?"Open":i->state==IncidentState::investigating?"Investigating":"Resolved");
    }else if(const auto* log=std::get_if<ImportedFindingData>(&e.payload)){
        native.text("rule_id",log->rule_key);native.number("rule_version",rule_version);native.number("applied_threshold",1);native.number("retained_log_id",log->row_id);native.text("source_label",log->source_label);native.text("sender_claim",log->sender);native.text("application_claim",log->application);native.text("reported_time",log->reported);native.number("import_time_ms",log->import_ms);native.text("record_sha256",log->record_digest);native.text("file_sha256",log->file_digest);native.number("file_bytes",log->file_bytes);native.number("line",log->line);native.number("occurrence",log->occurrence);native.text("kind_claim",logs::title(log->kind));native.text("outcome_claim",logs::title(log->outcome));native.flag("authenticated_source",false);
    }else if(const auto* scoped=std::get_if<ScopedAssetData>(&e.payload)){
        const auto& r=scoped->observation;native.text("acquisition_scope",r.scope);native.text("observed_ip",r.address);native.text("peer",r.peer);native.text("mac_claim",r.mac);native.text("source_reference",r.reference);native.number("observation_kind",static_cast<unsigned>(r.kind));native.number("observed_vlan",r.vlan);native.number("first_ms",r.first);native.number("last_ms",r.last);native.number("reported_expiry_ms",r.expiry);native.number("direction_bits",r.directions);if(r.kind==assets::Kind::flow)native.number("ip_protocol",r.protocol);native.flag("verified_identity",false);
    }else if(const auto* imported=std::get_if<ImportedLogData>(&e.payload)){
        const auto& r=imported->row;native.text("source_label",r.scope);native.text("sender_claim",r.record.sender);native.text("application_claim",r.record.application);native.text("reported_time",r.record.reported);native.number("import_time_ms",r.imported);native.text("kind_claim",logs::title(r.record.kind));native.text("outcome_claim",logs::title(r.record.outcome));native.text("file_sha256",r.file_digest);native.text("record_sha256",r.record_digest);native.number("line",r.record.line);native.number("occurrence",r.occurrence);native.flag("authenticated_source",false);
    }else if(const auto* op=std::get_if<OperationalData>(&e.payload)){
        native.number("journal_action",static_cast<int>(op->row.kind));native.number("numeric_detail",op->row.detail);
    }else if(const auto* c=std::get_if<CheckpointData>(&e.payload)){
        native.text("saved_capture_state",c->state);native.maybe("accepted_packets",c->accepted);native.maybe("kernel_drops",c->dropped);native.flag("provenance_gap",c->provenance_gap);
    }
    top.field("projection",projection.finish());top.field("knetsentry",native.finish());return top.finish()+"\n";
}
}
