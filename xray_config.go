package zxrayc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	semverRE = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	uuidRE   = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type ValidationError struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	if e.Path == "" {
		return e.Code + ": " + e.Message
	}
	return e.Path + ": " + e.Code + ": " + e.Message
}

type MultiError struct {
	Errors []ValidationError `json:"errors"`
}

func (m *MultiError) add(path, code, msg string) {
	m.Errors = append(m.Errors, ValidationError{Path: path, Code: code, Message: msg})
}

func (m *MultiError) merge(err error) {
	if err == nil {
		return
	}
	var me *MultiError
	if errors.As(err, &me) {
		m.Errors = append(m.Errors, me.Errors...)
		return
	}
	m.add("", "invalid", err.Error())
}

func (m *MultiError) Err() error {
	if len(m.Errors) == 0 {
		return nil
	}
	return m
}

func (m *MultiError) Error() string {
	if len(m.Errors) == 0 {
		return ""
	}
	b := strings.Builder{}
	for i := range m.Errors {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(m.Errors[i].Error())
	}
	return b.String()
}

type Config struct {
	Version          *VersionObject          `json:"version,omitempty"`
	Log              *LogObject              `json:"log,omitempty"`
	API              *APIObject              `json:"api,omitempty"`
	DNS              *DNSObject              `json:"dns,omitempty"`
	Routing          *RoutingObject          `json:"routing,omitempty"`
	Policy           *PolicyObject           `json:"policy,omitempty"`
	Inbounds         []InboundObject         `json:"inbounds,omitempty"`
	Outbounds        []OutboundObject        `json:"outbounds,omitempty"`
	Transport        *TransportObject        `json:"transport,omitempty"`
	Stats            *StatsObject            `json:"stats,omitempty"`
	Reverse          *ReverseObject          `json:"reverse,omitempty"`
	FakeDNS          *FakeDNSObject          `json:"fakedns,omitempty"`
	Metrics          *MetricsObject          `json:"metrics,omitempty"`
	Observatory      *ObservatoryObject      `json:"observatory,omitempty"`
	BurstObservatory *BurstObservatoryObject `json:"burstObservatory,omitempty"`
	Environment      *EnvironmentObject      `json:"environment,omitempty"`
}

func (c *Config) UnmarshalJSON(b []byte) error {
	type alias Config
	var tmp alias
	if err := json.Unmarshal(b, &tmp); err != nil {
		return err
	}
	*c = Config(tmp)
	return c.Validate()
}

func (c *Config) Validate() error {
	me := &MultiError{}
	inTags := make(map[string]struct{}, len(c.Inbounds))
	outTags := make(map[string]struct{}, len(c.Outbounds))
	for i := range c.Inbounds {
		if err := c.Inbounds[i].Validate(fmt.Sprintf("inbounds[%d]", i)); err != nil {
			me.merge(err)
		}
		if c.Inbounds[i].Tag != "" {
			if _, ok := inTags[c.Inbounds[i].Tag]; ok {
				me.add(fmt.Sprintf("inbounds[%d].tag", i), "duplicate", "inbound tag must be unique")
			}
			inTags[c.Inbounds[i].Tag] = struct{}{}
		}
	}
	for i := range c.Outbounds {
		if err := c.Outbounds[i].Validate(fmt.Sprintf("outbounds[%d]", i)); err != nil {
			me.merge(err)
		}
		if c.Outbounds[i].Tag != "" {
			if _, ok := outTags[c.Outbounds[i].Tag]; ok {
				me.add(fmt.Sprintf("outbounds[%d].tag", i), "duplicate", "outbound tag must be unique")
			}
			outTags[c.Outbounds[i].Tag] = struct{}{}
		}
	}
	if c.Version != nil {
		me.merge(c.Version.Validate("version"))
	}
	if c.Log != nil {
		me.merge(c.Log.Validate("log"))
	}
	if c.API != nil {
		me.merge(c.API.Validate("api"))
	}
	if c.Routing != nil {
		me.merge(c.Routing.Validate("routing"))
	}
	if c.Transport != nil {
		me.merge(c.Transport.Validate("transport"))
	}
	if c.Environment != nil {
		me.merge(c.Environment.Validate("environment"))
	}
	_ = inTags
	_ = outTags
	return me.Err()
}

type VersionObject struct {
	Min string `json:"min,omitempty"`
	Max string `json:"max,omitempty"`
}

func (v *VersionObject) UnmarshalJSON(b []byte) error {
	type alias VersionObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*v = VersionObject(t)
	return v.Validate("version")
}
func (v VersionObject) Validate(path string) error {
	me := &MultiError{}
	if v.Min != "" && !semverRE.MatchString(v.Min) {
		me.add(path+".min", "format", "must be x.y.z")
	}
	if v.Max != "" && !semverRE.MatchString(v.Max) {
		me.add(path+".max", "format", "must be x.y.z")
	}
	return me.Err()
}

type LogObject struct {
	Access   string `json:"access,omitempty"`
	Error    string `json:"error,omitempty"`
	LogLevel string `json:"loglevel,omitempty"`
	DNSLog   bool   `json:"dnsLog,omitempty"`
	MaskAddr string `json:"maskAddress,omitempty"`
}

func (l *LogObject) UnmarshalJSON(b []byte) error {
	type alias LogObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*l = LogObject(t)
	return l.Validate("log")
}
func (l LogObject) Validate(path string) error {
	if l.LogLevel == "" {
		return nil
	}
	switch l.LogLevel {
	case "debug", "info", "warning", "error", "none":
		return nil
	default:
		return &MultiError{Errors: []ValidationError{{Path: path + ".loglevel", Code: "enum", Message: "invalid log level"}}}
	}
}

type APIObject struct {
	Tag      string   `json:"tag,omitempty"`
	Services []string `json:"services,omitempty"`
}

func (a *APIObject) UnmarshalJSON(b []byte) error {
	type alias APIObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*a = APIObject(t)
	return a.Validate("api")
}
func (a APIObject) Validate(path string) error {
	allowed := map[string]struct{}{"HandlerService": {}, "LoggerService": {}, "StatsService": {}, "ReflectionService": {}, "RoutingService": {}, "DNSService": {}, "ObservatoryService": {}}
	me := &MultiError{}
	for i, s := range a.Services {
		if _, ok := allowed[s]; !ok {
			me.add(fmt.Sprintf("%s.services[%d]", path, i), "enum", "unsupported API service")
		}
	}
	return me.Err()
}

type DNSObject struct {
	Servers                []json.RawMessage `json:"servers,omitempty"`
	Hosts                  json.RawMessage   `json:"hosts,omitempty"`
	QueryStrategy          string            `json:"queryStrategy,omitempty"`
	DisableCache           bool              `json:"disableCache,omitempty"`
	DisableFallback        bool              `json:"disableFallback,omitempty"`
	DisableFallbackIfMatch bool              `json:"disableFallbackIfMatch,omitempty"`
	Tag                    string            `json:"tag,omitempty"`
}

func (d *DNSObject) UnmarshalJSON(b []byte) error {
	type alias DNSObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*d = DNSObject(t)
	return d.Validate("dns")
}
func (d DNSObject) Validate(path string) error {
	if d.QueryStrategy == "" {
		return nil
	}
	switch d.QueryStrategy {
	case "UseIP", "UseIPv4", "UseIPv6", "UseSystem":
		return nil
	}
	return &MultiError{Errors: []ValidationError{{Path: path + ".queryStrategy", Code: "enum", Message: "invalid query strategy"}}}
}

type InboundObject struct {
	Listen         string          `json:"listen,omitempty"`
	Port           uint16          `json:"port,omitempty"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings,omitempty"`
	StreamSettings *StreamSettings `json:"streamSettings,omitempty"`
	Tag            string          `json:"tag,omitempty"`
	Sniffing       *SniffingObject `json:"sniffing,omitempty"`
	Allocate       json.RawMessage `json:"allocate,omitempty"`
}

func (i *InboundObject) UnmarshalJSON(b []byte) error {
	type alias InboundObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*i = InboundObject(t)
	return i.Validate("inbound")
}
func (i InboundObject) Validate(path string) error {
	me := &MultiError{}
	if i.Protocol == "" {
		me.add(path+".protocol", "required", "protocol is required")
	}
	if i.Listen != "" && net.ParseIP(i.Listen) == nil && i.Listen != "localhost" && i.Listen != "::" {
		me.add(path+".listen", "format", "must be IP or localhost")
	}
	if i.StreamSettings != nil {
		me.merge(i.StreamSettings.Validate(path + ".streamSettings"))
	}
	if i.Sniffing != nil {
		me.merge(i.Sniffing.Validate(path + ".sniffing"))
	}
	return me.Err()
}

type OutboundObject struct {
	SendThrough    string          `json:"sendThrough,omitempty"`
	Protocol       string          `json:"protocol"`
	Settings       json.RawMessage `json:"settings,omitempty"`
	Tag            string          `json:"tag,omitempty"`
	StreamSettings *StreamSettings `json:"streamSettings,omitempty"`
	ProxySettings  json.RawMessage `json:"proxySettings,omitempty"`
	Mux            json.RawMessage `json:"mux,omitempty"`
}

func (o *OutboundObject) UnmarshalJSON(b []byte) error {
	type alias OutboundObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*o = OutboundObject(t)
	return o.Validate("outbound")
}
func (o OutboundObject) Validate(path string) error {
	me := &MultiError{}
	if o.Protocol == "" {
		me.add(path+".protocol", "required", "protocol is required")
	}
	if o.SendThrough != "" {
		if strings.Contains(o.SendThrough, "/") {
			if _, err := netip.ParsePrefix(o.SendThrough); err != nil {
				me.add(path+".sendThrough", "format", "invalid CIDR")
			}
		} else if net.ParseIP(o.SendThrough) == nil {
			me.add(path+".sendThrough", "format", "must be IP or CIDR")
		}
	}
	if o.StreamSettings != nil {
		me.merge(o.StreamSettings.Validate(path + ".streamSettings"))
	}
	return me.Err()
}

type SniffingObject struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride,omitempty"`
	MetadataOnly bool     `json:"metadataOnly,omitempty"`
	RouteOnly    bool     `json:"routeOnly,omitempty"`
}

func (s *SniffingObject) UnmarshalJSON(b []byte) error {
	type alias SniffingObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*s = SniffingObject(t)
	return s.Validate("sniffing")
}
func (s SniffingObject) Validate(path string) error {
	allowed := map[string]struct{}{"http": {}, "tls": {}, "quic": {}, "fakedns": {}, "fakedns+others": {}}
	me := &MultiError{}
	for i, d := range s.DestOverride {
		if _, ok := allowed[d]; !ok {
			me.add(fmt.Sprintf("%s.destOverride[%d]", path, i), "enum", "unsupported sniff override")
		}
	}
	return me.Err()
}

type StreamSettings struct {
	Network         string          `json:"network,omitempty"`
	Security        string          `json:"security,omitempty"`
	Sockopt         json.RawMessage `json:"sockopt,omitempty"`
	TCPSettings     json.RawMessage `json:"tcpSettings,omitempty"`
	KCPSettings     json.RawMessage `json:"kcpSettings,omitempty"`
	WSSettings      json.RawMessage `json:"wsSettings,omitempty"`
	HTTPSettings    json.RawMessage `json:"httpSettings,omitempty"`
	HTTPUPSettings  json.RawMessage `json:"httpupgradeSettings,omitempty"`
	GRPCSettings    json.RawMessage `json:"grpcSettings,omitempty"`
	QUICSettings    json.RawMessage `json:"quicSettings,omitempty"`
	DSSettings      json.RawMessage `json:"dsSettings,omitempty"`
	XHTTPSettings   json.RawMessage `json:"xhttpSettings,omitempty"`
	TLSSettings     json.RawMessage `json:"tlsSettings,omitempty"`
	RealitySettings json.RawMessage `json:"realitySettings,omitempty"`
}

func (s *StreamSettings) UnmarshalJSON(b []byte) error {
	type alias StreamSettings
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*s = StreamSettings(t)
	return s.Validate("streamSettings")
}
func (s StreamSettings) Validate(path string) error {
	me := &MultiError{}
	if s.Network != "" {
		switch s.Network {
		case "raw", "tcp", "kcp", "ws", "xhttp", "httpupgrade", "splithttp", "grpc", "http", "quic", "domainsocket", "hysteria":
		default:
			me.add(path+".network", "enum", "invalid network")
		}
	}
	if s.Security != "" {
		switch s.Security {
		case "none", "tls", "reality":
		default:
			me.add(path+".security", "enum", "invalid security")
		}
	}
	if s.Security == "tls" && len(s.TLSSettings) == 0 {
		me.add(path+".tlsSettings", "required", "required when security=tls")
	}
	if s.Security == "reality" && len(s.RealitySettings) == 0 {
		me.add(path+".realitySettings", "required", "required when security=reality")
	}
	return me.Err()
}

type TransportObject struct {
	TCPSettings         json.RawMessage `json:"tcpSettings,omitempty"`
	KCPSettings         json.RawMessage `json:"kcpSettings,omitempty"`
	WSSettings          json.RawMessage `json:"wsSettings,omitempty"`
	HTTPSettings        json.RawMessage `json:"httpSettings,omitempty"`
	HTTPUpgradeSettings json.RawMessage `json:"httpupgradeSettings,omitempty"`
	GRPCSettings        json.RawMessage `json:"grpcSettings,omitempty"`
	QUICSettings        json.RawMessage `json:"quicSettings,omitempty"`
	DSSettings          json.RawMessage `json:"dsSettings,omitempty"`
	tag                 string          `json:"-"`
}

func (t *TransportObject) UnmarshalJSON(b []byte) error {
	type alias TransportObject
	var tmp alias
	if err := json.Unmarshal(b, &tmp); err != nil {
		return err
	}
	*t = TransportObject(tmp)
	return t.Validate("transport")
}

func (t TransportObject) Validate(path string) error { return nil }

type RoutingObject struct {
	DomainStrategy string            `json:"domainStrategy,omitempty"`
	DomainMatcher  string            `json:"domainMatcher,omitempty"`
	Rules          []json.RawMessage `json:"rules,omitempty"`
	Balancers      []json.RawMessage `json:"balancers,omitempty"`
}

func (r *RoutingObject) UnmarshalJSON(b []byte) error {
	type alias RoutingObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*r = RoutingObject(t)
	return r.Validate("routing")
}
func (r RoutingObject) Validate(path string) error {
	me := &MultiError{}
	if r.DomainStrategy != "" {
		switch r.DomainStrategy {
		case "AsIs", "IPIfNonMatch", "IPOnDemand":
		default:
			me.add(path+".domainStrategy", "enum", "invalid domain strategy")
		}
	}
	if r.DomainMatcher != "" {
		switch r.DomainMatcher {
		case "linear", "mph", "hybrid":
		default:
			me.add(path+".domainMatcher", "enum", "invalid domain matcher")
		}
	}
	return me.Err()
}

type PolicyObject struct {
	Levels map[string]json.RawMessage `json:"levels,omitempty"`
	System json.RawMessage            `json:"system,omitempty"`
}

func (p *PolicyObject) UnmarshalJSON(b []byte) error {
	type alias PolicyObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*p = PolicyObject(t)
	return nil
}

type StatsObject struct{}

func (s *StatsObject) UnmarshalJSON(b []byte) error {
	type alias StatsObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*s = StatsObject(t)
	return nil
}

type ReverseObject struct {
	Bridges []json.RawMessage `json:"bridges,omitempty"`
	Portals []json.RawMessage `json:"portals,omitempty"`
}

func (r *ReverseObject) UnmarshalJSON(b []byte) error {
	type alias ReverseObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*r = ReverseObject(t)
	return nil
}

type FakeDNSObject struct {
	IPPool   string `json:"ipPool,omitempty"`
	PoolSize uint32 `json:"poolSize,omitempty"`
}

func (f *FakeDNSObject) UnmarshalJSON(b []byte) error {
	type alias FakeDNSObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*f = FakeDNSObject(t)
	return f.Validate("fakedns")
}
func (f FakeDNSObject) Validate(path string) error {
	if f.IPPool != "" {
		if _, err := netip.ParsePrefix(f.IPPool); err != nil {
			return &MultiError{Errors: []ValidationError{{Path: path + ".ipPool", Code: "format", Message: "must be CIDR"}}}
		}
	}
	return nil
}

type MetricsObject struct {
	Tag string `json:"tag,omitempty"`
}

func (m *MetricsObject) UnmarshalJSON(b []byte) error {
	type alias MetricsObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*m = MetricsObject(t)
	return nil
}

type ObservatoryObject struct {
	SubjectSelector   []string `json:"subjectSelector,omitempty"`
	ProbeURL          string   `json:"probeUrl,omitempty"`
	ProbeInterval     string   `json:"probeInterval,omitempty"`
	EnableConcurrency bool     `json:"enableConcurrency,omitempty"`
}

func (o *ObservatoryObject) UnmarshalJSON(b []byte) error {
	type alias ObservatoryObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*o = ObservatoryObject(t)
	return o.Validate("observatory")
}
func (o ObservatoryObject) Validate(path string) error {
	return validateDuration(path+".probeInterval", o.ProbeInterval)
}

type BurstObservatoryObject struct {
	SubjectSelector []string        `json:"subjectSelector,omitempty"`
	PingConfig      json.RawMessage `json:"pingConfig,omitempty"`
}

func (o *BurstObservatoryObject) UnmarshalJSON(b []byte) error {
	type alias BurstObservatoryObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*o = BurstObservatoryObject(t)
	return nil
}

type EnvironmentObject struct {
	V2RayLocationAsset  string `json:"v2ray.location.asset,omitempty"`
	V2RayLocationConfig string `json:"v2ray.location.config,omitempty"`
}

func (e *EnvironmentObject) UnmarshalJSON(b []byte) error {
	type alias EnvironmentObject
	var t alias
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	*e = EnvironmentObject(t)
	return e.Validate("environment")
}
func (e EnvironmentObject) Validate(path string) error {
	me := &MultiError{}
	if e.V2RayLocationAsset != "" && !strings.HasPrefix(e.V2RayLocationAsset, "/") {
		me.add(path+".v2ray.location.asset", "format", "must be absolute path")
	}
	if e.V2RayLocationConfig != "" && !strings.HasPrefix(e.V2RayLocationConfig, "/") {
		me.add(path+".v2ray.location.config", "format", "must be absolute path")
	}
	return me.Err()
}

func validateDuration(path, value string) error {
	if value == "" {
		return nil
	}
	v := strings.TrimSuffix(value, "ms")
	if v == value {
		v = strings.TrimSuffix(value, "s")
	}
	if v == value {
		return &MultiError{Errors: []ValidationError{{Path: path, Code: "format", Message: "duration must end with ms or s"}}}
	}
	if _, err := strconv.Atoi(v); err != nil {
		return &MultiError{Errors: []ValidationError{{Path: path, Code: "format", Message: "duration numeric part invalid"}}}
	}
	return nil
}

func IsValidUUID(v string) bool { return uuidRE.MatchString(v) }
