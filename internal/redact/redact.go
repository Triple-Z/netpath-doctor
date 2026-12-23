// Package redact implements NetPath-Doctor's two-layer privacy redaction.
//
// Layer 1 — ScrubCredentials — always runs on a finished model.Report, right
// before it is rendered. It removes proxy/API credentials (userinfo in URLs,
// sensitive query parameters, credential-looking command line flags) that would
// otherwise leak into a report that gets pasted into an issue tracker. The
// report is only touched after every probe has finished, so the credentials the
// probes actually dialled with are never affected.
//
// Layer 2 — RedactForShare — runs on top of layer 1 when the user asks for a
// shareable report (--redact / --share). It pseudo-anonymises addresses,
// usernames, home directories, MAC addresses and intranet domain suffixes.
//
// Layer 2 deliberately keeps the diagnostic semantics intact:
//
//   - loopback, unspecified, fake-IP and well-known public resolver addresses
//     are printed verbatim, because they are local synthetic evidence and the
//     core of most findings;
//   - every other address is replaced by a deterministic per-report token
//     (<lan-ip#1>, <cgnat-ip#1>, <pub-ip#1>, …) so that "DNS said X, the route
//     to X went through Y" still reads consistently after redaction.
//
// The fake-IP set follows the netparse registry, so a block the user declared
// with --fakeip-range is preserved as well, plus the IPv6 fake-IP blocks that
// the registry does not know about.
//
// Nothing here needs a third-party dependency: only the Go standard library
// plus the project's own netparse IP classifier.
package redact

import (
	"net"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/parse/netparse"
)

// Placeholder tokens written into the report.
const (
	// Mask replaces a secret value (password, token, key, …).
	Mask = "***"
	// RedactedUser replaces an OS account name.
	RedactedUser = "<redacted-user>"
	// RedactedMAC replaces a hardware address.
	RedactedMAC = "<redacted-mac>"

	lanPrefix    = "<lan-ip#"
	cgnatPrefix  = "<cgnat-ip#"
	pubPrefix    = "<pub-ip#"
	domainPrefix = "<internal-domain#"
)

// ------------------------------------------------------------------ regexps

var (
	// urlTokenRe matches a scheme-prefixed URL inside free text. The trailing
	// character class deliberately stops at whitespace and quoting so that a
	// URL embedded in a sentence or a JSON string is handled as a unit.
	urlTokenRe = regexp.MustCompile("[a-zA-Z][a-zA-Z0-9+.\\-]*://[^\\s\"'<>\\x60]+")

	// dashedMacRe matches the dash-separated hardware address spelling. The
	// colon and dotted spellings are handled inside the address-span pass so
	// that they can never be confused with a truncated IPv6 literal.
	dashedMacRe = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}-){5}[0-9a-f]{2}\b`)

	// colonMacRe / ciscoMacRe match a whole address span that is a hardware
	// address rather than an IP literal.
	colonMacRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	ciscoMacRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$`)

	// homeRe matches a macOS / Linux home directory prefix.
	homeRe = regexp.MustCompile(`/(?:Users|home)/[A-Za-z0-9._\-]+`)

	// ipSpanRe matches any maximal run of characters that could belong to an
	// IPv4 or IPv6 literal. Each span is then validated with net.ParseIP, so
	// version numbers, timestamps and hex words are left untouched.
	ipSpanRe = regexp.MustCompile(`[0-9a-fA-F:.]{2,}`)
)

// sensitiveQueryKeys are matched case-insensitively against a URL query
// parameter name.
var sensitiveQueryKeys = map[string]bool{
	"token":        true,
	"access_token": true,
	"api_key":      true,
	"apikey":       true,
	"key":          true,
	"secret":       true,
	"password":     true,
	"passwd":       true,
	"auth":         true,
	"sig":          true,
	"signature":    true,
}

// sensitiveKeySubstrings catch the compound spellings (refresh_token,
// client_secret, X-Api-Key, …) that the exact list above would miss. "key" and
// "sig" are intentionally absent here: as substrings they are far too broad.
var sensitiveKeySubstrings = []string{
	"token", "secret", "password", "passwd", "apikey", "api_key", "signature",
}

// sensitiveFlags are command line flag names (without leading dashes) whose
// value is a credential.
var sensitiveFlags = map[string]bool{
	"token":        true,
	"k":            true,
	"secret":       true,
	"password":     true,
	"passwd":       true,
	"apikey":       true,
	"api-key":      true,
	"api_key":      true,
	"auth":         true,
	"auth-token":   true,
	"auth_token":   true,
	"access-token": true,
	"access_token": true,
	"key":          true,
	"credential":   true,
	"credentials":  true,
}

// ------------------------------------------------------------------ networks

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			panic("redact: bad CIDR " + s + ": " + err.Error())
		}
		out = append(out, n)
	}
	return out
}

var (
	// keepNets are printed verbatim: loopback, unspecified and the fake-IP
	// blocks that proxy clients synthesise locally. The fake-IP set is the
	// netparse registry (which also covers user supplied --fakeip-range
	// blocks) plus the IPv6 fake-IP blocks that the registry does not know.
	keepNets = mustCIDRs(
		"127.0.0.0/8", "::1/128",
		"0.0.0.0/32", "::/128",
		"198.18.0.0/15", "198.18.0.0/16",
		"240.0.0.0/4", "192.0.0.0/24",
		"fc00::/18", "fdfe:dcba:9876::/96",
	)
	// cgnatNets are RFC 6598 shared space and the Tailscale IPv6 block.
	cgnatNets = mustCIDRs("100.64.0.0/10", "fd7a:115c:a1e0::/48")
	// lanNets are RFC 1918 private space.
	lanNets = mustCIDRs("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)

// publicResolvers stay readable: seeing which resolver answered is part of the
// diagnosis and they identify nobody.
var publicResolvers = map[string]bool{
	"1.1.1.1":         true,
	"1.0.0.1":         true,
	"8.8.8.8":         true,
	"8.8.4.4":         true,
	"9.9.9.9":         true,
	"114.114.114.114": true,
	"223.5.5.5":       true,
	"119.29.29.29":    true,
}

// internalSuffixes are the DNS suffixes that only ever exist inside a private
// network.
var internalSuffixes = []string{
	".internal", ".local", ".lan", ".home", ".corp", ".intranet", ".private",
	".localdomain", ".test", ".invalid", ".home.arpa", ".internal.corp",
}

// internalTLDs are the bare (single label) spellings of the suffixes above,
// as macOS split-DNS configurations write them.
var internalTLDs = map[string]bool{
	"internal": true, "local": true, "lan": true, "home": true, "corp": true,
	"intranet": true, "private": true, "localdomain": true, "test": true,
	"invalid": true,
}

// corpLabels mark a domain as an enterprise-internal name even under a public
// TLD (corp.example.com, vpn.acme.com, …).
var corpLabels = map[string]bool{
	"corp": true, "internal": true, "int": true, "intranet": true, "lan": true,
	"vpn": true, "office": true, "private": true, "corpnet": true, "local": true,
	"ad": true, "dc": true,
}

// publicSuffixes are treated as "not a private domain" when they appear on
// their own.
var publicSuffixes = map[string]bool{
	"com": true, "net": true, "org": true, "edu": true, "gov": true, "mil": true,
	"io": true, "dev": true, "app": true, "ai": true, "co": true, "cn": true,
	"jp": true, "uk": true, "de": true, "fr": true, "ru": true, "info": true,
	"biz": true, "me": true, "xyz": true, "top": true, "tech": true, "cloud": true,
	"sh": true, "gg": true, "tv": true, "us": true, "au": true, "ca": true,
	"in": true, "br": true, "it": true, "nl": true, "se": true, "ch": true,
	"no": true, "fi": true, "pl": true, "kr": true, "tw": true, "hk": true,
	"sg":    true,
	"co.uk": true, "com.cn": true, "com.au": true, "co.jp": true, "com.hk": true,
	"com.tw": true, "com.br": true, "co.in": true, "com.sg": true,
}

// systemAccounts are never rewritten inside free text: they are shared by every
// machine and replacing them would mangle unrelated words.
var systemAccounts = map[string]bool{
	"root": true, "nobody": true, "daemon": true, "www-data": true,
	"system": true, "unknown": true, "user": true, "users": true,
	"admin": true, "staff": true, "wheel": true, "local": true,
}

// ------------------------------------------------------------------ Redactor

// Redactor holds the per-report state that keeps replacements consistent: the
// same original IP always maps to the same token everywhere in one report.
//
// A Redactor is not safe for concurrent use; build one per report.
type Redactor struct {
	share bool

	users   []string
	userSet map[string]bool

	domains []string
	domMap  map[string]string

	ipMap map[string]string
	count map[bucket]int

	extra []string
}

// New returns a Redactor. When share is true both layers are applied, otherwise
// only the always-on credential scrubbing.
func New(share bool) *Redactor {
	return &Redactor{
		share:   share,
		userSet: map[string]bool{},
		domMap:  map[string]string{},
		ipMap:   map[string]string{},
		count:   map[bucket]int{},
	}
}

// AddText registers a free-text blob that lives outside the report (for example
// the egress attribution) and must share its numbering with the report. Call it
// before Apply (or Prepare), then read the result back with Text.
func (r *Redactor) AddText(s string) {
	if s != "" {
		r.extra = append(r.extra, s)
	}
}

// Prepare assigns the numbering for the texts registered with AddText without
// touching a report. It is only needed when no report is passed to Apply.
func (r *Redactor) Prepare() { r.assignIPs(r.extra) }

// Text applies the same redaction as Apply to a string registered with AddText
// (or any standalone string).
func (r *Redactor) Text(s string) string {
	s = scrubCredentialsText(s)
	if r.share {
		s = r.shareText(s)
	}
	return s
}

// Apply redacts the report in place.
func (r *Redactor) Apply(rep *model.Report) {
	if rep == nil {
		return
	}
	root := reflect.ValueOf(rep).Elem()

	r.collectUsers(rep)

	// ---- layer 1: credentials, always on --------------------------------
	walkStrings(root, scrubCredentialsText)
	for i := range rep.Agents {
		rep.Agents[i].Args = scrubArgs(rep.Agents[i].Args)
	}

	if !r.share {
		return
	}

	// ---- layer 2: share-safe output -------------------------------------
	r.collectDomains(rep)
	r.assignDomainNumbers()

	for i := range rep.Agents {
		rep.Agents[i].Args = basenameOfArgs(rep.Agents[i].Args)
		rep.Agents[i].User = redactUserField(rep.Agents[i].User)
	}
	for i := range rep.Listeners {
		rep.Listeners[i].User = redactUserField(rep.Listeners[i].User)
	}
	if rep.Process != nil {
		for i := range rep.Process.Sockets {
			rep.Process.Sockets[i].User = redactUserField(rep.Process.Sockets[i].User)
		}
	}
	rep.Env.NoProxy = r.redactDomainList(rep.Env.NoProxy)
	if rep.DNSConfig != nil {
		for i := range rep.DNSConfig.Resolvers {
			rep.DNSConfig.Resolvers[i].Domain = r.redactDomainEntry(rep.DNSConfig.Resolvers[i].Domain)
		}
	}

	var texts []string
	collectStrings(root, &texts)
	texts = append(texts, r.extra...)
	r.assignIPs(texts)

	walkStrings(root, r.shareText)
}

// ------------------------------------------------------------- public API

// ScrubCredentials applies layer 1 (credential removal) to the report. It is
// safe to call on a nil report.
func ScrubCredentials(rep *model.Report) { New(false).Apply(rep) }

// RedactForShare applies layer 1 and then layer 2 (share-safe redaction).
func RedactForShare(rep *model.Report) { New(true).Apply(rep) }

// ScrubText applies layer 1 to a standalone string.
func ScrubText(s string) string { return scrubCredentialsText(s) }

// ShareText applies both layers to a standalone string.
func ShareText(s string) string {
	r := New(true)
	r.AddText(s)
	r.assignIPs([]string{s})
	return r.Text(s)
}

// ScrubArgs applies layer 1 to a process argument list.
func ScrubArgs(args string) string { return scrubArgs(args) }

// ------------------------------------------------------------------ layer 1

// scrubCredentialsText removes credential URLs and sensitive query values from
// a piece of free text.
func scrubCredentialsText(s string) string {
	if s == "" || !strings.Contains(s, "://") {
		return s
	}
	return urlTokenRe.ReplaceAllStringFunc(s, scrubURLToken)
}

func scrubURLToken(tok string) string {
	i := strings.Index(tok, "://")
	if i < 0 {
		return tok
	}
	scheme := tok[:i+3]
	rest := tok[i+3:]

	authEnd := len(rest)
	for k := 0; k < len(rest); k++ {
		if c := rest[k]; c == '/' || c == '?' || c == '#' {
			authEnd = k
			break
		}
	}
	auth, tail := rest[:authEnd], rest[authEnd:]

	if at := strings.LastIndex(auth, "@"); at >= 0 {
		userinfo := auth[:at]
		repl := Mask
		if strings.Contains(userinfo, ":") {
			repl = Mask + ":" + Mask
		}
		auth = repl + "@" + auth[at+1:]
	}
	return scheme + auth + scrubQuery(tail)
}

func scrubQuery(tail string) string {
	q := strings.Index(tail, "?")
	if q < 0 {
		return tail
	}
	head, rest := tail[:q+1], tail[q+1:]
	frag := ""
	if f := strings.Index(rest, "#"); f >= 0 {
		frag, rest = rest[f:], rest[:f]
	}
	parts := strings.Split(rest, "&")
	for i, p := range parts {
		eq := strings.Index(p, "=")
		if eq <= 0 {
			continue
		}
		if isSensitiveKey(p[:eq]) {
			parts[i] = p[:eq+1] + Mask
		}
	}
	return head + strings.Join(parts, "&") + frag
}

func isSensitiveKey(k string) bool {
	lower := strings.ToLower(strings.TrimSpace(k))
	if sensitiveQueryKeys[lower] {
		return true
	}
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// scrubArgs removes credential-looking flag values and credential URLs from a
// process argument list.
func scrubArgs(args string) string {
	if args == "" {
		return args
	}
	fields := strings.Fields(args)
	for i := 0; i < len(fields); i++ {
		fields[i] = scrubCredentialsText(fields[i])
		tok := fields[i]
		if !strings.HasPrefix(tok, "-") {
			continue
		}
		if eq := strings.Index(tok, "="); eq > 0 {
			if isSensitiveFlag(tok[:eq]) {
				fields[i] = tok[:eq+1] + Mask
			}
			continue
		}
		if !isSensitiveFlag(tok) {
			continue
		}
		if i+1 < len(fields) && !strings.HasPrefix(fields[i+1], "-") {
			fields[i+1] = Mask
			i++
		}
	}
	return strings.Join(fields, " ")
}

func isSensitiveFlag(tok string) bool {
	name := strings.ToLower(strings.TrimLeft(tok, "-"))
	if name == "" {
		return false
	}
	return sensitiveFlags[name]
}

// ------------------------------------------------------------------ layer 2

func (r *Redactor) shareText(s string) string {
	if s == "" {
		return s
	}
	s = dashedMacRe.ReplaceAllString(s, RedactedMAC)
	s = homeRe.ReplaceAllString(s, "~")
	for _, u := range r.users {
		if systemAccounts[strings.ToLower(u)] {
			continue
		}
		s = replaceWord(s, u, RedactedUser)
	}
	for _, d := range r.domains {
		if ph, ok := r.domMap[d]; ok {
			s = replaceAllFold(s, d, ph)
		}
	}
	return r.replaceIPs(s)
}

func isMACLiteral(s string) bool {
	return colonMacRe.MatchString(s) || ciscoMacRe.MatchString(s)
}

// replaceIPs rewrites every address-like span in the text: hardware addresses
// become <redacted-mac> and IP literals become their per-report token.
func (r *Redactor) replaceIPs(s string) string {
	if s == "" {
		return s
	}
	return ipSpanRe.ReplaceAllStringFunc(s, r.mapSpan)
}

func (r *Redactor) mapSpan(span string) string {
	if isMACLiteral(span) {
		return RedactedMAC
	}
	if ip, suffix := splitSpan(span); ip != nil {
		if ph, ok := r.ipMap[ip.String()]; ok {
			return ph + suffix
		}
		return span
	}
	// A hardware address or an IP literal glued to a prefix that happens to be
	// hex ("MAC:aa:bb:cc:dd:ee:ff"): peel leading colon groups until
	// something parses.
	rest := span
	for {
		i := strings.IndexByte(rest, ':')
		if i < 0 {
			return span
		}
		rest = rest[i+1:]
		if isMACLiteral(rest) {
			return span[:len(span)-len(rest)] + RedactedMAC
		}
		if ip, suffix := splitSpan(rest); ip != nil {
			if ph, ok := r.ipMap[ip.String()]; ok {
				return span[:len(span)-len(rest)] + ph + suffix
			}
			return span
		}
	}
}

// splitSpan extracts the IP literal out of a candidate span, returning the
// trailing text (":port", trailing dots) that must be preserved.
func splitSpan(span string) (net.IP, string) {
	if ip := net.ParseIP(span); ip != nil {
		return ip, ""
	}
	if t := strings.TrimRight(span, "."); t != span {
		if ip := net.ParseIP(t); ip != nil {
			return ip, span[len(t):]
		}
	}
	if i := strings.LastIndex(span, ":"); i > 0 {
		host, port := span[:i], span[i+1:]
		if isDigits(port) {
			if ip := net.ParseIP(host); ip != nil {
				return ip, ":" + port
			}
		}
	}
	return nil, ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// bucket is the pseudo-anonymisation class of an address.
type bucket int

const (
	bucketKeep bucket = iota
	bucketLAN
	bucketCGNAT
	bucketPub
)

func classifyIP(ip net.IP) bucket {
	if ip == nil {
		return bucketKeep
	}
	if ip.IsLoopback() || ip.IsUnspecified() {
		return bucketKeep
	}
	if publicResolvers[ip.String()] {
		return bucketKeep
	}
	if isPreserved(ip) {
		return bucketKeep
	}
	for _, n := range cgnatNets {
		if n.Contains(ip) {
			return bucketCGNAT
		}
	}
	for _, n := range lanNets {
		if n.Contains(ip) {
			return bucketLAN
		}
	}
	return bucketPub
}

// isPreserved reports whether the address is local synthetic evidence (a
// fake-IP) and therefore carries no privacy risk.
func isPreserved(ip net.IP) bool {
	for _, n := range keepNets {
		if n.Contains(ip) {
			return true
		}
	}
	return netparse.Classify(ip).IsFakeIP()
}

// assignIPs walks the given texts, classifies every address and assigns stable
// per-bucket numbers. Sorting keeps the numbering deterministic for a given
// report, independent of traversal order; addresses that already have a token
// keep it, so Prepare and Apply can be combined freely.
func (r *Redactor) assignIPs(texts []string) {
	found := map[string]bucket{}
	for _, t := range texts {
		for _, span := range ipSpanRe.FindAllString(t, -1) {
			ip, _ := splitSpan(span)
			if ip == nil {
				continue
			}
			key := ip.String()
			if _, ok := found[key]; ok {
				continue
			}
			found[key] = classifyIP(ip)
		}
	}
	groups := map[bucket][]string{}
	for key, b := range found {
		if b == bucketKeep {
			continue
		}
		groups[b] = append(groups[b], key)
	}
	for b, prefix := range map[bucket]string{
		bucketLAN:   lanPrefix,
		bucketCGNAT: cgnatPrefix,
		bucketPub:   pubPrefix,
	} {
		list := groups[b]
		sort.Strings(list)
		for _, key := range list {
			if _, ok := r.ipMap[key]; ok {
				continue
			}
			r.count[b]++
			r.ipMap[key] = prefix + strconv.Itoa(r.count[b]) + ">"
		}
	}
}

// -------------------------------------------------------------- identities

func (r *Redactor) collectUsers(rep *model.Report) {
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || r.userSet[u] {
			return
		}
		r.userSet[u] = true
		r.users = append(r.users, u)
	}
	for _, a := range rep.Agents {
		add(a.User)
	}
	for _, l := range rep.Listeners {
		add(l.User)
	}
	if rep.Process != nil {
		for _, s := range rep.Process.Sockets {
			add(s.User)
		}
	}
	sort.Strings(r.users)
}

func redactUserField(u string) string {
	if strings.TrimSpace(u) == "" {
		return u
	}
	return RedactedUser
}

// ------------------------------------------------------------------ domains

func (r *Redactor) collectDomains(rep *model.Report) {
	seen := map[string]bool{}
	add := func(raw string, wildcard bool) {
		d := normaliseDomain(raw)
		if d == "" || seen[d] {
			return
		}
		if !isInternalDomain(d, wildcard, rep) {
			return
		}
		seen[d] = true
		r.domains = append(r.domains, d)
	}
	for _, entry := range strings.Split(rep.Env.NoProxy, ",") {
		trimmed := strings.TrimSpace(entry)
		add(trimmed, strings.HasPrefix(trimmed, "*.") || strings.HasPrefix(trimmed, "."))
	}
	if rep.DNSConfig != nil {
		for _, res := range rep.DNSConfig.Resolvers {
			trimmed := strings.TrimSpace(res.Domain)
			add(trimmed, strings.HasPrefix(trimmed, "*.") || strings.HasPrefix(trimmed, "."))
		}
	}
	sort.Strings(r.domains)
}

func (r *Redactor) assignDomainNumbers() {
	for i, d := range r.domains {
		r.domMap[d] = domainPrefix + strconv.Itoa(i+1) + ">"
	}
}

// normaliseDomain strips wildcard prefixes, ports and trailing dots and
// lower-cases the result.
func normaliseDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, "*")
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if i := strings.LastIndex(d, ":"); i > 0 && isDigits(d[i+1:]) {
		d = d[:i]
	}
	return d
}

// isInternalDomain decides whether a NO_PROXY / split-DNS entry names a private
// intranet suffix. The target domain itself and bare public suffixes are never
// treated as private.
func isInternalDomain(d string, wildcard bool, rep *model.Report) bool {
	if d == "" || d == "*" || d == "localhost" {
		return false
	}
	if net.ParseIP(d) != nil {
		return false
	}
	if _, _, err := net.ParseCIDR(d); err == nil {
		return false
	}
	if publicSuffixes[d] {
		return false
	}
	if internalTLDs[d] {
		return true
	}
	if len(strings.Split(d, ".")) == 1 {
		// A single label is either a public suffix or a bare host name.
		return false
	}
	for _, target := range []string{rep.Target.Host, rep.DNS.Host} {
		t := strings.ToLower(strings.TrimSpace(target))
		if t == "" {
			continue
		}
		if d == t || strings.HasSuffix(d, "."+t) || strings.HasSuffix(t, "."+d) {
			return false
		}
	}
	for _, suffix := range internalSuffixes {
		if strings.HasSuffix(d, suffix) {
			return true
		}
	}
	labels := strings.Split(d, ".")
	for _, l := range labels {
		if corpLabels[l] {
			return true
		}
	}
	// "*.corp.example.com" / ".internal.acme.com" style entries: a wildcard
	// with three or more labels is an intranet name, not a public host.
	return wildcard && len(labels) >= 3
}

func (r *Redactor) redactDomainList(list string) string {
	if list == "" {
		return list
	}
	parts := strings.Split(list, ",")
	for i, p := range parts {
		parts[i] = r.redactDomainEntry(p)
	}
	return strings.Join(parts, ",")
}

func (r *Redactor) redactDomainEntry(entry string) string {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return entry
	}
	prefix := ""
	body := trimmed
	switch {
	case strings.HasPrefix(body, "*."):
		prefix, body = "*.", body[2:]
	case strings.HasPrefix(body, "."):
		prefix, body = ".", body[1:]
	}
	port := ""
	if i := strings.LastIndex(body, ":"); i > 0 && isDigits(body[i+1:]) {
		port, body = body[i:], body[:i]
	}
	key := normaliseDomain(body)
	if ph, ok := r.domMap[key]; ok {
		return prefix + ph + port
	}
	return entry
}

// ------------------------------------------------------------------ helpers

func basenameOfArgs(args string) string {
	fields := strings.Fields(args)
	if len(fields) == 0 {
		return ""
	}
	first := strings.ReplaceAll(fields[0], "\\", "/")
	base := path.Base(first)
	if base == "." || base == "/" || base == ".." {
		return first
	}
	return base
}

// replaceWord replaces whole-word occurrences of word with repl.
func replaceWord(s, word, repl string) string {
	if word == "" || !strings.Contains(s, word) {
		return s
	}
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(s[i:], word)
		if j < 0 {
			b.WriteString(s[i:])
			return b.String()
		}
		j += i
		if !wordBoundary(s, j, len(word)) {
			b.WriteString(s[i : j+len(word)])
			i = j + len(word)
			continue
		}
		b.WriteString(s[i:j])
		b.WriteString(repl)
		i = j + len(word)
	}
}

func wordBoundary(s string, start, n int) bool {
	if start > 0 && isWordByte(s[start-1]) {
		return false
	}
	if start+n < len(s) && isWordByte(s[start+n]) {
		return false
	}
	return true
}

func isWordByte(c byte) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	case c == '_' || c == '-' || c == '.':
		return true
	}
	return false
}

// replaceAllFold replaces every case-insensitive occurrence of sub.
func replaceAllFold(s, sub, repl string) string {
	if sub == "" || !strings.Contains(strings.ToLower(s), strings.ToLower(sub)) {
		return s
	}
	re := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(sub))
	return re.ReplaceAllString(s, repl)
}

// ----------------------------------------------------------- reflect walks

var timeType = reflect.TypeOf(time.Time{})

// walkStrings applies fn to every string reachable from v, in place.
func walkStrings(v reflect.Value, fn func(string) string) {
	switch v.Kind() {
	case reflect.String:
		if !v.CanSet() {
			return
		}
		if s := v.String(); s != "" {
			if out := fn(s); out != s {
				v.SetString(out)
			}
		}
	case reflect.Ptr:
		if !v.IsNil() {
			walkStrings(v.Elem(), fn)
		}
	case reflect.Struct:
		if v.Type() == timeType {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).PkgPath != "" {
				continue // unexported
			}
			f := v.Field(i)
			if !f.CanSet() {
				continue
			}
			walkStrings(f, fn)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walkStrings(v.Index(i), fn)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		type kv struct{ k, v reflect.Value }
		var items []kv
		iter := v.MapRange()
		for iter.Next() {
			items = append(items, kv{iter.Key(), iter.Value()})
		}
		for _, it := range items {
			nv := reflect.New(it.v.Type()).Elem()
			nv.Set(it.v)
			walkStrings(nv, fn)
			v.SetMapIndex(it.k, nv)
		}
	}
}

// collectStrings appends every string reachable from v to out.
func collectStrings(v reflect.Value, out *[]string) {
	switch v.Kind() {
	case reflect.String:
		if s := v.String(); s != "" {
			*out = append(*out, s)
		}
	case reflect.Ptr:
		if !v.IsNil() {
			collectStrings(v.Elem(), out)
		}
	case reflect.Struct:
		if v.Type() == timeType {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).PkgPath != "" {
				continue // unexported
			}
			collectStrings(v.Field(i), out)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			collectStrings(v.Index(i), out)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		iter := v.MapRange()
		for iter.Next() {
			collectStrings(iter.Value(), out)
		}
	}
}
