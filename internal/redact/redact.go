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
// usernames, home directories, MAC addresses and host names. Every string of the
// report is treated as sensitive except the enum-like fields in machineFields,
// so a newly added field is redacted by default.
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
	// RedactedHost replaces the name of the local machine or a proxy hop.
	RedactedHost = "<redacted-host>"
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
	colonMacRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}$`)
	ciscoMacRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$`)

	// ifaceMacRe matches a Linux interface name derived from its MAC address.
	ifaceMacRe = regexp.MustCompile(`\b(en|wl)x[0-9a-f]{12}\b`)

	// homeRe matches a macOS / Linux home directory prefix.
	homeRe = regexp.MustCompile("/(?:Users|home)/[^/\\s\"'<>:;,\\x60]+")

	// ipv4Re finds an IPv4 literal glued to other address characters, such as
	// the netstat "address.port" spelling.
	ipv4Re = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)

	// tokenRe matches the placeholders written by this package.
	tokenRe = regexp.MustCompile(`<[a-z]+-[a-z]+(?:#\d+)?>`)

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

	hosts      hostNames
	localHosts map[string]bool
	homes      []string
	folded     map[string]*regexp.Regexp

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
		hosts: hostNames{
			zones:  map[string]bool{},
			single: map[string]bool{},
			tokens: map[string]string{},
		},
		localHosts: map[string]bool{},
		folded:     map[string]*regexp.Regexp{},
		ipMap:      map[string]string{},
		count:      map[bucket]int{},
	}
}

// genericHosts are machine names that identify nobody and would mangle prose.
var genericHosts = set("localhost localhost.localdomain mac macbook ubuntu debian fedora linux server desktop host proxy")

// AddHost registers the name of the local machine.
func (r *Redactor) AddHost(name string) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	short, _, _ := strings.Cut(name, ".")
	for _, n := range []string{name, short} {
		if len(n) > 1 && !genericHosts[n] && !proseWords[n] && !isDigits(n) {
			r.localHosts[n] = true
		}
	}
}

// AddUser registers the account running the tool ("DOMAIN\\name" is split).
func (r *Redactor) AddUser(name string) {
	for _, u := range strings.FieldsFunc(name, func(c rune) bool { return c == '\\' || c == '@' }) {
		if u = strings.TrimSpace(u); u != "" && !r.userSet[u] {
			r.userSet[u] = true
			r.users = append(r.users, u)
			sort.Strings(r.users)
		}
	}
}

// AddHome registers a home directory outside /Users and /home.
func (r *Redactor) AddHome(dir string) {
	if dir = strings.TrimRight(dir, "/"); strings.Count(dir, "/") > 1 {
		r.homes = append(r.homes, dir)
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
func (r *Redactor) Prepare() {
	r.collectHosts(nil, r.extra)
	r.assignIPs(r.extra)
}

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
	var texts []string
	collectStrings(root, &texts)
	texts = append(texts, r.extra...)
	r.collectHosts(rep, texts)
	r.assignIPs(texts)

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
	r.redactHostFields(rep)
	walkStrings(root, r.shareText)
}

// ApplyValue redacts a structure that is rendered next to the report. Register
// it with AddValue before Apply so that both share one numbering.
func (r *Redactor) ApplyValue(ptr any) { walkStrings(reflect.ValueOf(ptr), r.Text) }

// AddValue registers every string of a structure, like AddText.
func (r *Redactor) AddValue(ptr any) { collectStrings(reflect.ValueOf(ptr), &r.extra) }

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
	r.Prepare()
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
	s = ifaceMacRe.ReplaceAllString(s, "${1}x"+RedactedMAC)
	for _, h := range r.homes {
		s = strings.ReplaceAll(s, h, "~")
	}
	s = homeRe.ReplaceAllString(s, "~")
	s = r.replaceHosts(s)
	for _, u := range r.users {
		if l := strings.ToLower(u); !systemAccounts[l] && !proseWords[l] {
			s = r.replaceFold(s, u, RedactedUser, false)
		}
	}
	return outsideTokens(s, r.replaceIPs)
}

// outsideTokens applies fn to the parts of s that are not already placeholders,
// so that one pass can never rewrite the output of another.
func outsideTokens(s string, fn func(string) string) string {
	var b strings.Builder
	pos := 0
	for _, m := range tokenRe.FindAllStringIndex(s, -1) {
		b.WriteString(fn(s[pos:m[0]]))
		b.WriteString(s[m[0]:m[1]])
		pos = m[1]
	}
	b.WriteString(fn(s[pos:]))
	return b.String()
}

// replaceFold replaces whole-word occurrences of word, ignoring case. An
// underscore ends a word except in upper-case text, which keeps diagnosis codes
// such as ENV_PROXY_NONE intact; hyphenIsWord also keeps "x-word" together.
func (r *Redactor) replaceFold(s, word, repl string, hyphenIsWord bool) string {
	re := r.folded[word]
	if re == nil {
		re = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(word))
		r.folded[word] = re
	}
	return outsideTokens(s, func(t string) string {
		var b strings.Builder
		pos := 0
		for _, m := range re.FindAllStringIndex(t, -1) {
			upper := t[m[0]:m[1]] == strings.ToUpper(t[m[0]:m[1]])
			joins := func(i int) bool {
				if i < 0 || i >= len(t) {
					return false
				}
				c := t[i]
				return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c == '_' && upper || c == '-' && hyphenIsWord
			}
			if joins(m[0]-1) || joins(m[1]) {
				continue
			}
			b.WriteString(t[pos:m[0]])
			b.WriteString(repl)
			pos = m[1]
		}
		b.WriteString(t[pos:])
		return b.String()
	})
}

// replaceIPs rewrites every address-like span in the text: hardware addresses
// become <redacted-mac> and IP literals become their per-report token.
func (r *Redactor) replaceIPs(s string) string {
	return ipSpanRe.ReplaceAllStringFunc(s, func(span string) string {
		return rewriteSpan(span, func(ip net.IP, text string) string {
			if ip == nil {
				return RedactedMAC
			}
			if classifyIP(ip) == bucketKeep {
				return text
			}
			if _, ok := r.ipMap[ip.String()]; !ok {
				r.assignIPs([]string{ip.String()})
			}
			return r.ipMap[ip.String()]
		})
	})
}

func isMACLiteral(s string) bool {
	return colonMacRe.MatchString(s) || ciscoMacRe.MatchString(s)
}

// rewriteSpan finds the addresses inside a span of address characters and
// replaces each with fn(ip, text); ip is nil for a hardware address. The span may
// carry a prefix ("udp:"), a port and punctuation ("10.0.0.1:443: refused").
func rewriteSpan(span string, fn func(ip net.IP, text string) string) string {
	if ip := net.ParseIP(span); ip != nil {
		return fn(ip, span)
	}
	// Hardware addresses next: "ac:00:11:22:33:44:55" must not be read as an
	// address with a port.
	body := strings.TrimRight(span, ":.")
	for start := 0; ; {
		if mac := body[start:]; isMACLiteral(mac) {
			return span[:start] + fn(nil, mac) + span[len(body):]
		}
		i := strings.IndexByte(body[start:], ':')
		if i < 0 {
			break
		}
		start += i + 1
	}
	for start := 0; ; {
		rest := span[start:]
		trimmed := strings.TrimRight(rest, ":.")
		candidates := []string{rest, strings.TrimSuffix(rest, ":"), trimmed}
		if i := strings.LastIndexByte(trimmed, ':'); i > 0 && isDigits(trimmed[i+1:]) {
			candidates = append(candidates, trimmed[:i])
		}
		for _, c := range candidates {
			if ip := net.ParseIP(c); ip != nil {
				return span[:start] + fn(ip, c) + rest[len(c):]
			}
		}
		i := strings.IndexByte(rest, ':')
		if i < 0 {
			break
		}
		start += i + 1
	}
	return ipv4Re.ReplaceAllStringFunc(span, func(m string) string {
		if ip := net.ParseIP(m); ip != nil {
			return fn(ip, m)
		}
		return m
	})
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
	if publicResolvers[ip.String()] || ip.Equal(cgnatNets[0].IP) {
		// 100.64.0.0 itself only ever names the RFC 6598 block.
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
			rewriteSpan(span, func(ip net.IP, text string) string {
				if ip != nil {
					found[ip.String()] = classifyIP(ip)
				}
				return text
			})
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
		if u = strings.TrimSpace(u); u != RedactedUser {
			r.AddUser(u)
		}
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
}

func redactUserField(u string) string {
	if strings.TrimSpace(u) == "" {
		return u
	}
	return RedactedUser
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

// ----------------------------------------------------------- reflect walks

// machineFields are enum-like fields that consumers match on. They only ever hold
// constants of this program, never data from the machine or the network.
var machineFields = set(`Report.Tool Report.Version Report.Platform Report.Mode Report.Lang
	Finding.Severity Finding.Code Finding.Layer Target.Scheme EnvProxy.SetKeys Agent.Kind Interface.Kind
	Socket.Proto Socket.Family Socket.State Listener.Proto DNSSource.Kind TCPResult.Mode TCPResult.ProxyKind
	TLSResult.Version TLSResult.CipherSuite TLSResult.ALPN HTTPResult.Label HTTPResult.Mode HTTPResult.Proto
	Attribution.Kind Attribution.Confidence Attribution.Evidence TCPResult.RTTScope
	KernelTrace.Status KernelTrace.ReasonCode KernelTrace.Features KernelFlow.Scope KernelFlow.Mode
	KernelFlow.Outcome KernelFlow.Reset KernelDrop.Direction`)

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
			if machineFields[v.Type().Name()+"."+v.Type().Field(i).Name] {
				continue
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
			if machineFields[v.Type().Name()+"."+v.Type().Field(i).Name] {
				continue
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
