package redact

import (
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Triple-Z/netpath-doctor/internal/model"
)

// Host name handling is fail-closed: in share mode every host name is private
// unless it is the public target the user asked about, a well-known public
// service, or a standard mDNS zone. A split-DNS or NO_PROXY entry cannot be told
// apart from a public domain by its spelling, so guessing "public" would leak.

func set(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

var (
	// internalTLDs only ever exist inside a private network.
	internalTLDs = set("internal local lan home corp intranet private localdomain test invalid")

	// corpLabels mark a name as internal even under a public domain
	// (git.corp.example.com).
	corpLabels = set("corp internal intranet lan vpn private corpnet local")

	// mdnsZones are the resolver entries every macOS host has (RFC 6762).
	mdnsZones = set("local 254.169.in-addr.arpa 8.e.f.ip6.arpa 9.e.f.ip6.arpa a.e.f.ip6.arpa b.e.f.ip6.arpa")

	// publicServices are readable evidence that identifies nobody.
	publicServices = set(`github.com githubusercontent.com anthropic.com claude.ai openai.com
		chatgpt.com google.com googleapis.com npmjs.org npmjs.com pypi.org golang.org docker.io docker.com
		cloudflare.com cloudflare-dns.com dns.google quad9.net one.one.one.one alidns.com doh.pub
		digicert.com sectigo.com letsencrypt.org godaddy.com`)

	// publicSuffixes are not a domain of anybody on their own.
	publicSuffixes = set("co.uk com.cn com.au co.jp com.hk com.tw com.br co.in com.sg net.cn org.cn")

	// domainTLDs decide whether a dotted word in free text is a host name. Names
	// from structured fields (split DNS, NO_PROXY, proxies) do not depend on it.
	domainTLDs = set(`com net org edu gov mil int info biz name pro aero coop museum jobs mobi travel tel cat asia
		dev app ai cloud tech xyz top site online store shop club vip work live life world today news blog wiki
		page link click space website host press fun icu cyou bond one group team studio design agency digital
		network systems solutions services software email chat games media video zone center company ltd inc llc
		global international run tools codes computer technology expert support academy school university
		finance bank money capital fund insurance health care clinic hospital law legal consulting partners
		google apple amazon microsoft arpa example ventures engineering build science lab foundation family
		ac ad ae af ag al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz
		ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm
		fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it
		je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn
		mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps
		pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj
		tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw`)

	// fileLikeTLDs are also file extensions, so in free text they need a URL,
	// mail, wildcard or port next to them to count as a host name.
	fileLikeTLDs = set("app sh py rs md pl so ps cc in")

	// proseWords are single-label names that are not replaced in free text:
	// they are ordinary words there. Structured fields still replace them.
	proseWords = set(`local localhost proxy gateway router server host lan home corp internal intranet private
		localdomain test invalid vpn dns http https tcp udp direct system network clash mihomo surge tailscale`)

	hostNameRe   = regexp.MustCompile(`[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)+`)
	urlHostRe    = regexp.MustCompile(`://(?:[^/@\s"'<>]*@)?([A-Za-z0-9_-]+)`)
	fieldHostRe  = regexp.MustCompile(`^[\p{L}\p{N}_][\p{L}\p{N}_.-]*$`)
	mailLocalRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+$`)
	exceptionRe  = regexp.MustCompile(`(?m)^\s*\d+ : (\S+)\s*$`)
	subjectCNRe  = regexp.MustCompile(`\bCN=([A-Za-z0-9_-]+)(,|$)`)
	validForRe   = regexp.MustCompile(`certificate is valid for (.+?), not `)
	viaHostRe    = regexp.MustCompile(`((?:^|,)\s*(?:[A-Za-z]+/)?[0-9.]+\s+)([A-Za-z0-9_-]+)`)
	cacheHostRe  = regexp.MustCompile(`(\bfrom )([A-Za-z0-9_-]+)`)
	publicBrands = set("varnish google cloudfront fastly akamai vegur cloudflare")
)

// hostNames is the per-report host name state of a Redactor.
type hostNames struct {
	target string            // the public target, or "" when it is private
	zones  map[string]bool   // private names from structured fields
	single map[string]bool   // private single-label (or non-ASCII) names
	tokens map[string]string // name -> placeholder
}

func lastLabel(name string) string { return name[strings.LastIndexByte(name, '.')+1:] }

func under(name, zone string) bool {
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func isInternalName(name string) bool {
	if internalTLDs[lastLabel(name)] || under(name, "ts.net") || under(name, "home.arpa") {
		return true
	}
	labels := strings.Split(name, ".")
	for i := 0; i < len(labels)-2; i++ {
		if corpLabels[labels[i]] {
			return true
		}
	}
	return false
}

func isPublicService(name string) bool {
	for i := 0; i >= 0 && i < len(name); {
		if publicServices[name[i:]] {
			return true
		}
		j := strings.IndexByte(name[i:], '.')
		if j < 0 {
			return false
		}
		i += j + 1
	}
	return false
}

// keep reports whether a host name may stay readable.
func (h *hostNames) keep(name string) bool {
	if name == "" || under(name, "localhost") || mdnsZones[name] || publicSuffixes[name] || net.ParseIP(name) != nil {
		return true
	}
	if isInternalName(name) {
		return false
	}
	if isPublicService(name) {
		return true
	}
	return h.target != "" && strings.Contains(name, ".") && (under(h.target, name) || name == "www."+h.target)
}

// private reports whether a dotted name found in free text must be replaced.
// inHostContext is true when its surroundings prove that it is a host name.
func (h *hostNames) private(name string, inHostContext bool) bool {
	if h.keep(name) {
		return false
	}
	for i := 0; ; {
		if h.zones[name[i:]] {
			return true
		}
		j := strings.IndexByte(name[i:], '.')
		if j < 0 {
			break
		}
		i += j + 1
	}
	last := lastLabel(name)
	switch {
	case h.single[last], isInternalName(name):
		return true
	case fileLikeTLDs[last]:
		return inHostContext
	case domainTLDs[last]:
		return true
	}
	// "vpn.example.com.conf": a host name used as a file name.
	labels := strings.Split(name, ".")
	if n := len(labels); n >= 3 {
		switch labels[n-2] {
		case "com", "net", "org", "cn", "local":
			return !isDigits(last)
		}
	}
	return false
}

// splitHostEntry splits "*.name:port" into its prefix, bare name and port.
func splitHostEntry(entry string) (prefix, name, port string) {
	name = strings.TrimSpace(entry)
	for _, p := range []string{"*.", "*", "."} {
		if strings.HasPrefix(name, p) {
			prefix, name = p, name[len(p):]
			break
		}
	}
	if i := strings.LastIndexByte(name, ':'); i > 0 && isDigits(name[i+1:]) {
		name, port = name[:i], name[i:]
	}
	return prefix, strings.TrimSuffix(name, "."), port
}

// urlHost reduces a URL to its "host:port"; other values are returned as is.
func urlHost(s string) string {
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return s
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	return rest[strings.LastIndexByte(rest, '@')+1:]
}

// addField registers a value that is known to be a host name.
func (h *hostNames) addField(entry string) {
	_, name, _ := splitHostEntry(entry)
	name = strings.ToLower(name)
	if !fieldHostRe.MatchString(name) || h.keep(name) || isDigits(strings.ReplaceAll(name, ".", "")) {
		return
	}
	if strings.Contains(name, ".") && isASCII(name) {
		h.zones[name] = true
	} else {
		h.single[name] = true
	}
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// field replaces a whole-value host name, including ordinary words such as
// "corp" that free text leaves alone.
func (h *hostNames) field(entry string) string {
	prefix, name, port := splitHostEntry(entry)
	if h.single[strings.ToLower(name)] {
		return prefix + h.token(name) + port
	}
	return entry
}

func (h *hostNames) token(name string) string {
	name = strings.ToLower(name)
	if _, ok := h.tokens[name]; !ok {
		h.tokens[name] = domainPrefix + strconv.Itoa(len(h.tokens)+1) + ">"
	}
	return h.tokens[name]
}

// collectHosts learns the private names of a report from its structured fields
// and numbers every private name, sorted so that the result is deterministic.
func (r *Redactor) collectHosts(rep *model.Report, texts []string) {
	h := &r.hosts
	var fields []string
	if rep != nil {
		if rep.DNSConfig != nil {
			for _, res := range rep.DNSConfig.Resolvers {
				fields = append(fields, res.Domain)
			}
		}
		for _, d := range fields {
			h.addField(d)
		}
		h.setTarget(rep.Target.Host)

		fields = append(strings.Split(rep.Env.NoProxy, ","), rep.Env.HTTPProxy, rep.Env.HTTPSProxy, rep.Env.AllProxy)
		if sp := rep.SysProxy; sp != nil {
			fields = append(fields, sp.HTTPAddr, sp.HTTPSAddr, sp.SOCKSAddr, sp.PACURL)
			for _, m := range exceptionRe.FindAllStringSubmatch(sp.Raw, -1) {
				fields = append(fields, m[1])
			}
		}
		for _, tls := range []*model.TLSResult{&rep.Probes.TLS, rep.Probes.TLSViaProxy} {
			if tls == nil {
				continue
			}
			if m := subjectCNRe.FindStringSubmatch(tls.LeafSubject); m != nil {
				fields = append(fields, m[1])
			}
			for _, s := range []string{tls.VerifyErr, tls.Err} {
				if m := validForRe.FindStringSubmatch(s); m != nil {
					fields = append(fields, strings.Split(m[1], ",")...)
				}
			}
		}
		for _, src := range rep.DNS.Sources {
			if name, ok := strings.CutPrefix(src.Name, "doh:"); ok && !publicBrands[name] {
				fields = append(fields, name)
			}
		}
		for _, f := range fields {
			h.addField(urlHost(f))
		}
	}

	names := map[string]bool{}
	for n := range h.single {
		names[n] = true
	}
	for n := range h.zones {
		names[n] = true
	}
	for _, t := range texts {
		h.rewrite(t, func(name string) string { names[strings.ToLower(name)] = true; return "" })
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	for _, n := range sorted {
		h.token(n)
	}
}

// setTarget decides whether the target is public. A bare name, an internal name
// or a name served by split DNS is private even though the user typed it.
func (h *hostNames) setTarget(host string) {
	t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if t == "" || net.ParseIP(t) != nil {
		return
	}
	private := !strings.Contains(t, ".") || isInternalName(t)
	for z := range h.zones {
		private = private || under(t, z)
	}
	if private && !isPublicService(t) || isInternalName(t) {
		h.addField(t)
		return
	}
	h.target = t
}

// rewrite replaces every private host name of s with fn(name).
func (h *hostNames) rewrite(s string, fn func(string) string) string {
	var b strings.Builder
	pos := 0
	for _, m := range hostNameRe.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		name := s[start:end]
		if isDigits(strings.ReplaceAll(name, ".", "")) {
			continue
		}
		before, after := s[:start], s[end:]
		mail := strings.HasSuffix(before, "@")
		ctx := mail || strings.HasSuffix(before, "://") || strings.HasSuffix(before, "*.") ||
			(len(after) > 1 && after[0] == ':' && isDigits(after[1:2]))
		private := h.private(strings.ToLower(name), ctx)
		if mail {
			// The mailbox name is an identity even at a public provider.
			local := mailLocalRe.FindString(before[pos : start-1])
			if local != "" && local != "git" && !systemAccounts[strings.ToLower(local)] {
				b.WriteString(s[pos : start-1-len(local)])
				b.WriteString(RedactedUser)
				pos = start - 1
			}
		}
		if !private {
			continue
		}
		b.WriteString(s[pos:start])
		b.WriteString(fn(name))
		pos = end
	}
	b.WriteString(s[pos:])
	s = b.String()

	// Single-label hosts: anything in a URL, and known names in free text.
	b.Reset()
	pos = 0
	for _, m := range urlHostRe.FindAllStringSubmatchIndex(s, -1) {
		name, next := s[m[2]:m[3]], s[m[3]:]
		if h.keep(strings.ToLower(name)) || isDigits(name) || (next != "" && next[0] == '.') {
			continue
		}
		b.WriteString(s[pos:m[2]])
		b.WriteString(fn(name))
		pos = m[3]
	}
	b.WriteString(s[pos:])
	return b.String()
}

func (r *Redactor) replaceHosts(s string) string {
	s = outsideTokens(s, func(t string) string { return r.hosts.rewrite(t, r.hosts.token) })
	for _, name := range sortedByLength(r.hosts.single) {
		if !proseWords[name] {
			s = r.replaceFold(s, name, r.hosts.token(name), true)
		}
	}
	for _, name := range sortedByLength(r.localHosts) {
		s = r.replaceFold(s, name, RedactedHost, false)
	}
	return s
}

// redactHostFields rewrites the fields whose whole value is a host name, where
// surrounding text gives no hint.
func (r *Redactor) redactHostFields(rep *model.Report) {
	h := &r.hosts
	parts := strings.Split(rep.Env.NoProxy, ",")
	for i := range parts {
		parts[i] = h.field(parts[i])
	}
	rep.Env.NoProxy = strings.Join(parts, ",")
	for _, p := range []*string{&rep.Target.Raw, &rep.Target.Host, &rep.DNS.Host} {
		*p = h.field(*p)
	}
	if rep.DNSConfig != nil {
		for i := range rep.DNSConfig.Resolvers {
			d := &rep.DNSConfig.Resolvers[i].Domain
			*d = h.field(*d)
		}
	}
	if sp := rep.SysProxy; sp != nil {
		for _, p := range []*string{&sp.HTTPAddr, &sp.HTTPSAddr, &sp.SOCKSAddr} {
			*p = h.field(*p)
		}
		sp.Raw = exceptionRe.ReplaceAllStringFunc(sp.Raw, func(line string) string {
			i := strings.Index(line, " : ") + 3
			return line[:i] + h.field(line[i:])
		})
	}
	for i := range rep.Probes.HTTP {
		hdr := rep.Probes.HTTP[i].Headers
		for k, re := range map[string]*regexp.Regexp{"Via": viaHostRe, "X-Cache": cacheHostRe} {
			if v, ok := hdr[k]; ok {
				hdr[k] = re.ReplaceAllStringFunc(v, func(m string) string {
					sub := re.FindStringSubmatch(m)
					if publicBrands[strings.ToLower(sub[2])] {
						return m
					}
					return sub[1] + RedactedHost
				})
			}
		}
	}
}

// sortedByLength returns the names longest first, so that a name is replaced
// before a shorter name it contains.
func sortedByLength(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}
