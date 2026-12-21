package probe

import (
	"encoding/binary"
	"net"
	"testing"
)

// buildResponse encodes a minimal DNS response for the given question and
// answers, using the same wire format the real servers use.
func buildResponse(t *testing.T, id uint16, rcode int, name string, answers []Answer) []byte {
	t.Helper()
	q, err := BuildQuery(name, TypeA, id)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	// Turn the query into a response: QR=1, RA=1, keep RD.
	flags := binary.BigEndian.Uint16(q[2:4])
	flags |= 0x8000 | 0x0080
	flags = (flags &^ 0x000f) | uint16(rcode)
	binary.BigEndian.PutUint16(q[2:4], flags)
	binary.BigEndian.PutUint16(q[6:8], uint16(len(answers)))

	body := append([]byte(nil), q...)
	for _, a := range answers {
		body = append(body, encodeName(a.Name)...)
		body = binary.BigEndian.AppendUint16(body, a.Type)
		body = binary.BigEndian.AppendUint16(body, a.Class)
		body = binary.BigEndian.AppendUint32(body, a.TTL)
		switch a.Type {
		case TypeA:
			ip4 := a.IP.To4()
			if ip4 == nil {
				t.Fatalf("answer %v is not IPv4", a.IP)
			}
			body = binary.BigEndian.AppendUint16(body, 4)
			body = append(body, ip4...)
		case TypeAAAA:
			body = binary.BigEndian.AppendUint16(body, 16)
			body = append(body, a.IP.To16()...)
		case TypeCNAME:
			enc := encodeName(a.CNAME)
			body = binary.BigEndian.AppendUint16(body, uint16(len(enc)))
			body = append(body, enc...)
		default:
			t.Fatalf("unsupported answer type %d", a.Type)
		}
	}
	return body
}

func encodeName(name string) []byte {
	var out []byte
	for _, label := range splitLabels(name) {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

func splitLabels(name string) []string {
	var out []string
	cur := ""
	for _, r := range name {
		if r == '.' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func TestBuildQuery(t *testing.T) {
	q, err := BuildQuery("example.com", TypeA, 0x1234)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	if len(q) < 12 {
		t.Fatalf("query too short: %d", len(q))
	}
	if binary.BigEndian.Uint16(q[0:2]) != 0x1234 {
		t.Fatal("ID not preserved")
	}
	if binary.BigEndian.Uint16(q[2:4]) != 0x0100 {
		t.Fatalf("flags = %x, want RD only", binary.BigEndian.Uint16(q[2:4]))
	}
	if binary.BigEndian.Uint16(q[4:6]) != 1 {
		t.Fatal("QDCOUNT must be 1")
	}
	// 12 header + 1+7 + 1+3 + 1 root + 4 = 29
	if len(q) != 29 {
		t.Fatalf("query length = %d, want 29", len(q))
	}
}

func TestBuildQueryRejectsBadNames(t *testing.T) {
	for _, name := range []string{"", "  ", "a..b", string(make([]byte, 64))} {
		if _, err := BuildQuery(name, TypeA, 1); err == nil {
			t.Errorf("BuildQuery(%q) should fail", name)
		}
	}
}

func TestParseMessageRoundTrip(t *testing.T) {
	resp := buildResponse(t, 0xbeef, RcodeNoError, "example.com", []Answer{
		{Name: "example.com", Type: TypeA, Class: 1, TTL: 300, IP: net.ParseIP("93.184.216.34")},
	})
	m, err := ParseMessage(resp)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if m.ID != 0xbeef {
		t.Fatalf("ID = %x", m.ID)
	}
	if !m.QR || !m.RD || !m.RA {
		t.Fatalf("flags wrong: QR=%v RD=%v RA=%v", m.QR, m.RD, m.RA)
	}
	if m.Rcode != RcodeNoError {
		t.Fatalf("Rcode = %d", m.Rcode)
	}
	if len(m.Questions) != 1 || m.Questions[0].Name != "example.com" || m.Questions[0].QType != TypeA {
		t.Fatalf("questions = %+v", m.Questions)
	}
	if len(m.Answers) != 1 {
		t.Fatalf("answers = %+v", m.Answers)
	}
	a := m.Answers[0]
	if a.Name != "example.com" || a.Type != TypeA || a.TTL != 300 {
		t.Fatalf("answer = %+v", a)
	}
	if a.IP.String() != "93.184.216.34" {
		t.Fatalf("answer IP = %s", a.IP)
	}
	ips := m.IPs()
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("IPs = %v", ips)
	}
}

func TestParseMessageAAAA(t *testing.T) {
	resp := buildResponse(t, 1, RcodeNoError, "example.com", []Answer{
		{Name: "example.com", Type: TypeAAAA, Class: 1, TTL: 60, IP: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
	})
	m, err := ParseMessage(resp)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	ips := m.IPs()
	if len(ips) != 1 || ips[0] != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("IPs = %v", ips)
	}
}

func TestParseMessageCNAME(t *testing.T) {
	resp := buildResponse(t, 1, RcodeNoError, "www.example.com", []Answer{
		{Name: "www.example.com", Type: TypeCNAME, Class: 1, TTL: 60, CNAME: "example.com"},
		{Name: "example.com", Type: TypeA, Class: 1, TTL: 60, IP: net.ParseIP("93.184.216.34")},
	})
	m, err := ParseMessage(resp)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if len(m.Answers) != 2 {
		t.Fatalf("answers = %+v", m.Answers)
	}
	if m.Answers[0].CNAME != "example.com" {
		t.Fatalf("CNAME = %q", m.Answers[0].CNAME)
	}
	if m.Answers[0].IP != nil {
		t.Fatal("CNAME record must not carry an IP")
	}
	if len(m.IPs()) != 1 {
		t.Fatalf("IPs = %v", m.IPs())
	}
}

func TestParseMessageNameCompression(t *testing.T) {
	// Build a response where the answer name is a pointer back to the question.
	q, err := BuildQuery("example.com", TypeA, 7)
	if err != nil {
		t.Fatalf("BuildQuery: %v", err)
	}
	binary.BigEndian.PutUint16(q[2:4], 0x8180)
	binary.BigEndian.PutUint16(q[6:8], 1)
	body := append([]byte(nil), q...)
	body = append(body, 0xc0, 0x0c) // pointer to offset 12 (the question name)
	body = binary.BigEndian.AppendUint16(body, TypeA)
	body = binary.BigEndian.AppendUint16(body, 1)
	body = binary.BigEndian.AppendUint32(body, 60)
	body = binary.BigEndian.AppendUint16(body, 4)
	body = append(body, 93, 184, 216, 34)

	m, err := ParseMessage(body)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if len(m.Answers) != 1 || m.Answers[0].Name != "example.com" {
		t.Fatalf("compressed name not resolved: %+v", m.Answers)
	}
	if m.IPs()[0] != "93.184.216.34" {
		t.Fatalf("IPs = %v", m.IPs())
	}
}

func TestParseMessageRcodes(t *testing.T) {
	for _, rcode := range []int{RcodeNoError, RcodeServFail, RcodeNXDomain, RcodeRefused} {
		resp := buildResponse(t, 1, rcode, "example.com", nil)
		m, err := ParseMessage(resp)
		if err != nil {
			t.Fatalf("ParseMessage: %v", err)
		}
		if m.Rcode != rcode {
			t.Fatalf("Rcode = %d, want %d", m.Rcode, rcode)
		}
	}
}

func TestParseMessageTruncated(t *testing.T) {
	for _, b := range [][]byte{nil, {}, {1, 2, 3}, make([]byte, 11)} {
		if _, err := ParseMessage(b); err == nil {
			t.Errorf("ParseMessage(%v) should fail", b)
		}
	}
}

func TestParseMessageTruncatedAnswer(t *testing.T) {
	resp := buildResponse(t, 1, RcodeNoError, "example.com", []Answer{
		{Name: "example.com", Type: TypeA, Class: 1, TTL: 1, IP: net.ParseIP("1.2.3.4")},
	})
	if _, err := ParseMessage(resp[:len(resp)-2]); err == nil {
		t.Fatal("truncated answer should fail")
	}
}

func TestParseMessageCompressionLoop(t *testing.T) {
	// A pointer that points at itself must not hang the parser.
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, 0xc0, 0x0c) // points to offset 12 == itself
	msg = binary.BigEndian.AppendUint16(msg, TypeA)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	if _, err := ParseMessage(msg); err == nil {
		t.Fatal("compression loop should be rejected")
	}
}

func TestRcodeString(t *testing.T) {
	tests := map[int]string{
		RcodeNoError:  "NOERROR",
		RcodeServFail: "SERVFAIL",
		RcodeNXDomain: "NXDOMAIN",
		RcodeRefused:  "REFUSED",
		99:            "RCODE99",
	}
	for in, want := range tests {
		if got := RcodeString(in); got != want {
			t.Errorf("RcodeString(%d) = %q, want %q", in, got, want)
		}
	}
}
