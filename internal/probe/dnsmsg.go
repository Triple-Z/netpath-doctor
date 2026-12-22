// Package probe contains the layered, read-only network probes:
// DNS (system / raw UDP / authenticated DoH) -> TCP -> application banner ->
// TLS -> HTTP/1.1 + HTTP/2 -> WebSocket upgrade -> SSE liveness.
package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Minimal DNS wire-format support. NetPath-Doctor deliberately ships its own
// encoder instead of depending on a DNS library: the whole point of the tool is
// to send a query the operating system did not shape for us.

// Query types we care about.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
)

// Response codes.
const (
	RcodeNoError  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

// ErrTruncated is returned when a DNS message is too short to be valid.
var ErrTruncated = errors.New("dns message truncated")

// Question is a single DNS question.
type Question struct {
	Name  string
	QType uint16
}

// Answer is a decoded resource record. Only the record types we need are
// decoded; everything else is reported by type number only.
type Answer struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	IP    net.IP
	CNAME string
}

// Message is a decoded DNS response.
type Message struct {
	ID        uint16
	Rcode     int
	QR        bool
	AA        bool
	TC        bool
	RD        bool
	RA        bool
	AD        bool
	Questions []Question
	Answers   []Answer
}

// BuildQuery encodes a recursive query for one name and one type.
func BuildQuery(name string, qtype uint16, id uint16) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return nil, errors.New("empty name")
	}
	buf := make([]byte, 12, 12+len(name)+8)
	binary.BigEndian.PutUint16(buf[0:2], id)
	// flags: RD=1
	binary.BigEndian.PutUint16(buf[2:4], 0x0100)
	binary.BigEndian.PutUint16(buf[4:6], 1) // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid label %q", label)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00)
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, 1) // IN
	return buf, nil
}

// ParseMessage decodes a DNS response far enough to read A/AAAA/CNAME answers.
func ParseMessage(msg []byte) (*Message, error) {
	if len(msg) < 12 {
		return nil, ErrTruncated
	}
	m := &Message{
		ID: binary.BigEndian.Uint16(msg[0:2]),
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	m.QR = flags&0x8000 != 0
	m.AA = flags&0x0400 != 0
	m.TC = flags&0x0200 != 0
	m.RD = flags&0x0100 != 0
	m.RA = flags&0x0080 != 0
	m.AD = flags&0x0020 != 0
	m.Rcode = int(flags & 0x000f)

	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	for i := 0; i < qd; i++ {
		name, next, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = next
		if off+4 > len(msg) {
			return nil, ErrTruncated
		}
		m.Questions = append(m.Questions, Question{
			Name:  name,
			QType: binary.BigEndian.Uint16(msg[off : off+2]),
		})
		off += 4
	}
	for i := 0; i < an; i++ {
		name, next, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = next
		if off+10 > len(msg) {
			return nil, ErrTruncated
		}
		rr := Answer{
			Name:  name,
			Type:  binary.BigEndian.Uint16(msg[off : off+2]),
			Class: binary.BigEndian.Uint16(msg[off+2 : off+4]),
			TTL:   binary.BigEndian.Uint32(msg[off+4 : off+8]),
		}
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, ErrTruncated
		}
		rdata := msg[off : off+rdlen]
		switch rr.Type {
		case TypeA:
			if len(rdata) == 4 {
				rr.IP = net.IP(append([]byte(nil), rdata...))
			}
		case TypeAAAA:
			if len(rdata) == 16 {
				rr.IP = net.IP(append([]byte(nil), rdata...))
			}
		case TypeCNAME:
			cn, _, err := readName(msg, off)
			if err == nil {
				rr.CNAME = cn
			}
		}
		m.Answers = append(m.Answers, rr)
		off += rdlen
	}
	return m, nil
}

// readName decodes a (possibly compressed) DNS name and returns the offset just
// past the name in the message.
func readName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	jumped := false
	next := off
	hops := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrTruncated
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if !jumped {
				next = off
			}
			return strings.TrimSuffix(sb.String(), "."), next, nil
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, ErrTruncated
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if !jumped {
				next = off + 2
				jumped = true
			}
			off = ptr
			hops++
			if hops > 32 {
				return "", 0, errors.New("dns name compression loop")
			}
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, errors.New("invalid dns label length")
		}
		off++
		if off+l > len(msg) {
			return "", 0, ErrTruncated
		}
		sb.Write(msg[off : off+l])
		sb.WriteByte('.')
		off += l
	}
}

// IPs returns every A/AAAA answer address.
func (m *Message) IPs() []string {
	var out []string
	for _, a := range m.Answers {
		if a.IP != nil {
			out = append(out, a.IP.String())
		}
	}
	return out
}

// RcodeString renders an RCODE.
func RcodeString(rcode int) string {
	switch rcode {
	case RcodeNoError:
		return "NOERROR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeRefused:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}
