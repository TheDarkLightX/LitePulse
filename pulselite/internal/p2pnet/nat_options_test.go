package p2pnet

import (
	"encoding/binary"
	"net"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/p2p/nat"
)

// TestNATOptions pins what each --p2p.nat value parses to: the documented
// values (any, none, upnp, pmp, extip:<IP>), go-ethereum's aliases for them,
// the STUN forms and the refused forms. Parsing starts no discovery, so the
// test needs no network.
func TestNATOptions(t *testing.T) {
	cases := []struct {
		spec, str, text, err string // str and text are empty when Parse returns no mapper
	}{
		{spec: ""},
		{spec: "none"},
		{spec: "off"},
		{spec: "any", str: "any", text: "any"},
		{spec: "auto", str: "any", text: "any"},
		{spec: "on", str: "any", text: "any"},
		{spec: "upnp", str: "upnp", text: "upnp"},
		{spec: "pmp", str: "natpmp", text: "natpmp"},
		{spec: "natpmp", str: "natpmp", text: "natpmp"},
		{spec: "nat-pmp", str: "natpmp", text: "natpmp"},
		{spec: "pmp:192.0.2.1", str: "NAT-PMP(192.0.2.1)", text: "natpmp:192.0.2.1"},
		{spec: "extip:203.0.113.7", str: "ExtIP(203.0.113.7)", text: "extip:203.0.113.7"},
		{spec: "ip:203.0.113.7", str: "ExtIP(203.0.113.7)", text: "extip:203.0.113.7"},
		{spec: "EXTIP:2001:db8::7", str: "ExtIP(2001:db8::7)", text: "extip:2001:db8::7"},
		{spec: "stun", str: "stun", text: "stun"},
		{spec: "stun:127.0.0.1:3478", str: "stun:127.0.0.1:3478", text: "stun:127.0.0.1:3478"},
		{spec: "extip", err: "missing IP address"},
		{spec: "extip:not-an-ip", err: "invalid IP address"},
		{spec: "upnp:not-an-ip", err: "invalid IP address"},
		{spec: "bogus", err: `unknown mechanism "bogus"`},
	}
	for _, c := range cases {
		m, err := nat.Parse(c.spec)
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("Parse(%q) error = %v, want %q", c.spec, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q) error = %v", c.spec, err)
			continue
		}
		if c.str == "" {
			if m != nil {
				t.Errorf("Parse(%q) = %v, want no mapper", c.spec, m)
			}
			continue
		}
		if m == nil {
			t.Errorf("Parse(%q) = no mapper, want %q", c.spec, c.str)
			continue
		}
		text, err := m.(interface{ MarshalText() ([]byte, error) }).MarshalText()
		if m.String() != c.str || err != nil || string(text) != c.text {
			t.Errorf("Parse(%q): String %q, MarshalText %q (%v); want %q, %q", c.spec, m.String(), text, err, c.str, c.text)
		}
	}
}

// RFC 8489 constants for a STUN Binding exchange.
const (
	stunHeaderLen       = 20         // section 5: type, length, magic cookie, 96-bit transaction ID
	stunMagicCookie     = 0x2112A442 // section 5
	stunBindingRequest  = 0x0001     // section 5: method Binding, class request
	stunBindingSuccess  = 0x0101     // section 5: method Binding, class success response
	stunXORMappedAddr   = 0x0020     // section 14.2: XOR-MAPPED-ADDRESS
	stunXORAddrIPv4Len  = 8          // sections 14.1 and 14.2: reserved, family, port, 32-bit address
	stunAddrFamilyIPv4  = 0x01       // section 14.1
	stunMaxDatagramSize = 1 << 16    // a UDP datagram's 16-bit length field bounds any request
)

// TestSTUNExternalIPLoopback runs go-ethereum's STUN mapper against a Binding
// responder on loopback and checks that it reports the address the responder
// saw. It exercises the pion/stun client that p2p/nat uses for "stun:<server>".
func TestSTUNExternalIPLoopback(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, stunMaxDatagramSize)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return // closed by the test's cleanup
			}
			req := buf[:n]
			if n < stunHeaderLen || binary.BigEndian.Uint16(req[0:2]) != stunBindingRequest ||
				binary.BigEndian.Uint32(req[4:8]) != stunMagicCookie {
				continue
			}
			resp := make([]byte, stunHeaderLen+4+stunXORAddrIPv4Len)
			binary.BigEndian.PutUint16(resp[0:2], stunBindingSuccess)
			binary.BigEndian.PutUint16(resp[2:4], 4+stunXORAddrIPv4Len)
			copy(resp[4:stunHeaderLen], req[4:stunHeaderLen]) // magic cookie and transaction ID
			attr := resp[stunHeaderLen:]
			binary.BigEndian.PutUint16(attr[0:2], stunXORMappedAddr)
			binary.BigEndian.PutUint16(attr[2:4], stunXORAddrIPv4Len)
			attr[5] = stunAddrFamilyIPv4
			binary.BigEndian.PutUint16(attr[6:8], uint16(from.Port)^uint16(stunMagicCookie>>16))
			binary.BigEndian.PutUint32(attr[8:12], binary.BigEndian.Uint32(from.IP.To4())^stunMagicCookie)
			conn.WriteToUDP(resp, from)
		}
	}()

	port := conn.LocalAddr().(*net.UDPAddr).Port
	m, err := nat.Parse("stun:127.0.0.1:" + strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	ip, err := m.ExternalIP()
	if err != nil {
		t.Fatal(err)
	}
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("ExternalIP = %v, want 127.0.0.1", ip)
	}
}
