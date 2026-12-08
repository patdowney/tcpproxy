package tcpproxy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/pires/go-proxyproto"
)

// acceptedConn returns the server side of a TCP connection a client made to
// ln, after the client has written payload.
func acceptedConn(t *testing.T, ln net.Listener, payload string) net.Conn {
	t.Helper()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if payload != "" {
		if _, err := io.WriteString(client, payload); err != nil {
			t.Fatal(err)
		}
	}
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

func TestProxyHeaderNamesTheClientAndTheProxy(t *testing.T) {
	ln := newLocalListener(t)
	defer ln.Close()
	src := acceptedConn(t, ln, "")

	header, err := ProxyHeader(src, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if header.Version != 2 || header.Command != proxyproto.PROXY || header.TransportProtocol != proxyproto.TCPv4 {
		t.Fatalf("got version %d, command %v, protocol %v; want 2, PROXY, TCPv4", header.Version, header.Command, header.TransportProtocol)
	}
	if got, want := header.SourceAddr.String(), src.RemoteAddr().String(); got != want {
		t.Errorf("source %s; want the client, %s", got, want)
	}
	if got, want := header.DestinationAddr.String(), src.LocalAddr().String(); got != want {
		t.Errorf("destination %s; want the proxy, %s", got, want)
	}
}

func TestProxyHeaderAttachesTLVsToANewHeader(t *testing.T) {
	ln := newLocalListener(t)
	defer ln.Close()
	tlv := proxyproto.TLV{Type: proxyproto.PP2_TYPE_AUTHORITY, Value: []byte("example.com")}

	header, err := ProxyHeader(acceptedConn(t, ln, ""), 2, []proxyproto.TLV{tlv})
	if err != nil {
		t.Fatal(err)
	}
	tlvs, err := header.TLVs()
	if err != nil {
		t.Fatal(err)
	}
	if len(tlvs) != 1 || tlvs[0].Type != tlv.Type || string(tlvs[0].Value) != "example.com" {
		t.Fatalf("got TLVs %v; want the authority TLV", tlvs)
	}
}

// proxyProtocolConn returns a connection accepted by a PROXY protocol listener,
// after it has read the first byte of what the client sent.
func proxyProtocolConn(t *testing.T, sent string) net.Conn {
	t.Helper()
	ln := newLocalListener(t)
	t.Cleanup(func() { ln.Close() })
	conn := acceptedConn(t, &proxyproto.Listener{Listener: ln}, sent)
	_, _ = conn.Read(make([]byte, 1))
	return conn
}

func TestProxyHeaderRelaysAnIncomingHeader(t *testing.T) {
	incoming := "PROXY TCP4 203.0.113.7 198.51.100.1 40000 443\r\nhello"

	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"as accepted":            func(c net.Conn) net.Conn { return c },
		"wrapped after a peek":   func(c net.Conn) net.Conn { return &Conn{HostName: "example.com", Conn: c} },
		"wrapped more than once": func(c net.Conn) net.Conn { return &Conn{Conn: &Conn{Conn: c}} },
	} {
		t.Run(name, func(t *testing.T) {
			header, err := ProxyHeader(wrap(proxyProtocolConn(t, incoming)), 2, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := header.SourceAddr.String(); got != "203.0.113.7:40000" {
				t.Fatalf("source %s; want the original client, 203.0.113.7:40000", got)
			}
		})
	}
}

func TestProxyHeaderDescribesAConnectionThatArrivedWithoutOne(t *testing.T) {
	src := proxyProtocolConn(t, "EHLO example.com\r\n")

	header, err := ProxyHeader(src, 2, nil)
	if err != nil {
		t.Fatalf("got %v; want a header built from the connection", err)
	}
	if header.SourceAddr == nil || header.DestinationAddr == nil {
		t.Fatalf("got header %+v; want both addresses", header)
	}
}

func TestProxyHeaderRefusesAConnectionWithoutTCPAddresses(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	header, err := ProxyHeader(server, 2, nil)
	if !errors.Is(err, ErrNoProxyHeader) {
		t.Fatalf("got header %v, error %v; want ErrNoProxyHeader", header, err)
	}
}

func TestDialProxySendProxyHeader(t *testing.T) {
	t.Run("a connection without TCP addresses is an error, not a panic", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		var out bytes.Buffer

		err := (&DialProxy{ProxyProtocolVersion: 2}).sendProxyHeader(&out, server)

		if !errors.Is(err, ErrNoProxyHeader) {
			t.Fatalf("got %v; want ErrNoProxyHeader", err)
		}
		if out.Len() != 0 {
			t.Fatalf("wrote %d bytes; want none", out.Len())
		}
	})

	t.Run("a header that arrived behind a peek is forwarded", func(t *testing.T) {
		src := &Conn{Conn: proxyProtocolConn(t, "PROXY TCP4 203.0.113.7 198.51.100.1 40000 443\r\nhello")}
		var out bytes.Buffer

		if err := (&DialProxy{ProxyProtocolVersion: 1}).sendProxyHeader(&out, src); err != nil {
			t.Fatal(err)
		}

		line, err := bufio.NewReader(&out).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(line, "PROXY TCP4 203.0.113.7 198.51.100.1 40000 443") {
			t.Fatalf("got %q; want the incoming header", line)
		}
	})
}
