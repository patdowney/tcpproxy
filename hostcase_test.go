package tcpproxy

import (
	"bufio"
	"strings"
	"testing"
)

// TestHostRoutesIgnoreCase pins that host names match whatever case the
// client or the route uses.
func TestHostRoutesIgnoreCase(t *testing.T) {
	target := To("127.0.0.1:1")

	sni := sniMatch{matcher: equals("bar.com"), target: target}
	if got, _ := sni.match(bufio.NewReader(strings.NewReader(clientHelloRecord(t, "Bar.COM")))); got != target {
		t.Error("SNI route for bar.com didn't match Bar.COM")
	}

	http := httpHostMatch{matcher: equals("Bar.com"), target: target}
	if got, _ := http.match(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: BAR.COM\r\n\r\n"))); got != target {
		t.Error("HTTP route for Bar.com didn't match BAR.COM")
	}
}

// TestHTTPHostHeaderNameCase covers a request cut off before the blank line,
// where the Host header is found by scanning rather than by parsing.
func TestHTTPHostHeaderNameCase(t *testing.T) {
	for _, name := range []string{"Host", "host", "HOST", "hOsT"} {
		in := "GET / HTTP/1.1\r\nAccept: */*\r\n" + name + ": foo.com\r\n"
		if got := httpHostHeader(bufio.NewReader(strings.NewReader(in))); got != "foo.com" {
			t.Errorf("httpHostHeader(%q) = %q; want %q", in, got, "foo.com")
		}
	}
}
