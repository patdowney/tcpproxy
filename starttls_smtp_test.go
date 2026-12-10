package tcpproxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/textproto"
	"testing"
)

// TestSMTPStartTLSPipelinedClientHello reproduces the byte pattern seen from
// real-world senders that don't wait for "220 Go ahead" before starting
// their TLS handshake: the TLS ClientHello arrives in the same write as (or
// immediately after) "STARTTLS\r\n". Before the fix, those extra bytes were
// buffered by the negotiation's own textproto reader and lost when route
// matching created a brand new bufio.Reader over the raw conn, causing the
// SNI peek to see nothing and the connection to be dropped.
func TestSMTPStartTLSPipelinedClientHello(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()

	const hostName = "bar.com"
	clientHello := clientHelloRecord(t, hostName)

	clientErrc := make(chan error, 1)
	go func() {
		r := bufio.NewReader(client)
		err := func() error {
			if _, err := r.ReadString('\n'); err != nil { // "220 ... Service ready"
				return err
			}
			if _, err := io.WriteString(client, "EHLO test.local\r\n"); err != nil {
				return err
			}
			if _, err := r.ReadString('\n'); err != nil { // "250-... G'day!"
				return err
			}
			if _, err := r.ReadString('\n'); err != nil { // "250 STARTTLS"
				return err
			}
			// Pipeline STARTTLS and the ClientHello in a single write,
			// without waiting for "220 Go ahead" first.
			_, err := io.WriteString(client, "STARTTLS\r\n"+clientHello)
			return err
		}()
		clientErrc <- err
		// Drain (and discard) the "220 Go ahead" response: real clients
		// that pipeline like this have already moved on to the TLS
		// handshake and never read it. Without draining it here, the
		// server-side write would block forever against net.Pipe's
		// synchronous semantics (a real socket has OS send buffering and
		// wouldn't need this).
		_, _ = io.Copy(io.Discard, r)
	}()

	negotiate := negotiateSMTPStartTLS("test.local")
	br, err := negotiate(server, &config{})
	if err != nil {
		t.Fatalf("negotiation failed: %v", err)
	}
	if err := <-clientErrc; err != nil {
		t.Fatalf("client side failed: %v", err)
	}
	if br == nil {
		t.Fatal("expected negotiation to return the buffered reader it used")
	}

	sni := clientHelloServerName(br)
	if sni != hostName {
		t.Fatalf("got SNI %q after a pipelined ClientHello; want %q (bytes were lost across the negotiation/peek handoff)", sni, hostName)
	}
}

// smtpExchange runs the negotiation against a client that sends commands in
// turn, reading the server's reply to each.
func smtpExchange(t *testing.T, commands ...string) error {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		r := textproto.NewReader(bufio.NewReader(client))
		if _, _, err := r.ReadResponse(220); err != nil {
			return
		}
		for _, cmd := range commands {
			if _, err := io.WriteString(client, cmd+"\r\n"); err != nil {
				return
			}
			if _, _, err := r.ReadResponse(0); err != nil {
				return
			}
		}
	}()

	_, err := negotiateSMTPStartTLS("test.local")(server, &config{})
	return err
}

func TestSMTPStartTLSCommandForms(t *testing.T) {
	tests := []struct {
		name     string
		ehlo     string
		startTLS string
	}{
		{name: "upper case", ehlo: "EHLO test.local", startTLS: "STARTTLS"},
		{name: "lower case", ehlo: "ehlo test.local", startTLS: "starttls"},
		{name: "mixed case", ehlo: "Ehlo test.local", startTLS: "StartTLS"},
		{name: "trailing white space", ehlo: "EHLO test.local ", startTLS: "STARTTLS \t"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := smtpExchange(t, tt.ehlo, tt.startTLS); err != nil {
				t.Fatalf("negotiation failed: %v", err)
			}
		})
	}
}

func TestSMTPStartTLSRefusals(t *testing.T) {
	tests := []struct {
		name     string
		commands []string
	}{
		{name: "HELO", commands: []string{"HELO test.local"}},
		{name: "EHLO without a client name", commands: []string{"EHLO"}},
		{name: "EHLO run into the client name", commands: []string{"EHLOtest.local"}},
		{name: "mail without STARTTLS", commands: []string{"EHLO test.local", "MAIL FROM:<a@example.com>"}},
		{name: "STARTTLS with a parameter", commands: []string{"EHLO test.local", "STARTTLS now"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := smtpExchange(t, tt.commands...); !errors.Is(err, ErrNoStartTLS) {
				t.Fatalf("got %v, want %v", err, ErrNoStartTLS)
			}
		})
	}
}
