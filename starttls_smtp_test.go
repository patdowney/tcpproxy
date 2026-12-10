package tcpproxy

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/textproto"
	"slices"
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
// turn and then disconnects. It returns the reply code to each command, and
// how the negotiation ended.
func smtpExchange(t *testing.T, commands ...string) ([]int, error) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()

	var codes []int
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer client.Close()
		r := textproto.NewReader(bufio.NewReader(client))
		if _, _, err := r.ReadResponse(220); err != nil {
			t.Errorf("reading greeting: %v", err)
			return
		}
		for _, cmd := range commands {
			if _, err := io.WriteString(client, cmd+"\r\n"); err != nil {
				t.Errorf("writing %q: %v", cmd, err)
				return
			}
			code, _, err := r.ReadResponse(0)
			if err != nil {
				t.Errorf("reading reply to %q: %v", cmd, err)
				return
			}
			codes = append(codes, code)
		}
	}()

	_, err := negotiateSMTPStartTLS("test.local")(server, &config{})
	<-done
	return codes, err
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
			codes, err := smtpExchange(t, tt.ehlo, tt.startTLS)
			if err != nil {
				t.Fatalf("negotiation failed: %v", err)
			}
			if want := []int{250, 220}; !slices.Equal(codes, want) {
				t.Errorf("reply codes = %v; want %v", codes, want)
			}
		})
	}
}

// TestSMTPStartTLSAfterOtherCommands pins that a command sent before STARTTLS
// is answered, and the client can still upgrade. Any of these used to end the
// connection.
func TestSMTPStartTLSAfterOtherCommands(t *testing.T) {
	const ehlo, startTLS = "EHLO test.local", "STARTTLS"

	tests := []struct {
		name     string
		commands []string
		want     []int
	}{
		{"NOOP", []string{ehlo, "noop", startTLS}, []int{250, 250, 220}},
		{"NOOP before EHLO", []string{"NOOP", ehlo, startTLS}, []int{250, 250, 220}},
		{"second EHLO", []string{ehlo, ehlo, startTLS}, []int{250, 250, 220}},
		{"RSET", []string{ehlo, "RSET", startTLS}, []int{250, 530, 220}},
		{"mail", []string{ehlo, "MAIL FROM:<a@example.com>", startTLS}, []int{250, 530, 220}},
		{"HELO then EHLO", []string{"HELO test.local", ehlo, startTLS}, []int{530, 250, 220}},
		{"EHLO without a domain", []string{"EHLO", ehlo, startTLS}, []int{501, 250, 220}},
		{"EHLO run into the domain", []string{"EHLOtest.local", ehlo, startTLS}, []int{530, 250, 220}},
		{"STARTTLS before EHLO", []string{startTLS, ehlo, startTLS}, []int{503, 250, 220}},
		{"STARTTLS with a parameter", []string{ehlo, "STARTTLS now", startTLS}, []int{250, 501, 220}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			codes, err := smtpExchange(t, tt.commands...)
			if err != nil {
				t.Fatalf("negotiation failed: %v", err)
			}
			if !slices.Equal(codes, tt.want) {
				t.Errorf("reply codes = %v; want %v", codes, tt.want)
			}
		})
	}
}

// TestSMTPStartTLSRefusals covers clients that never upgrade. Those that
// wanted to carry on in plaintext are told apart from those that just left.
func TestSMTPStartTLSRefusals(t *testing.T) {
	tooMany := slices.Repeat([]string{"NOOP"}, maxSMTPPreTLSCommands)

	tests := []struct {
		name           string
		commands       []string
		wantNoStartTLS bool
	}{
		{"QUIT", []string{"EHLO test.local", "quit"}, true},
		{"HELO then disconnect", []string{"HELO test.local"}, true},
		{"mail then disconnect", []string{"EHLO test.local", "MAIL FROM:<a@example.com>"}, true},
		{"command limit", tooMany, true},
		{"disconnect after EHLO", []string{"EHLO test.local"}, false},
		{"disconnect at once", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := smtpExchange(t, tt.commands...)
			if err == nil {
				t.Fatal("negotiation succeeded without STARTTLS")
			}
			if got := errors.Is(err, ErrNoStartTLS); got != tt.wantNoStartTLS {
				t.Errorf("errors.Is(%v, ErrNoStartTLS) = %v; want %v", err, got, tt.wantNoStartTLS)
			}
		})
	}
}
