package tcpproxy

import (
	"bufio"
	"fmt"
	"net"
	"net/textproto"
	"strings"
)

// sniPeekBufferSize bounds how much of the client's plaintext negotiation
// and subsequent TLS ClientHello can be buffered/peeked. It's sized above
// the TLS spec's maximum plaintext record length (16384 bytes) so a
// ClientHello with many extensions (common with modern/enterprise mail
// senders) doesn't overflow Peek and get silently treated as "no SNI" by
// clientHelloServerName in sni.go.
const sniPeekBufferSize = 20 * 1024

func greetSMTP(r *textproto.Reader, w *textproto.Writer, serverName string) (string, error) {
	w.PrintfLine("220 %s Service ready", serverName)
	l, e := r.ReadLine() // "EHLO <client-name>
	if e != nil {
		return "", e
	}

	// Command verbs are case-insensitive (RFC 5321 section 2.4).
	fields := strings.Fields(l)
	if len(fields) < 2 || !strings.EqualFold(fields[0], "EHLO") {
		// HELO, or anything else, can't lead to STARTTLS.
		return "", fmt.Errorf("%w: expecting EHLO, got %s", ErrNoStartTLS, commandVerb(l))
	}

	return fields[1], nil
}

func negotiateSMTPTLS(r *textproto.Reader, w *textproto.Writer, smtpServerName string) error {
	w.PrintfLine("250-%s G'day!", smtpServerName)
	w.PrintfLine("250 STARTTLS")
	cmd, err := r.ReadLine() // "STARTTLS"
	if err != nil {
		return err
	}
	// Trailing white space is tolerated, as RFC 5321 section 4.1.1 asks.
	if !strings.EqualFold(strings.TrimRight(cmd, " \t"), "STARTTLS") {
		return fmt.Errorf("%w: expecting STARTTLS, got %s", ErrNoStartTLS, commandVerb(cmd))
	}

	w.PrintfLine("220 Go ahead")
	return nil
}

func negotiateSMTPStartTLS(serverName string) NegotiateFunc {
	return func(c net.Conn, cfg *config) (*bufio.Reader, error) {
		// Negotiate STARTTLS over a single, larger-than-default buffered
		// reader, and hand that same reader back on success so route
		// matching (the SNI peek in sni.go) continues reading from it
		// instead of a fresh bufio.Reader(c). Without this, any bytes the
		// client pipelines immediately after "STARTTLS" (e.g. its TLS
		// ClientHello, sent before waiting for "220 Go ahead") would be
		// silently absorbed into the negotiation reader's buffer and lost
		// when a new reader was created for the peek step.
		br := bufio.NewReaderSize(c, sniPeekBufferSize)
		r := textproto.NewReader(br)
		w := textproto.NewWriter(bufio.NewWriter(c))

		_, err := greetSMTP(r, w, serverName)
		if err == nil {
			err = negotiateSMTPTLS(r, w, serverName)
		}
		if err == nil {
			return br, nil
		}
		c.Close()
		return nil, err
	}
}
