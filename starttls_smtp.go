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

// maxSMTPPreTLSCommands bounds how many commands a client may send before
// STARTTLS, so a connection can't be held open in the plaintext stage.
const maxSMTPPreTLSCommands = 8

// negotiateSMTPTLS answers commands until the client asks for STARTTLS. As
// RFC 3207 section 4 describes for a server that requires TLS, EHLO, NOOP and
// QUIT are served, and anything else is refused with 530 rather than ending
// the connection. Command verbs are case-insensitive (RFC 5321 section 2.4),
// and trailing white space is tolerated (section 4.1.1).
//
// A client that was refused something and then goes away without upgrading
// fails with ErrNoStartTLS, as one that quits does.
func negotiateSMTPTLS(r *textproto.Reader, w *textproto.Writer, serverName string) error {
	if err := w.PrintfLine("220 %s Service ready", serverName); err != nil {
		return err
	}

	greeted := false // the client has sent a valid EHLO
	refused := ""    // verb of the last command refused

	for range maxSMTPPreTLSCommands {
		line, err := r.ReadLine()
		if err != nil {
			if refused != "" {
				return fmt.Errorf("%w: refused %s, then: %w", ErrNoStartTLS, refused, err)
			}
			return err
		}

		verb, arg, _ := strings.Cut(strings.TrimRight(line, " \t"), " ")
		arg = strings.TrimSpace(arg)

		var reply []string
		switch strings.ToUpper(verb) {
		case "EHLO":
			if arg == "" {
				refused = commandVerb(line)
				reply = []string{"501 5.5.4 EHLO requires a domain"}
				break
			}
			greeted = true
			reply = []string{"250-" + serverName + " G'day!", "250 STARTTLS"}
		case "STARTTLS":
			switch {
			case arg != "":
				refused = commandVerb(line)
				reply = []string{"501 5.5.4 STARTTLS takes no parameters"}
			case !greeted:
				refused = commandVerb(line)
				reply = []string{"503 5.5.1 Send EHLO first"}
			default:
				return w.PrintfLine("220 Go ahead")
			}
		case "NOOP":
			reply = []string{"250 2.0.0 OK"}
		case "QUIT":
			_ = w.PrintfLine("221 2.0.0 %s closing connection", serverName)
			return fmt.Errorf("%w: client quit", ErrNoStartTLS)
		default:
			refused = commandVerb(line)
			reply = []string{"530 5.7.0 Must issue a STARTTLS command first"}
		}

		for _, l := range reply {
			// Not Printf-style: serverName is not a format string.
			if err := w.PrintfLine("%s", l); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("%w: no STARTTLS after %d commands", ErrNoStartTLS, maxSMTPPreTLSCommands)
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

		if err := negotiateSMTPTLS(r, w, serverName); err != nil {
			c.Close()
			return nil, err
		}
		return br, nil
	}
}
