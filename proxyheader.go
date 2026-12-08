package tcpproxy

import (
	"errors"
	"fmt"
	"net"

	"github.com/pires/go-proxyproto"
)

// ErrNoProxyHeader is returned by ProxyHeader for a connection it cannot
// describe: one whose addresses are not TCP addresses.
var ErrNoProxyHeader = errors.New("tcpproxy: cannot build a PROXY header for this connection")

// ProxyHeader returns the PROXY protocol header to send to a backend ahead of
// src.
//
// A connection that arrived with a PROXY header, directly or wrapped in a
// *Conn after routing peeked at it, keeps that header unchanged, TLVs and all,
// so the backend sees the original client rather than the proxy in front of
// this one. Any other connection gets a new header of the given version that
// names its remote address as the source and its local address as the
// destination, with tlvs attached. That includes a connection accepted by a
// PROXY protocol listener whose client sent no header.
//
// It returns an error wrapping ErrNoProxyHeader when src has no TCP addresses
// to describe, and an error when tlvs cannot be attached.
func ProxyHeader(src net.Conn, version byte, tlvs []proxyproto.TLV) (*proxyproto.Header, error) {
	if incoming := incomingProxyHeader(src); incoming != nil {
		return incoming, nil
	}

	srcAddr, srcOK := src.RemoteAddr().(*net.TCPAddr)
	dstAddr, dstOK := src.LocalAddr().(*net.TCPAddr)
	if !srcOK || !dstOK || srcAddr == nil || dstAddr == nil {
		return nil, fmt.Errorf("%w: addresses %v -> %v are not TCP addresses", ErrNoProxyHeader, src.RemoteAddr(), src.LocalAddr())
	}

	transportProtocol := proxyproto.TCPv4
	if srcAddr.IP.To4() == nil {
		transportProtocol = proxyproto.TCPv6
	}
	header := &proxyproto.Header{
		Version:           version,
		Command:           proxyproto.PROXY,
		TransportProtocol: transportProtocol,
		SourceAddr:        srcAddr,
		DestinationAddr:   dstAddr,
	}
	if len(tlvs) > 0 {
		if err := header.SetTLVs(tlvs); err != nil {
			return nil, err
		}
	}
	return header, nil
}

// incomingProxyHeader returns the PROXY header src arrived with, looking
// through *Conn wrappers, or nil when it arrived without one.
func incomingProxyHeader(src net.Conn) *proxyproto.Header {
	for c := src; c != nil; {
		switch conn := c.(type) {
		case *proxyproto.Conn:
			return conn.ProxyHeader()
		case *Conn:
			c = conn.Conn
		default:
			return nil
		}
	}
	return nil
}
