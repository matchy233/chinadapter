package transocks

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/oshinop/chinadapter/internal/provider"
)

type Transport struct {
	sessions  *SessionManager
	protocol  provider.Protocol
	strictTLS bool
}

var (
	_ provider.DatagramTransport = (*Transport)(nil)
	_ provider.ProbeAddresser    = (*Transport)(nil)
)

func NewShadowsocksTransport(sessions *SessionManager) *Transport {
	return &Transport{sessions: sessions, protocol: ShadowsocksProtocol}
}

func NewTrojanTransport(sessions *SessionManager) *Transport {
	return &Transport{sessions: sessions, protocol: TrojanProtocol}
}

func NewTransports(client *Client, strictTrojanTLS bool) (*Transport, *Transport, *Transport) {
	var sessions *SessionManager
	if client != nil {
		sessions = client.sessions
	}
	line := &Transport{sessions: sessions, protocol: LineProtocol, strictTLS: strictTrojanTLS}
	trojan := NewTrojanTransport(sessions)
	trojan.strictTLS = strictTrojanTLS
	return line, NewShadowsocksTransport(sessions), trojan
}

func (transport *Transport) Protocol() provider.Protocol { return transport.protocol }

func (*Transport) ProbeAddress(authority []byte, host string, port uint16) (string, error) {
	return probeAddress(authority, host, port)
}

func (transport *Transport) dial(ctx context.Context, data []byte, host string, port uint16, dial provider.DialContextFunc, network string, timeout time.Duration, address []byte) (net.Conn, liveConfig, error) {
	return transport.sessions.open(ctx, data, host, port, func(config liveConfig) (net.Conn, error) {
		if transport.protocol != LineProtocol && config.Protocol != transport.protocol {
			return nil, ErrProtocolMismatch
		}
		switch config.Protocol {
		case ShadowsocksProtocol:
			return dialTransocks(ctx, dial, network, config.Host, config.Port, timeout)
		case TrojanProtocol:
			if network == "udp" {
				// UDP ASSOCIATE carries the destination in each datagram.
				return transport.openTrojan(ctx, dial, config.Host, config.Port, timeout, config.Trojan, 3, []byte{1, 0, 0, 0, 0, 0, 0})
			}
			return transport.openTrojan(ctx, dial, config.Host, config.Port, timeout, config.Trojan, 1, address)
		default:
			return nil, errors.ErrUnsupported
		}
	})
}

func (transport *Transport) RelayStream(ctx context.Context, request provider.RelayRequest) error {
	if transport == nil || !validStreamRequest(ctx, request) {
		return errors.New("transocks: invalid stream relay request")
	}
	address, err := socksAddress(request.Target)
	if err != nil {
		return err
	}
	upstream, config, err := transport.dial(ctx, request.Authority, request.NodeHost, request.NodePort, request.Dial, "tcp", request.HandshakeTimeout, address)
	if err != nil {
		return err
	}
	defer upstream.Close()
	if config.Protocol == ShadowsocksProtocol {
		return relayShadowsocksStream(ctx, request, upstream, config.SS, address)
	}
	if !request.Admit() {
		return provider.ErrNoSession
	}
	if err := request.Ready(upstream.LocalAddr()); err != nil {
		return err
	}
	return relayTransocks(ctx, request.Client, upstream)
}

func (transport *Transport) RelayDatagrams(ctx context.Context, request provider.DatagramRequest) error {
	if transport == nil || !validDatagramRequest(ctx, request) {
		return errors.New("transocks: invalid datagram relay request")
	}
	upstream, config, err := transport.dial(ctx, request.Authority, request.NodeHost, request.NodePort, request.Dial, "udp", request.HandshakeTimeout, nil)
	if err != nil {
		return err
	}
	defer upstream.Close()
	if config.Protocol == ShadowsocksProtocol {
		return relayShadowsocksDatagrams(ctx, request, upstream, config.SS)
	}
	return relayTrojanDatagrams(ctx, request, upstream)
}
