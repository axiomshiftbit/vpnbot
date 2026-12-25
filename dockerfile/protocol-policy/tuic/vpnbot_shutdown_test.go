//go:build with_quic

// SPDX-License-Identifier: GPL-3.0-or-later
package tuic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic/tuic"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

type vpnBotHoldRouter struct {
	adapter.Router
	accepted chan struct{}
}

func (r vpnBotHoldRouter) RouteConnectionEx(context.Context, net.Conn, adapter.InboundContext, N.CloseHandlerFunc) {
	r.accepted <- struct{}{}
}

func vpnBotCertificate(t *testing.T) (string, string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
}

func TestVPNBotTUICShutdownNotifiesClients(t *testing.T) {
	const clients = 8
	certificate, key := vpnBotCertificate(t)
	user := uuid.Must(uuid.NewV4())
	logger := log.NewNOPFactory().Logger()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	router := vpnBotHoldRouter{accepted: make(chan struct{}, clients)}
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := M.SocksaddrFromNet(probe.LocalAddr())
	probe.Close()
	listen := badoption.Addr(address.Addr)
	created, err := NewInbound(ctx, router, logger, "", option.TUICInboundOptions{
		ListenOptions: option.ListenOptions{Listen: &listen, ListenPort: address.Port},
		Users:         []option.TUICUser{{UUID: user.String(), Password: "password"}},
		InboundTLSOptionsContainer: option.InboundTLSOptionsContainer{TLS: &option.InboundTLSOptions{
			Enabled: true, ALPN: []string{"h3"}, Certificate: []string{certificate}, Key: []string{key}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	scope := adapter.NewScope(ctx, logger)
	if err = created.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	connections := make([]net.Conn, clients)
	for i := range connections {
		tlsConfig, err := tls.NewClient(context.Background(), logger, "localhost", option.OutboundTLSOptions{Enabled: true, Insecure: true, ServerName: "localhost", ALPN: []string{"h3"}})
		if err != nil {
			t.Fatal(err)
		}
		client, err := tuic.NewClient(tuic.ClientOptions{Context: context.Background(), Dialer: N.SystemDialer, ServerAddress: address, TLSConfig: tlsConfig, UUID: user, Password: "password"})
		if err != nil {
			t.Fatal(err)
		}
		connections[i], err = client.DialConn(context.Background(), M.ParseSocksaddrHostPort("example.test", 80))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = connections[i].Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		select {
		case <-router.accepted:
		case <-time.After(5 * time.Second):
			t.Fatal("the session did not start")
		}
	}
	cancel()
	if err = scope.Close(); err != nil {
		t.Fatal(err)
	}
	for _, conn := range connections {
		closed := make(chan error, 1)
		go func() {
			_, readErr := conn.Read(make([]byte, 1))
			closed <- readErr
		}()
		select {
		case readErr := <-closed:
			if readErr == nil || !strings.Contains(readErr.Error(), "(remote)") {
				t.Fatal("the session ended without CONNECTION_CLOSE: ", readErr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the client is still waiting for the idle timeout")
		}
	}
}
