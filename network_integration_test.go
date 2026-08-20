package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/jfjallid/go-smb/dcerpc"
	"github.com/jfjallid/go-smb/dcerpc/mssrvs"
	srvsvcsrv "github.com/jfjallid/go-smb/dcerpc/mssrvs/server"
	dcserver "github.com/jfjallid/go-smb/dcerpc/server"
	"github.com/jfjallid/go-smb/dcerpc/smbtransport"
	"github.com/jfjallid/go-smb/smb"
	"github.com/jfjallid/go-smb/smb/server"
	"github.com/jfjallid/go-smb/spnego"
	"golang.org/x/net/proxy"
)

type socksRequest struct {
	host string
	port int
}

// TestSOCKSRelayStyleSMB3RPCPath covers the SOCKS, SMB3, IPC$, and DCE/RPC
// path used by the command-line client.
func TestSOCKSRelayStyleSMB3RPCPath(t *testing.T) {
	const (
		user   = "relayuser"
		domain = "TESTDOMAIN"
	)

	for _, dialect := range []uint16{smb.DialectSmb_3_0, smb.DialectSmb_3_0_2} {
		t.Run(fmt.Sprintf("dialect-0x%04x", dialect), func(t *testing.T) {
			srv := &server.Server{Config: &server.ServerConfig{
				MinDialect: dialect,
				MaxDialect: dialect,
				AllowGuest: true,
				Authenticator: &server.MapAuthenticator{
					Domain:   domain,
					Accounts: map[string]*server.Account{},
				},
			}}
			srvsvc := &srvsvcsrv.Service{
				ServerName: "GO-SEC-TEST",
				Shares:     srvsvcsrv.FromConfig(srv.Config),
			}
			srv.Config.PipeOpener = &server.MapPipeOpener{
				Pipes: map[string]func(*server.Session) (server.PipeBackend, error){
					mssrvs.MSRPCSrvSvcPipe: func(_ *server.Session) (server.PipeBackend, error) {
						return dcserver.NewPipeHandler(mssrvs.MSRPCSrvSvcPipe, srvsvc), nil
					},
				},
			}

			smbListener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("SMB listen: %v", err)
			}
			serveErr := make(chan error, 1)
			go func() { serveErr <- srv.Serve(smbListener) }()
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = srv.Shutdown(ctx)
				if err := <-serveErr; err != nil && err != server.ErrServerClosed {
					t.Errorf("SMB Serve: %v", err)
				}
			}()

			socksAddr, requests, stopSOCKS := startSOCKS5Forwarder(t)
			defer stopSOCKS()
			dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
			if err != nil {
				t.Fatalf("SOCKS5 dialer: %v", err)
			}

			target := smbListener.Addr().(*net.TCPAddr)
			conn, err := smb.NewConnection(smb.Options{
				Host:        "127.0.0.1",
				Port:        target.Port,
				DialTimeout: 2 * time.Second,
				ProxyDialer: dialer,
				Initiator: &spnego.NTLMInitiator{
					User:   user,
					Domain: domain,
				},
			})
			if err != nil {
				t.Fatalf("SMB connection through SOCKS: %v", err)
			}
			defer conn.Close()
			if !conn.IsAuthenticated() || !conn.IsGuestSession() {
				t.Fatalf("relay-style session state: authenticated=%v guest=%v", conn.IsAuthenticated(), conn.IsGuestSession())
			}

			select {
			case req := <-requests:
				if req.host != "127.0.0.1" || req.port != target.Port {
					t.Fatalf("SOCKS CONNECT = %s:%d, want 127.0.0.1:%d", req.host, req.port, target.Port)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("SOCKS proxy did not observe a CONNECT request")
			}

			if err := conn.TreeConnect("IPC$"); err != nil {
				t.Fatalf("TreeConnect IPC$: %v", err)
			}
			defer conn.TreeDisconnect("IPC$")

			f, err := conn.OpenFile("IPC$", mssrvs.MSRPCSrvSvcPipe)
			if err != nil {
				t.Fatalf("OpenFile named pipe: %v", err)
			}
			defer f.CloseFile()
			transport, err := smbtransport.NewSMBTransport(f)
			if err != nil {
				t.Fatalf("NewSMBTransport: %v", err)
			}
			bind, err := dcerpc.Bind(transport, mssrvs.MSRPCUuidSrvSvc,
				mssrvs.MSRPCSrvSvcMajorVersion, mssrvs.MSRPCSrvSvcMinorVersion,
				dcerpc.MSRPCUuidNdr)
			if err != nil {
				t.Fatalf("DCE/RPC bind: %v", err)
			}
			shares, err := mssrvs.NewRPCCon(bind).NetShareEnumAll("")
			if err != nil {
				t.Fatalf("DCE/RPC request: %v", err)
			}
			if len(shares) != 1 || shares[0].Name != "IPC$" {
				t.Fatalf("unexpected RPC response: %+v", shares)
			}
		})
	}
}

func startSOCKS5Forwarder(t *testing.T) (string, <-chan socksRequest, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("SOCKS listen: %v", err)
	}
	requests := make(chan socksRequest, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSOCKS5Connection(client, requests)
		}
	}()
	return listener.Addr().String(), requests, func() {
		_ = listener.Close()
		<-done
	}
}

func serveSOCKS5Connection(client net.Conn, requests chan<- socksRequest) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	greeting := make([]byte, 2)
	if _, err := io.ReadFull(client, greeting); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}

	header := make([]byte, 4)
	if _, err := io.ReadFull(client, header); err != nil || header[0] != 5 || header[1] != 1 {
		return
	}
	var host string
	switch header[3] {
	case 1:
		buf := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(client, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	case 3:
		length := []byte{0}
		if _, err := io.ReadFull(client, length); err != nil {
			return
		}
		buf := make([]byte, int(length[0]))
		if _, err := io.ReadFull(client, buf); err != nil {
			return
		}
		host = string(buf)
	case 4:
		buf := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(client, buf); err != nil {
			return
		}
		host = net.IP(buf).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(client, portBytes); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	requests <- socksRequest{host: host, port: port}
	if _, err := client.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	copyDone := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		copyDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		copyDone <- struct{}{}
	}()
	<-copyDone
}
