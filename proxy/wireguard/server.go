package wireguard

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var nullDestination = net.TCPDestination(net.AnyIP, 0)

type Server struct {
	bindServer *netBindServer
	tun        Tunnel

	peers     sync.Map    // email → *protocol.MemoryUser
	peersByIP sync.Map    // netip.Addr → *protocol.MemoryUser
	peerCount atomic.Int64

	infoMu        sync.RWMutex
	info          routingInfo
	policyManager policy.Manager

}

type routingInfo struct {
	ctx        context.Context
	dispatcher routing.Dispatcher
	inboundTag *session.Inbound
	contentTag *session.Content
}

func NewServer(ctx context.Context, conf *DeviceConfig) (*Server, error) {
	v := core.MustFromContext(ctx)

	endpoints, hasIPv4, hasIPv6, err := parseEndpoints(conf)
	if err != nil {
		return nil, err
	}

	server := &Server{
		bindServer: &netBindServer{
			netBind: netBind{
				dns: v.GetFeature(dns.ClientType()).(dns.Client),
				dnsOption: dns.IPOption{
					IPv4Enable: hasIPv4,
					IPv6Enable: hasIPv6,
				},
				workers:   int(conf.NumWorkers),
				readQueue: make(chan *netReadInfo, bindReadQueueSize),
			},
		},
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
	}

	tun, err := conf.createTun()(endpoints, int(conf.Mtu), server.forwardConnection)
	if err != nil {
		return nil, err
	}

	if err = tun.BuildDevice(createIPCRequest(conf), server.bindServer); err != nil {
		_ = tun.Close()
		return nil, err
	}

	server.tun = tun

	for _, p := range conf.Peers {
		if p.PublicKey == "" {
			continue
		}
		mu := &protocol.MemoryUser{
			Email: p.PublicKey,
			Account: &MemoryAccount{
				PublicKey:    p.PublicKey,
				PreSharedKey: p.PreSharedKey,
				AllowedIPs:   p.AllowedIps,
			},
		}
		server.peers.Store(p.PublicKey, mu)
		server.peerCount.Add(1)
		for _, cidr := range p.AllowedIps {
			if addr, err := parseFirstAddr(cidr); err == nil {
				server.peersByIP.Store(addr, mu)
			}
		}
	}

	return server, nil
}

// Network implements proxy.Inbound.
func (*Server) Network() []net.Network {
	return []net.Network{net.Network_UDP}
}

// Process implements proxy.Inbound.
func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	s.infoMu.Lock()
	s.info = routingInfo{
		ctx:        ctx,
		dispatcher: dispatcher,
		inboundTag: session.InboundFromContext(ctx),
		contentTag: session.ContentFromContext(ctx),
	}
	s.infoMu.Unlock()

	ep, err := s.bindServer.ParseEndpoint(conn.RemoteAddr().String())
	if err != nil {
		return err
	}

	nep := ep.(*netEndpoint)
	nep.conn = conn
	clientAddr := nep.dst.NetAddr()
	s.bindServer.trackConn(clientAddr, conn)

	var reader buf.Reader
	if r, ok := conn.(buf.Reader); ok {
		reader = r
	} else {
		reader = buf.NewPacketReader(conn)
	}
	for {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			nep.conn = nil
			buf.ReleaseMulti(mb)
			return err
		}

		for i, b := range mb {
			rawBytes := b.Bytes()
			// Only transport messages (type 4) use 3 reserved bytes after the type octet.
			if b.Len() > 3 && rawBytes[0] == 4 {
				rawBytes[1] = 0
				rawBytes[2] = 0
				rawBytes[3] = 0
			}

			// Refresh reply path each packet — wireguard-go copies endpoints and may
			// keep a stale conn pointer after the udpWorker session is replaced.
			s.bindServer.trackConn(clientAddr, conn)

			select {
			case s.bindServer.readQueue <- &netReadInfo{
				buff:     b,
				endpoint: nep,
			}:
			case <-s.bindServer.closedCh:
				nep.conn = nil
				buf.ReleaseMulti(mb[i:])
				return errors.New("bind closed")
			}
		}
	}
}

func (s *Server) forwardConnection(dest net.Destination, conn net.Conn) {
	s.infoMu.RLock()
	info := s.info
	s.infoMu.RUnlock()

	if info.dispatcher == nil {
		errors.LogError(info.ctx, "unexpected: dispatcher == nil")
		_ = conn.Close()
		return
	}

	defer conn.Close()

	ctx, cancel := context.WithCancel(core.ToBackgroundDetachedContext(info.ctx))
	defer cancel()

	ctx = c.ContextWithID(ctx, session.NewID())
	inbound := session.Inbound{}
	if info.inboundTag != nil {
		inbound = *info.inboundTag
	}
	inbound.Name = "wireguard"
	inbound.CanSpliceCopy = 3
	inbound.Source = net.DestinationFromAddr(conn.RemoteAddr())
	if addrPort, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		if !addrPort.Addr().IsUnspecified() {
			if v, ok := s.peersByIP.Load(addrPort.Addr()); ok {
				inbound.User = v.(*protocol.MemoryUser)
			}
		}
	}
	if inbound.User == nil {
		s.peersByIP.Range(func(key, value any) bool {
			peerIP := key.(netip.Addr)
			inbound.User = value.(*protocol.MemoryUser)
			if inbound.Source.Address == net.AnyIP {
				inbound.Source = net.TCPDestination(net.IPAddress(peerIP.AsSlice()), net.Port(0))
			}
			return false
		})
	}
	ctx = session.ContextWithInbound(ctx, &inbound)
	content := new(session.Content)
	ctx = session.ContextWithContent(ctx, content)
	ctx = session.SubContextFromMuxInbound(ctx)

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   nullDestination,
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})

	plcy := s.policyManager.ForLevel(0)
	ctx = policy.ContextWithBufferPolicy(ctx, plcy.Buffer)

	var reader buf.Reader
	var writer buf.Writer
	if dest.Network == net.Network_TCP {
		reader = &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)}
		writer = buf.NewWriter(conn)
	} else {
		if r, ok := conn.(buf.Reader); ok {
			reader = r
		} else {
			reader = buf.NewPacketReader(conn)
		}
		writer = buf.NewWriter(conn)
	}

	if err := info.dispatcher.DispatchLink(ctx, dest, &transport.Link{
		Reader: reader,
		Writer: writer,
	}); err != nil {
		errors.LogInfoInner(ctx, err, "dispatch failed")
	}
}

// AddUser implements proxy.UserManager.
func (s *Server) AddUser(_ context.Context, u *protocol.MemoryUser) error {
	account, ok := u.Account.(*MemoryAccount)
	if !ok {
		return errors.New("not a WireGuard account")
	}
	if err := s.tun.IpcSet(buildPeerIPC(account)); err != nil {
		return err
	}
	email := u.Email
	if email == "" {
		email = account.PublicKey
	}
	if _, loaded := s.peers.LoadOrStore(email, u); loaded {
		return errors.New("peer ", email, " already exists")
	}
	s.peerCount.Add(1)
	for _, cidr := range account.AllowedIPs {
		if addr, err := parseFirstAddr(cidr); err == nil {
			s.peersByIP.Store(addr, u)
		}
	}
	return nil
}

// RemoveUser implements proxy.UserManager.
func (s *Server) RemoveUser(_ context.Context, email string) error {
	v, ok := s.peers.LoadAndDelete(email)
	if !ok {
		return errors.New("peer ", email, " not found")
	}
	s.peerCount.Add(-1)
	mu := v.(*protocol.MemoryUser)
	account := mu.Account.(*MemoryAccount)
	for _, cidr := range account.AllowedIPs {
		if addr, err := parseFirstAddr(cidr); err == nil {
			s.peersByIP.Delete(addr)
		}
	}
	return s.tun.IpcSet(buildRemovePeerIPC(account.PublicKey))
}

// GetUser implements proxy.UserManager.
func (s *Server) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	v, ok := s.peers.Load(email)
	if !ok {
		return nil
	}
	return v.(*protocol.MemoryUser)
}

// GetUsers implements proxy.UserManager.
func (s *Server) GetUsers(_ context.Context) []*protocol.MemoryUser {
	var out []*protocol.MemoryUser
	s.peers.Range(func(_, v any) bool {
		out = append(out, v.(*protocol.MemoryUser))
		return true
	})
	return out
}

// GetUsersCount implements proxy.UserManager.
func (s *Server) GetUsersCount(_ context.Context) int64 {
	return s.peerCount.Load()
}

func parseFirstAddr(cidr string) (netip.Addr, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.ParseAddr(cidr)
	}
	return prefix.Addr(), nil
}
