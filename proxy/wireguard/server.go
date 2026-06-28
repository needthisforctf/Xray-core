package wireguard

import (
	"context"
<<<<<<< HEAD
<<<<<<< HEAD
<<<<<<< HEAD
	"net/netip"
	"sync"
	"sync/atomic"
=======
=======
>>>>>>> upstream/main
=======
	"encoding/hex"
>>>>>>> upstream/main
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"sync"
<<<<<<< HEAD
>>>>>>> upstream/main
=======
>>>>>>> upstream/main

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type Server struct {
<<<<<<< HEAD
<<<<<<< HEAD
	bindServer *netBindServer
	tun        Tunnel

	peers     sync.Map    // email → *protocol.MemoryUser
	peersByIP sync.Map    // netip.Addr → *protocol.MemoryUser
	peerCount atomic.Int64

	infoMu        sync.RWMutex
	info          routingInfo
	policyManager policy.Manager

}
=======
	conf          *DeviceConfig
	ctx           context.Context
	policyManager policy.Manager
	dispatcher    routing.Dispatcher

	tag             string
	src             net.Destination
	sniffingRequest session.SniffingRequest
	streamSettings  *internet.MemoryStreamConfig
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter
>>>>>>> upstream/main

=======
	conf          *DeviceConfig
	ctx           context.Context
	policyManager policy.Manager
	dispatcher    routing.Dispatcher

	tag             string
	src             net.Destination
	sniffingRequest session.SniffingRequest
	streamSettings  *internet.MemoryStreamConfig
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

>>>>>>> upstream/main
	tun   tun.Device
	stack *stack.Stack
	dev   *device.Device
	mu    sync.Mutex

	pub   [32]byte
	users *sync.Map
}

func NewServer(ctx context.Context, conf *DeviceConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	p := v.GetFeature(policy.ManagerType()).(policy.Manager)
	d := v.GetFeature(routing.DispatcherType()).(routing.Dispatcher)

	inbound := session.InboundFromContext(ctx)
	content := session.ContentFromContext(ctx)
	streamSettings := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	tag := inbound.Tag
	var uplinkCounter stats.Counter
	var downlinkCounter stats.Counter
	if len(tag) > 0 && p.ForSystem().Stats.InboundUplink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + tag + ">>>traffic>>>uplink"
		c, _ := stats.GetOrRegisterCounter(statsManager, name)
		if c != nil {
			uplinkCounter = c
		}
	}
	if len(tag) > 0 && p.ForSystem().Stats.InboundDownlink {
		statsManager := v.GetFeature(stats.ManagerType()).(stats.Manager)
		name := "inbound>>>" + tag + ">>>traffic>>>downlink"
		c, _ := stats.GetOrRegisterCounter(statsManager, name)
		if c != nil {
			downlinkCounter = c
		}
	}

<<<<<<< HEAD
<<<<<<< HEAD
<<<<<<< HEAD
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
=======
=======
>>>>>>> upstream/main
	if len(conf.Peers) == 0 {
		return nil, errors.New("empty peers")
	}
	for _, peer := range conf.Peers {
		if peer.PublicKey == "" {
			return nil, errors.New("peer without publickey")
		}
<<<<<<< HEAD
>>>>>>> upstream/main
=======
>>>>>>> upstream/main
	}

=======
>>>>>>> upstream/main
	localAddresses := make([]netip.Addr, 0, len(conf.Endpoint))
	for _, localaddress := range conf.Endpoint {
		addr, err := netip.ParseAddr(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, addr)
			continue
		}
		prefix, err := netip.ParsePrefix(localaddress)
		if err == nil {
			localAddresses = append(localAddresses, prefix.Addr())
			continue
		}
		return nil, err
	}

	tun, _, stack, err := CreateNetTUN(localAddresses, nil, int(conf.Mtu), false)
	if err != nil {
		return nil, err
	}

<<<<<<< HEAD
<<<<<<< HEAD
<<<<<<< HEAD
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
=======
=======
>>>>>>> upstream/main
=======
	pri := common.Must2(ParseKey(conf.SecretKey))
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, pri)

	users := &sync.Map{}
	for _, u := range conf.Users {
		user, err := u.ToMemoryUser()
		if err != nil {
			return nil, err
		}
		users.Store(user.Account.(*MemoryAccount).Pub, user)
	}

>>>>>>> upstream/main
	return &Server{
		conf:          conf,
		ctx:           core.ToBackgroundDetachedContext(ctx),
		policyManager: p,
		dispatcher:    d,

		tag:             inbound.Tag,
		src:             inbound.Source,
		sniffingRequest: content.SniffingRequest,
		streamSettings:  streamSettings,
		uplinkCounter:   uplinkCounter,
		downlinkCounter: downlinkCounter,

		tun:   tun,
		stack: stack,

		pub:   pub,
		users: users,
	}, nil
<<<<<<< HEAD
>>>>>>> upstream/main
=======
>>>>>>> upstream/main
}

func (s *Server) AddUser(ctx context.Context, user *protocol.MemoryUser) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return errors.New("too early")
	}
	peer := user.Account.(*MemoryAccount)
	if peer.Pub == s.pub {
		return errors.New("invalid public key")
	}
	var sb strings.Builder
	sb.WriteString("public_key=" + hex.EncodeToString(peer.Pub[:]) + "\n")
	sb.WriteString("replace_allowed_ips=true\n")
	for i := range peer.AllowedIPs {
		sb.WriteString("allowed_ip=" + peer.AllowedIPs[i].String() + "\n")
	}
	if peer.PreSharedKey != "" {
		sb.WriteString("preshared_key=" + peer.PreSharedKey + "\n")
	}
	if peer.KeepAlive != "" {
		sb.WriteString("persistent_keepalive_interval=" + peer.KeepAlive + "\n")
	}
	err := s.dev.IpcSet(sb.String())
	if err != nil {
		return err
	}
	s.users.Store(peer.Pub, user)
	return nil
}

func (s *Server) RemoveUser(ctx context.Context, email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev == nil {
		return errors.New("too early")
	}
	if user := s.GetUser(ctx, email); user != nil {
		peer := user.Account.(*MemoryAccount)
		err := s.dev.IpcSet("public_key=" + hex.EncodeToString(peer.Pub[:]) + "\nremove=true\n")
		if err != nil {
			return err
		}
		s.users.Delete(peer.Pub)
	}
	return nil
}

func (s *Server) GetUser(ctx context.Context, email string) (user *protocol.MemoryUser) {
	s.users.Range(func(key, value any) bool {
		if value.(*protocol.MemoryUser).Email == email {
			user = value.(*protocol.MemoryUser)
			return false
		}
		return true
	})
	return
}

func (s *Server) GetUserByAddr(ctx context.Context, addr netip.Addr) (user *protocol.MemoryUser) {
	s.users.Range(func(key, value any) bool {
		peer := value.(*protocol.MemoryUser).Account.(*MemoryAccount)
		for i := range peer.AllowedIPs {
			if peer.AllowedIPs[i].Contains(addr) {
				user = value.(*protocol.MemoryUser)
				return false
			}
		}
		return true
	})
	return
}

func (s *Server) GetUsers(ctx context.Context) (users []*protocol.MemoryUser) {
	s.users.Range(func(key, value interface{}) bool {
		users = append(users, value.(*protocol.MemoryUser))
		return true
	})
	return
}

func (s *Server) GetUsersCount(context.Context) (count int64) {
	s.users.Range(func(key, value interface{}) bool {
		count++
		return true
	})
	return
}

// Network implements proxy.Inbound.Network.
func (*Server) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound.Process.
func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
<<<<<<< HEAD
<<<<<<< HEAD
	s.infoMu.Lock()
	s.info = routingInfo{
		ctx:        ctx,
		dispatcher: dispatcher,
		inboundTag: session.InboundFromContext(ctx),
		contentTag: session.ContentFromContext(ctx),
	}
	s.infoMu.Unlock()
=======
	return nil
}
>>>>>>> upstream/main
=======
	return nil
}
>>>>>>> upstream/main

// Close implements common.Closable.Close.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev != nil {
		s.dev.Close()
		s.dev = nil
		s.tun = nil
	} else if s.tun != nil {
		s.tun.Close()
		s.tun = nil
	}
	return nil
}

<<<<<<< HEAD
<<<<<<< HEAD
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
=======
=======
>>>>>>> upstream/main
// Start implements common.Runnable.Start.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dev != nil {
		return nil
	}
	if s.src.Address.Family().IsDomain() {
		return errors.New("address is domain")
	}
	listenFunc := func() (net.PacketConn, error) {
		pktConn, err := internet.ListenSystemPacket(context.Background(), &net.UDPAddr{IP: s.src.Address.IP(), Port: int(s.src.Port)}, s.streamSettings.SocketSettings)
<<<<<<< HEAD
>>>>>>> upstream/main
		if err != nil {
			return nil, err
		}
<<<<<<< HEAD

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
=======
		if s.streamSettings.UdpmaskManager != nil {
			newConn, err := s.streamSettings.UdpmaskManager.WrapPacketConnServer(pktConn)
			if err != nil {
				pktConn.Close()
				return nil, errors.New("mask err").Base(err)
=======
		if err != nil {
			return nil, err
		}
		if s.streamSettings.UdpmaskManager != nil {
			newConn, err := s.streamSettings.UdpmaskManager.WrapPacketConnServer(pktConn)
			if err != nil {
				pktConn.Close()
				return nil, errors.New("mask err").Base(err)
			}
			pktConn = newConn
		}
		if s.uplinkCounter != nil || s.downlinkCounter != nil {
			pktConn = &PacketCounterConnection{
				PacketConn:   pktConn,
				ReadCounter:  s.uplinkCounter,
				WriteCounter: s.downlinkCounter,
>>>>>>> upstream/main
			}
			pktConn = newConn
		}
<<<<<<< HEAD
		if s.uplinkCounter != nil || s.downlinkCounter != nil {
			pktConn = &PacketCounterConnection{
				PacketConn:   pktConn,
				ReadCounter:  s.uplinkCounter,
				WriteCounter: s.downlinkCounter,
>>>>>>> upstream/main
			}
		}
		return pktConn, nil
	}
	bind := &bind{
		listenFunc: listenFunc,
	}
=======
		return pktConn, nil
	}
	bind := &bind{
		listenFunc: listenFunc,
	}
>>>>>>> upstream/main
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Debug,
				Content:  fmt.Sprintf(format, args...),
			})
		},
		Errorf: func(format string, args ...any) {
			log.Record(&log.GeneralMessage{
				Severity: log.Severity_Error,
				Content:  fmt.Sprintf(format, args...),
			})
		},
	}
	dev := device.NewDevice(s.tun, bind, logger)
	var cfg strings.Builder
	cfg.WriteString("private_key=" + s.conf.SecretKey + "\n")
	s.users.Range(func(key, value any) bool {
		peer := value.(*protocol.MemoryUser).Account.(*MemoryAccount)
		cfg.WriteString("public_key=" + hex.EncodeToString(peer.Pub[:]) + "\n")
		for i := range peer.AllowedIPs {
			cfg.WriteString("allowed_ip=" + peer.AllowedIPs[i].String() + "\n")
		}
		if peer.PreSharedKey != "" {
			cfg.WriteString("preshared_key=" + peer.PreSharedKey + "\n")
		}
		if peer.KeepAlive != "" {
			cfg.WriteString("persistent_keepalive_interval=" + peer.KeepAlive + "\n")
		}
		return true
	})
	err := dev.IpcSet(cfg.String())
	if err != nil {
		return err
	}
	err = dev.Up()
	if err != nil {
		return err
	}
	s.dev = dev
	createForwarder(s.stack, s.HandleConnection)
	return nil
}

<<<<<<< HEAD
<<<<<<< HEAD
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
=======
func (s *Server) HandleConnection(conn net.Conn, dest net.Destination) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())

	remote := conn.RemoteAddr()
	if remote == nil {
		errors.LogError(context.Background(), "nil remote")
		return
	}

	var addr netip.Addr
	switch v := remote.(type) {
	case *net.TCPAddr:
		addr, _ = netip.AddrFromSlice(v.IP)
	case *net.UDPAddr:
		addr, _ = netip.AddrFromSlice(v.IP)
	default:
		errors.LogError(context.Background(), "invalid addr type ", reflect.TypeOf(v))
		return
	}

	user := s.GetUserByAddr(context.TODO(), addr)
	if user == nil {
		errors.LogError(context.Background(), "nil user form ", remote, " to ", dest)
		return
	}

	source := net.DestinationFromAddr(remote)
	inbound := session.Inbound{
		Name:          "wireguard",
		Tag:           s.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User:          user,
	}

	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: s.sniffingRequest,
	})
>>>>>>> upstream/main
=======
func (s *Server) HandleConnection(conn net.Conn, dest net.Destination) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())

	source := net.DestinationFromAddr(conn.RemoteAddr())
	inbound := session.Inbound{
		Name:          "wireguard",
		Tag:           s.tag,
		CanSpliceCopy: 3,
		Source:        source,
	}

	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: s.sniffingRequest,
	})
>>>>>>> upstream/main
	ctx = session.SubContextFromMuxInbound(ctx)

	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inbound.Source,
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
	})
	errors.LogInfo(ctx, "processing from ", source, " to ", dest)

<<<<<<< HEAD
<<<<<<< HEAD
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
=======
	link := &transport.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
		Writer: buf.NewWriter(conn),
	}
	if err := s.dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
>>>>>>> upstream/main
=======
	link := &transport.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
		Writer: buf.NewWriter(conn),
	}
	if err := s.dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogError(ctx, errors.New("connection closed").Base(err))
	}
>>>>>>> upstream/main
}

func ParseKey(str string) (*[32]byte, error) {
	slice, err := hex.DecodeString(str)
	if err != nil {
		return nil, err
	}
	if len(slice) != 32 {
		return nil, errors.New("len(slice) != 32")
	}
	return (*[32]byte)(slice), nil
}
