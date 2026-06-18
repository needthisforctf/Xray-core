package wireguard

import (
	"context"
	goerrors "errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
<<<<<<< HEAD
<<<<<<< HEAD
=======
	"syscall"
>>>>>>> upstream/main
=======
	"syscall"
>>>>>>> upstream/main

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"golang.zx2c4.com/wireguard/conn"
)

<<<<<<< HEAD
<<<<<<< HEAD
type netReadInfo struct {
	buff     *buf.Buffer
	endpoint conn.Endpoint
}

// reduce duplicated code
const bindReadQueueSize = 8192

type netBind struct {
	dns       dns.Client
	dnsOption dns.IPOption

	workers   int
	readQueue chan *netReadInfo
	closedCh  chan struct{}
	mu        sync.Mutex
}

func (bind *netBind) ensureReadQueue() {
	if bind.readQueue == nil {
		bind.readQueue = make(chan *netReadInfo, bindReadQueueSize)
	}
}

// SetMark implements conn.Bind
func (bind *netBind) SetMark(mark uint32) error {
	return nil
}

// ParseEndpoint implements conn.Bind
func (n *netBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ipStr, port, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}

	addr := net.ParseAddress(ipStr)
	if addr.Family() == net.AddressFamilyDomain {
		ips, _, err := n.dns.LookupIP(addr.Domain(), n.dnsOption)
		if err != nil {
			return nil, err
		} else if len(ips) == 0 {
			return nil, dns.ErrEmptyResponse
		}
		addr = net.IPAddress(ips[0])
	}

	dst := net.Destination{
		Address: addr,
		Port:    net.Port(portNum),
		Network: net.Network_UDP,
	}

	return &netEndpoint{
		dst: dst,
	}, nil
}
=======
=======
>>>>>>> upstream/main
type bind struct {
	resolveFunc func(host string) (net.IP, error)
	listenFunc  func() (net.PacketConn, error)
	downFunc    func() error
	reserved    []byte
<<<<<<< HEAD
>>>>>>> upstream/main
=======
>>>>>>> upstream/main

	net.PacketConn
	closeCh chan struct{}
	mu      sync.Mutex
}

<<<<<<< HEAD
<<<<<<< HEAD
// Open implements conn.Bind
func (bind *netBind) Open(uport uint16) ([]conn.ReceiveFunc, uint16, error) {
	bind.mu.Lock()
	bind.ensureReadQueue()
	if bind.closedCh == nil {
		bind.closedCh = make(chan struct{})
	}
	closedCh := bind.closedCh
	bind.mu.Unlock()
	errors.LogDebug(context.Background(), "bind opened")

	fun := func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
		select {
		case r := <-bind.readQueue:
			sizes[0], eps[0] = copy(bufs[0], r.buff.Bytes()), r.endpoint
			r.buff.Release()
			return 1, nil
		case <-closedCh:
			errors.LogDebug(context.Background(), "recv func closed")
			return 0, gonet.ErrClosed
		}
	}
	workers := bind.workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers <= 0 {
		workers = 1
	}
	arr := make([]conn.ReceiveFunc, workers)
	for i := 0; i < workers; i++ {
		arr[i] = fun
=======
func (b *bind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.PacketConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
>>>>>>> upstream/main
=======
func (b *bind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.PacketConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
>>>>>>> upstream/main
	}

	c, err := b.listenFunc()
	if err != nil {
		return nil, 0, err
	}
	b.PacketConn = c
	ch := make(chan struct{})
	b.closeCh = ch

	return []conn.ReceiveFunc{
		func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
			for {
				n, addr, err := c.ReadFrom(bufs[0])
				if err != nil {
					if goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
						select {
						case <-ch:
						default:
							errors.LogErrorInner(context.Background(), err, "unexpected closed")
							if b.downFunc != nil {
								go func() {
									common.Must(b.downFunc())
								}()
							}
						}
						return 0, net.ErrClosed
					}
					errors.LogErrorInner(context.Background(), err, "bind recv err")
					continue
				}
				if n > 3 {
					bufs[0][1] = 0
					bufs[0][2] = 0
					bufs[0][3] = 0
				}
				sizes[0] = n
				eps[0] = &conn.StdNetEndpoint{AddrPort: addr.(*net.UDPAddr).AddrPort()}
				return 1, nil
			}
		},
	}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

<<<<<<< HEAD
<<<<<<< HEAD
// Close implements conn.Bind
func (bind *netBind) Close() error {
	bind.mu.Lock()
	defer bind.mu.Unlock()
	errors.LogDebug(context.Background(), "bind closed")
	if bind.closedCh != nil {
		close(bind.closedCh)
		bind.closedCh = nil
=======
=======
>>>>>>> upstream/main
func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.PacketConn != nil {
		close(b.closeCh)
		_ = b.PacketConn.Close()
		b.PacketConn = nil
<<<<<<< HEAD
>>>>>>> upstream/main
=======
>>>>>>> upstream/main
	}
	return nil
}

<<<<<<< HEAD
<<<<<<< HEAD
type netBindClient struct {
	netBind

	ctx      context.Context
	dialer   internet.Dialer
	reserved []byte
}

func (bind *netBindClient) connectTo(endpoint *netEndpoint) error {
	c, err := bind.dialer.Dial(bind.ctx, endpoint.dst)
	if err != nil {
		return err
	}
	endpoint.conn = c

	go func() {
		for {
			buff := buf.NewWithSize(device.MaxMessageSize)
			n, err := buff.ReadFrom(c)

			if err != nil {
				buff.Release()
				endpoint.conn = nil
				c.Close()
				return
			}

			rawBytes := buff.Bytes()
			if n > 3 {
				rawBytes[1] = 0
				rawBytes[2] = 0
				rawBytes[3] = 0
			}

			select {
			case bind.readQueue <- &netReadInfo{
				buff:     buff,
				endpoint: endpoint,
			}:
			case <-bind.closedCh:
				buff.Release()
				endpoint.conn = nil
				c.Close()
				return
			}
		}
	}()

=======
func (b *bind) SetMark(mark uint32) error {
>>>>>>> upstream/main
=======
func (b *bind) SetMark(mark uint32) error {
>>>>>>> upstream/main
	return nil
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
	b.mu.Lock()
	c := b.PacketConn
	b.mu.Unlock()

	if c == nil {
		return syscall.EAFNOSUPPORT
	}

	for i := range bufs {
		if len(bufs[i]) > 3 && len(b.reserved) == 3 {
			bufs[i][1] = b.reserved[0]
			bufs[i][2] = b.reserved[1]
			bufs[i][3] = b.reserved[2]
		}
		_, err = c.WriteTo(bufs[i], net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort))
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "bind send err")
			break
		}
	}
	return err
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.resolveFunc == nil {
		e, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, err
		}
		return &conn.StdNetEndpoint{
			AddrPort: e,
		}, nil
	}
<<<<<<< HEAD
<<<<<<< HEAD
	return nil
}

type netBindServer struct {
	netBind
	sendConns sync.Map // client UDP addr string -> reply conn
}

func (bind *netBindServer) trackConn(addr string, c gonet.Conn) {
	if c != nil {
		bind.sendConns.Store(addr, c)
	}
}

func (bind *netBindServer) untrackConn(addr string) {
	bind.sendConns.Delete(addr)
}

func (bind *netBindServer) lookupConn(addr string) gonet.Conn {
	if v, ok := bind.sendConns.Load(addr); ok {
		return v.(gonet.Conn)
	}
	return nil
}

func (bind *netBindServer) Send(buff [][]byte, endpoint conn.Endpoint) error {
	nend, ok := endpoint.(*netEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}

	addr := nend.dst.NetAddr()
	// wireguard-go keeps a copy of the endpoint; nend.conn may point at a closed
	// udpWorker session while the tracked conn was refreshed by a new Process().
	replyConn := bind.lookupConn(addr)
	if replyConn == nil {
		replyConn = nend.conn
	}
	if replyConn == nil {
		errors.LogInfo(context.Background(), "wireguard send: no conn for ", addr)
		return errors.New("peer closed")
	}

	var err error
	for _, buff := range buff {
		n, writeErr := replyConn.Write(buff)
		if writeErr != nil {
			if alt := bind.lookupConn(addr); alt != nil && alt != replyConn {
				replyConn = alt
				n, writeErr = replyConn.Write(buff)
			}
		}
		if writeErr != nil {
			errors.LogInfo(context.Background(), "wireguard send failed to ", addr, ": ", writeErr)
			return writeErr
		}
		if n != len(buff) {
			errors.LogInfo(context.Background(), "wireguard short write to ", addr, ": ", n, " vs ", len(buff))
		}
=======
	host, sport, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil {
		return nil, err
	}
	if port < 0 || port > 65535 {
		return nil, errors.New("invalid port " + sport)
>>>>>>> upstream/main
	}
	ip, err := b.resolveFunc(host)
	if err != nil {
		return nil, err
	}
=======
	host, sport, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil {
		return nil, err
	}
	if port < 0 || port > 65535 {
		return nil, errors.New("invalid port " + sport)
	}
	ip, err := b.resolveFunc(host)
	if err != nil {
		return nil, err
	}
>>>>>>> upstream/main
	addr, _ := netip.AddrFromSlice(ip)
	return &conn.StdNetEndpoint{
		AddrPort: netip.AddrPortFrom(addr, uint16(port)),
	}, nil
}

func (b *bind) BatchSize() int {
	return 1
}
