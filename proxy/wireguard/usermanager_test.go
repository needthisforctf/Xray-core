package wireguard

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/conn"
	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// ---------------------------------------------------------------------------
// mockTunnel — a Tunnel that records IpcSet calls and can inject errors.
// ---------------------------------------------------------------------------

type mockTunnel struct {
	ipcCalls []string
	ipcErr   error
}

func (m *mockTunnel) BuildDevice(_ string, _ conn.Bind) error { return nil }

func (m *mockTunnel) IpcSet(ipc string) error {
	m.ipcCalls = append(m.ipcCalls, ipc)
	return m.ipcErr
}

func (m *mockTunnel) DialContextTCPAddrPort(_ context.Context, _ netip.AddrPort) (net.Conn, error) {
	return nil, nil
}

func (m *mockTunnel) DialUDPAddrPort(_, _ netip.AddrPort) (net.Conn, error) {
	return nil, nil
}

func (m *mockTunnel) Close() error { return nil }

// ---------------------------------------------------------------------------
// newTestServer creates a Server with a mock tunnel, optionally pre-seeded
// with static peers (mirrors the logic in NewServer).
// ---------------------------------------------------------------------------

func newTestServer(staticPeers []*PeerConfig) (*Server, *mockTunnel) {
	mock := &mockTunnel{}
	s := &Server{tun: mock}
	for _, p := range staticPeers {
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
		s.peers.Store(p.PublicKey, mu)
		s.peerCount.Add(1)
		for _, cidr := range p.AllowedIps {
			if addr, err := parseFirstAddr(cidr); err == nil {
				s.peersByIP.Store(addr, mu)
			}
		}
	}
	return s, mock
}

func memUser(email, pubkey, psk string, ips ...string) *protocol.MemoryUser {
	return &protocol.MemoryUser{
		Email: email,
		Account: &MemoryAccount{
			PublicKey:    pubkey,
			PreSharedKey: psk,
			AllowedIPs:   ips,
		},
	}
}

// ---------------------------------------------------------------------------
// Static peer seeding
// ---------------------------------------------------------------------------

func TestStaticPeersSeededAtStartup(t *testing.T) {
	s, _ := newTestServer([]*PeerConfig{
		{PublicKey: "pk1", AllowedIps: []string{"10.0.0.2/32"}},
		{PublicKey: "pk2", AllowedIps: []string{"10.0.0.3/32"}},
	})

	assert.Equal(t, int64(2), s.GetUsersCount(context.Background()))

	u := s.GetUser(context.Background(), "pk1")
	require.NotNil(t, u)
	assert.Equal(t, "pk1", u.Account.(*MemoryAccount).PublicKey)

	// peersByIP populated
	addr, _ := netip.ParseAddr("10.0.0.2")
	v, ok := s.peersByIP.Load(addr)
	require.True(t, ok)
	assert.Equal(t, "pk1", v.(*protocol.MemoryUser).Account.(*MemoryAccount).PublicKey)
}

// ---------------------------------------------------------------------------
// AddUser
// ---------------------------------------------------------------------------

func TestAddUser(t *testing.T) {
	s, mock := newTestServer(nil)
	u := memUser("alice", "pk-alice", "psk", "10.0.0.2/32")

	err := s.AddUser(context.Background(), u)
	require.NoError(t, err)

	// IpcSet called once with the peer IPC
	require.Len(t, mock.ipcCalls, 1)
	assert.Contains(t, mock.ipcCalls[0], "public_key=pk-alice\n")
	assert.Contains(t, mock.ipcCalls[0], "preshared_key=psk\n")
	assert.Contains(t, mock.ipcCalls[0], "allowed_ip=10.0.0.2/32\n")

	// peers map updated
	got := s.GetUser(context.Background(), "alice")
	require.NotNil(t, got)
	assert.Equal(t, "alice", got.Email)
	assert.Equal(t, int64(1), s.GetUsersCount(context.Background()))

	// peersByIP populated
	addr, _ := netip.ParseAddr("10.0.0.2")
	v, ok := s.peersByIP.Load(addr)
	require.True(t, ok)
	assert.Equal(t, "alice", v.(*protocol.MemoryUser).Email)
}

func TestAddUserFallsBackToPubKeyWhenEmailEmpty(t *testing.T) {
	s, _ := newTestServer(nil)
	u := memUser("", "pk-nomail", "", "10.0.0.5/32")

	err := s.AddUser(context.Background(), u)
	require.NoError(t, err)

	got := s.GetUser(context.Background(), "pk-nomail")
	require.NotNil(t, got, "should be retrievable by public key when email is empty")
}

func TestAddUserDuplicate(t *testing.T) {
	s, _ := newTestServer(nil)
	u := memUser("alice", "pk-alice", "", "10.0.0.2/32")

	require.NoError(t, s.AddUser(context.Background(), u))
	err := s.AddUser(context.Background(), u)
	assert.Error(t, err, "adding same email twice should fail")
}

func TestAddUserWrongAccountType(t *testing.T) {
	s, _ := newTestServer(nil)
	u := &protocol.MemoryUser{
		Email:   "alice",
		Account: &MemoryAccount{PublicKey: "pk"}, // correct type
	}
	// Swap in a wrong account type
	u.Account = wrongAccount{}
	err := s.AddUser(context.Background(), u)
	assert.Error(t, err)
}

func TestAddUserIpcError(t *testing.T) {
	s, mock := newTestServer(nil)
	mock.ipcErr = assert.AnError

	err := s.AddUser(context.Background(), memUser("alice", "pk", "", "10.0.0.2/32"))
	assert.Error(t, err)
	// User should not be stored when IpcSet fails
	assert.Nil(t, s.GetUser(context.Background(), "alice"))
	assert.Equal(t, int64(0), s.GetUsersCount(context.Background()))
}

// wrongAccount satisfies protocol.Account but is not *MemoryAccount.
type wrongAccount struct{}

func (wrongAccount) Equals(protocol.Account) bool { return false }
func (wrongAccount) ToProto() proto.Message        { return nil }

// ---------------------------------------------------------------------------
// RemoveUser
// ---------------------------------------------------------------------------

func TestRemoveUser(t *testing.T) {
	s, mock := newTestServer(nil)
	require.NoError(t, s.AddUser(context.Background(), memUser("alice", "pk-alice", "", "10.0.0.2/32")))
	mock.ipcCalls = nil // reset after AddUser

	err := s.RemoveUser(context.Background(), "alice")
	require.NoError(t, err)

	// IpcSet called with remove=true
	require.Len(t, mock.ipcCalls, 1)
	assert.Equal(t, "public_key=pk-alice\nremove=true\n", mock.ipcCalls[0])

	// peers map cleaned up
	assert.Nil(t, s.GetUser(context.Background(), "alice"))
	assert.Equal(t, int64(0), s.GetUsersCount(context.Background()))

	// peersByIP cleaned up
	addr, _ := netip.ParseAddr("10.0.0.2")
	_, ok := s.peersByIP.Load(addr)
	assert.False(t, ok)
}

func TestRemoveUserNotFound(t *testing.T) {
	s, _ := newTestServer(nil)
	err := s.RemoveUser(context.Background(), "nobody")
	assert.Error(t, err)
}

// ---------------------------------------------------------------------------
// GetUser / GetUsers / GetUsersCount
// ---------------------------------------------------------------------------

func TestGetUserNotFound(t *testing.T) {
	s, _ := newTestServer(nil)
	assert.Nil(t, s.GetUser(context.Background(), "nobody"))
}

func TestGetUsers(t *testing.T) {
	s, _ := newTestServer(nil)
	require.NoError(t, s.AddUser(context.Background(), memUser("alice", "pk1", "", "10.0.0.2/32")))
	require.NoError(t, s.AddUser(context.Background(), memUser("bob", "pk2", "", "10.0.0.3/32")))

	users := s.GetUsers(context.Background())
	assert.Len(t, users, 2)

	emails := map[string]bool{}
	for _, u := range users {
		emails[u.Email] = true
	}
	assert.True(t, emails["alice"])
	assert.True(t, emails["bob"])
}

func TestGetUsersCount(t *testing.T) {
	s, _ := newTestServer(nil)
	assert.Equal(t, int64(0), s.GetUsersCount(context.Background()))

	require.NoError(t, s.AddUser(context.Background(), memUser("a", "pk1", "", "10.0.0.2/32")))
	assert.Equal(t, int64(1), s.GetUsersCount(context.Background()))

	require.NoError(t, s.AddUser(context.Background(), memUser("b", "pk2", "", "10.0.0.3/32")))
	assert.Equal(t, int64(2), s.GetUsersCount(context.Background()))

	require.NoError(t, s.RemoveUser(context.Background(), "a"))
	assert.Equal(t, int64(1), s.GetUsersCount(context.Background()))
}

// ---------------------------------------------------------------------------
// peersByIP lookup (used by forwardConnection to tag sessions)
// ---------------------------------------------------------------------------

func TestPeersByIPLookup(t *testing.T) {
	s, _ := newTestServer(nil)
	u := memUser("alice", "pk-alice", "", "10.0.0.2/32")
	require.NoError(t, s.AddUser(context.Background(), u))

	addr, _ := netip.ParseAddr("10.0.0.2")
	v, ok := s.peersByIP.Load(addr)
	require.True(t, ok, "peersByIP should contain the peer's IP")
	assert.Equal(t, "alice", v.(*protocol.MemoryUser).Email)

	// After removal the IP entry should be gone
	require.NoError(t, s.RemoveUser(context.Background(), "alice"))
	_, ok = s.peersByIP.Load(addr)
	assert.False(t, ok, "peersByIP should be cleaned up after removal")
}
