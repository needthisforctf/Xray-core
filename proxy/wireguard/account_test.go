package wireguard

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// PeerConfig.AsAccount
// ---------------------------------------------------------------------------

func TestPeerConfigAsAccount(t *testing.T) {
	pc := &PeerConfig{
		PublicKey:    "pubkey1",
		PreSharedKey: "psk1",
		AllowedIps:   []string{"10.0.0.2/32", "10.0.0.3/32"},
	}

	acc, err := pc.AsAccount()
	require.NoError(t, err)

	ma, ok := acc.(*MemoryAccount)
	require.True(t, ok, "expected *MemoryAccount")

	assert.Equal(t, "pubkey1", ma.PublicKey)
	assert.Equal(t, "psk1", ma.PreSharedKey)
	assert.Equal(t, []string{"10.0.0.2/32", "10.0.0.3/32"}, ma.AllowedIPs)
}

func TestPeerConfigAsAccountEmpty(t *testing.T) {
	acc, err := (&PeerConfig{}).AsAccount()
	require.NoError(t, err)

	ma := acc.(*MemoryAccount)
	assert.Empty(t, ma.PublicKey)
	assert.Empty(t, ma.PreSharedKey)
	assert.Empty(t, ma.AllowedIPs)
}

// ---------------------------------------------------------------------------
// MemoryAccount.Equals
// ---------------------------------------------------------------------------

func TestMemoryAccountEquals(t *testing.T) {
	a := &MemoryAccount{PublicKey: "key1"}
	b := &MemoryAccount{PublicKey: "key1"}
	c := &MemoryAccount{PublicKey: "key2"}

	assert.True(t, a.Equals(b), "same public key should be equal")
	assert.False(t, a.Equals(c), "different public key should not be equal")
	assert.False(t, a.Equals(nil), "nil should not be equal")
}

func TestMemoryAccountEqualsWrongType(t *testing.T) {
	a := &MemoryAccount{PublicKey: "key1"}
	// Pass a different *MemoryAccount — same interface, different concrete key.
	other := &MemoryAccount{PublicKey: "different"}
	assert.False(t, a.Equals(other))
}

// ---------------------------------------------------------------------------
// MemoryAccount.ToProto round-trip
// ---------------------------------------------------------------------------

func TestMemoryAccountToProto(t *testing.T) {
	original := &MemoryAccount{
		PublicKey:    "pk",
		PreSharedKey: "psk",
		AllowedIPs:   []string{"192.168.0.1/24"},
	}

	msg := original.ToProto()
	pc, ok := msg.(*PeerConfig)
	require.True(t, ok, "ToProto should return *PeerConfig")

	assert.Equal(t, original.PublicKey, pc.PublicKey)
	assert.Equal(t, original.PreSharedKey, pc.PreSharedKey)
	assert.Equal(t, original.AllowedIPs, pc.AllowedIps)
}

// ---------------------------------------------------------------------------
// IPC helper functions
// ---------------------------------------------------------------------------

func TestBuildPeerIPC(t *testing.T) {
	t.Run("full peer", func(t *testing.T) {
		a := &MemoryAccount{
			PublicKey:    "pubkey1",
			PreSharedKey: "psk1",
			AllowedIPs:   []string{"10.0.0.2/32", "10.0.0.3/32"},
		}
		ipc := buildPeerIPC(a)
		assert.Contains(t, ipc, "public_key=pubkey1\n")
		assert.Contains(t, ipc, "preshared_key=psk1\n")
		assert.Contains(t, ipc, "allowed_ip=10.0.0.2/32\n")
		assert.Contains(t, ipc, "allowed_ip=10.0.0.3/32\n")
	})

	t.Run("no preshared key", func(t *testing.T) {
		a := &MemoryAccount{
			PublicKey:  "pubkey2",
			AllowedIPs: []string{"10.0.0.4/32"},
		}
		ipc := buildPeerIPC(a)
		assert.Contains(t, ipc, "public_key=pubkey2\n")
		assert.NotContains(t, ipc, "preshared_key")
		assert.Contains(t, ipc, "allowed_ip=10.0.0.4/32\n")
	})
}

func TestBuildRemovePeerIPC(t *testing.T) {
	ipc := buildRemovePeerIPC("somekey")
	assert.Equal(t, "public_key=somekey\nremove=true\n", ipc)
}

// ---------------------------------------------------------------------------
// parseFirstAddr
// ---------------------------------------------------------------------------

func TestParseFirstAddr(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{"10.0.0.2/32", "10.0.0.2", false},
		{"10.0.0.0/24", "10.0.0.0", false},
		{"10.0.0.5", "10.0.0.5", false},
		{"fd00::1/128", "fd00::1", false},
		{"not-an-ip", "", true},
	}

	for _, tc := range tests {
		addr, err := parseFirstAddr(tc.input)
		if tc.wantErr {
			assert.Error(t, err, "input %q should fail", tc.input)
		} else {
			require.NoError(t, err, "input %q", tc.input)
			assert.Equal(t, tc.want, addr.String())
		}
	}
}
