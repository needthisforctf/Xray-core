package wireguard

import (
	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/common/protocol"
)

// MemoryAccount is the in-memory form of a WireGuard peer credential.
type MemoryAccount struct {
	PublicKey    string
	PreSharedKey string
	AllowedIPs   []string
}

// Equals implements protocol.Account.
func (a *MemoryAccount) Equals(other protocol.Account) bool {
	b, ok := other.(*MemoryAccount)
	return ok && a.PublicKey == b.PublicKey
}

// ToProto implements protocol.Account.
func (a *MemoryAccount) ToProto() proto.Message {
	return &PeerConfig{
		PublicKey:    a.PublicKey,
		PreSharedKey: a.PreSharedKey,
		AllowedIps:   a.AllowedIPs,
	}
}

// AsAccount implements protocol.AsAccount, allowing PeerConfig to be used as
// a typed account in AddUserOperation. API callers use
// "@type": "xray.proxy.wireguard.PeerConfig" in their user JSON.
func (p *PeerConfig) AsAccount() (protocol.Account, error) {
	return &MemoryAccount{
		PublicKey:    p.PublicKey,
		PreSharedKey: p.PreSharedKey,
		AllowedIPs:   p.AllowedIps,
	}, nil
}
