package sub

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"go.yaml.in/yaml/v3"
)

// Export only the selected device's client key. Never include the interface secret.
func (s *SubClashService) wireguardNode(ib *model.Inbound, peerID, host string) (string, error) {
	var wg struct {
		MTU       int
		SecretKey string
		Peers     []struct {
			PrivateKey, PublicKey, PreSharedKey string
			AllowedIPs                          []string
			KeepAlive                           int
		}
	}
	index, err := strconv.Atoi(peerID)
	if err != nil || json.Unmarshal([]byte(ib.Settings), &wg) != nil || index < 1 || index > len(wg.Peers) {
		return "", errors.New("invalid WireGuard peer")
	}
	peer := wg.Peers[index-1]
	public := func(key string) string {
		data, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			return ""
		}
		secret, err := ecdh.X25519().NewPrivateKey(data)
		if err != nil {
			return ""
		}
		return base64.StdEncoding.EncodeToString(secret.PublicKey().Bytes())
	}
	serverKey, clientKey := public(wg.SecretKey), public(peer.PrivateKey)
	if serverKey == "" || clientKey == "" || peer.PublicKey != clientKey {
		return "", errors.New("missing or mismatched WireGuard key")
	}
	resolver := *s.SubService
	resolver.address = host
	proxy := map[string]any{"type": "wireguard", "name": fmt.Sprintf("%s-%d", ib.Remark, index), "server": strings.Trim(resolver.resolveInboundAddress(ib), "[]"), "port": ib.Port, "udp": true, "private-key": peer.PrivateKey, "public-key": serverKey}
	if peer.PreSharedKey != "" {
		proxy["pre-shared-key"] = peer.PreSharedKey
	}
	if wg.MTU > 0 {
		proxy["mtu"] = wg.MTU
	}
	if peer.KeepAlive > 0 {
		proxy["persistent-keepalive"] = peer.KeepAlive
	}
	for _, item := range peer.AllowedIPs {
		addr, _, _ := strings.Cut(item, "/")
		ip, err := netip.ParseAddr(addr)
		if err != nil || ip.IsUnspecified() {
			continue
		}
		field := "ip"
		if ip.Is6() {
			field = "ipv6"
		}
		if proxy[field] == nil {
			proxy[field] = ip.String()
		}
	}
	if proxy["ip"] == nil && proxy["ipv6"] == nil {
		return "", errors.New("missing peer address")
	}
	b, err := yaml.Marshal(map[string]any{"proxies": []map[string]any{proxy}})
	return string(b), err
}
