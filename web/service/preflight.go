package service

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
)

// Probe new local endpoints only. Existing Xray sockets remain bound during
// validation. Xray's own preflight checks configuration syntax, not bindability.
func checkNewListener(ib, old *model.Inbound) error {
	if !ib.Enable || strings.HasPrefix(ib.Listen, "@") || strings.HasPrefix(ib.Listen, "/") || ib.Port == 0 {
		return nil
	}
	if old != nil && old.Enable && old.Port == ib.Port && (old.Listen == ib.Listen || old.Listen == "" || old.Listen == "0.0.0.0" || old.Listen == "::") {
		return nil
	}
	if ib.Listen != "" && net.ParseIP(ib.Listen) == nil {
		return nil
	}
	var stream struct{ Network string }
	_ = json.Unmarshal([]byte(ib.StreamSettings), &stream)
	var settings struct{ Network string }
	_ = json.Unmarshal([]byte(ib.Settings), &settings)
	tcp, udp := true, false
	switch ib.Protocol {
	case model.WireGuard, model.Hysteria, model.Hysteria2:
		tcp, udp = false, true
	case model.Shadowsocks, model.Tunnel:
		tcp, udp = settings.Network != "udp", strings.Contains(settings.Network, "udp")
	case model.VLESS, model.VMESS, model.Trojan, model.HTTP, model.Mixed:
	default:
		return nil
	}
	if stream.Network == "kcp" || stream.Network == "quic" {
		tcp, udp = false, true
	}
	endpoint := net.JoinHostPort(ib.Listen, strconv.Itoa(ib.Port))
	if tcp {
		l, err := net.Listen("tcp", endpoint)
		if err != nil {
			return fmt.Errorf("tcp port %d unavailable: %w", ib.Port, err)
		}
		_ = l.Close()
	}
	if udp {
		l, err := net.ListenPacket("udp", endpoint)
		if err != nil {
			return fmt.Errorf("udp port %d unavailable: %w", ib.Port, err)
		}
		_ = l.Close()
	}
	return nil
}
