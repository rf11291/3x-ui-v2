package sub

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"go.yaml.in/yaml/v3"
)

// SingleClash renders one account without querying subscriptions (a sub ID can
// span many clients). The result is ready to paste into a Clash proxies list.
func SingleClash(ib *model.Inbound, email, host string, endpoint int) (string, error) {
	var settings service.SettingService
	remark, err := settings.GetRemarkModel()
	if err != nil {
		return "", err
	}
	return NewSubClashService(NewSubService(false, remark)).single(ib, email, host, endpoint)
}

func (s *SubClashService) single(ib *model.Inbound, email, host string, endpoint int) (string, error) {
	if ib.Protocol == model.WireGuard {
		return s.wireguardNode(ib, email, host)
	}
	clients, err := s.inboundService.GetClients(ib)
	if err != nil {
		return "", err
	}
	var client model.Client
	if len(clients) == 0 && ib.Protocol == model.Shadowsocks && email == "" {
		// Single-user ChaCha20 has only a server key.
	} else {
		idx := findClientIndex(clients, email)
		if idx < 0 || email == "" {
			return "", errors.New("select a client")
		}
		client = clients[idx]
	}
	proxies := s.proxiesForEndpoint(ib, client, host, endpoint)
	if endpoint < 0 || len(proxies) != 1 {
		return "", errors.New("unsupported Clash transport, missing endpoint or invalid credentials")
	}
	nameProxies(proxies)
	return marshalSingleProxy(proxies[0])
}

// Keep name first even when a protocol adds alphabetically earlier fields.
// Let the YAML encoder handle quoting, multiline values and nested options.
func marshalSingleProxy(proxy map[string]any) (string, error) {
	type entry struct {
		Name   string         `yaml:"name"`
		Fields map[string]any `yaml:",inline"`
	}
	fields := maps.Clone(proxy)
	delete(fields, "name")
	data, err := yaml.Marshal([]entry{{Name: proxy["name"].(string), Fields: fields}})
	return string(data), err
}

func nameProxies(proxies []map[string]any) {
	used := map[string]bool{"DIRECT": true, "PROXY": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "GLOBAL": true, "COMPATIBLE": true}
	counts := map[string]int{}
	for _, p := range proxies {
		base, _ := p["name"].(string)
		base = strings.TrimSpace(base)
		if base == "" {
			base = fmt.Sprintf("%s-%d", p["type"], p["port"])
		}
		name := base
		for used[name] {
			counts[base]++
			name = fmt.Sprintf("%s (%d)", base, counts[base]+1)
		}
		used[name] = true
		p["name"] = name
	}
}
