package sub

import (
	"fmt"
	"strings"

	"github.com/goccy/go-json"
	"go.yaml.in/yaml/v3"
	"strconv"

	"github.com/mhsanaei/3x-ui/v2/database/model"
	"github.com/mhsanaei/3x-ui/v2/logger"
	"github.com/mhsanaei/3x-ui/v2/web/service"
	"github.com/mhsanaei/3x-ui/v2/xray"
)

type SubClashService struct {
	inboundService service.InboundService
	SubService     *SubService
}

type ClashConfig struct {
	MixedPort   int              `yaml:"mixed-port"`
	AllowLAN    bool             `yaml:"allow-lan"`
	BindAddress string           `yaml:"bind-address"`
	Mode        string           `yaml:"mode"`
	LogLevel    string           `yaml:"log-level"`
	IPv6        bool             `yaml:"ipv6"`
	DNS         ClashDNSConfig   `yaml:"dns"`
	Proxies     []map[string]any `yaml:"proxies"`
	ProxyGroups []map[string]any `yaml:"proxy-groups"`
	Rules       []string         `yaml:"rules"`
}

type ClashDNSConfig struct {
	Enable                bool     `yaml:"enable"`
	Listen                string   `yaml:"listen"`
	IPv6                  bool     `yaml:"ipv6"`
	EnhancedMode          string   `yaml:"enhanced-mode"`
	DefaultNameserver     []string `yaml:"default-nameserver"`
	Nameserver            []string `yaml:"nameserver"`
	ProxyServerNameserver []string `yaml:"proxy-server-nameserver"`
}

func NewSubClashService(subService *SubService) *SubClashService {
	return &SubClashService{SubService: subService}
}

func (s *SubClashService) GetClash(subId string, host string) (string, string, error) {
	inbounds, err := s.SubService.getInboundsBySubId(subId)
	if err != nil || len(inbounds) == 0 {
		return "", "", err
	}

	var traffic xray.ClientTraffic
	var clientTraffics []xray.ClientTraffic
	var proxies []map[string]any

	for _, inbound := range inbounds {
		clients, err := s.inboundService.GetClients(inbound)
		if err != nil {
			logger.Error("SubClashService - GetClients: Unable to get clients from inbound")
		}
		if clients == nil {
			continue
		}
		for _, client := range clients {
			if client.SubID == subId {
				clientTraffics = append(clientTraffics, s.SubService.getClientTraffics(inbound.ClientStats, client.Email))
				proxies = append(proxies, s.getProxies(inbound, client, host)...)
			}
		}
	}

	if len(proxies) == 0 {
		return "", "", nil
	}

	for index, clientTraffic := range clientTraffics {
		if index == 0 {
			traffic.Up = clientTraffic.Up
			traffic.Down = clientTraffic.Down
			traffic.Total = clientTraffic.Total
			if clientTraffic.ExpiryTime > 0 {
				traffic.ExpiryTime = clientTraffic.ExpiryTime
			}
		} else {
			traffic.Up += clientTraffic.Up
			traffic.Down += clientTraffic.Down
			if traffic.Total == 0 || clientTraffic.Total == 0 {
				traffic.Total = 0
			} else {
				traffic.Total += clientTraffic.Total
			}
			if clientTraffic.ExpiryTime != traffic.ExpiryTime {
				traffic.ExpiryTime = 0
			}
		}
	}

	nameProxies(proxies)
	proxyNames := make([]string, 0, len(proxies)+1)
	for _, proxy := range proxies {
		if name, ok := proxy["name"].(string); ok && name != "" {
			proxyNames = append(proxyNames, name)
		}
	}
	proxyNames = append(proxyNames, "DIRECT")

	config := ClashConfig{
		MixedPort:   7890,
		AllowLAN:    false,
		BindAddress: "127.0.0.1",
		Mode:        "rule",
		LogLevel:    "info",
		IPv6:        false,
		DNS: ClashDNSConfig{
			Enable:                true,
			Listen:                "127.0.0.1:1053",
			IPv6:                  false,
			EnhancedMode:          "redir-host",
			DefaultNameserver:     []string{"223.5.5.5", "119.29.29.29"},
			Nameserver:            []string{"https://1.1.1.1/dns-query#PROXY", "https://8.8.8.8/dns-query#PROXY"},
			ProxyServerNameserver: []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"},
		},
		Proxies: proxies,
		ProxyGroups: []map[string]any{{
			"name":    "PROXY",
			"type":    "select",
			"proxies": proxyNames,
		}},
		Rules: []string{
			"DOMAIN,localhost,DIRECT",
			"DOMAIN-SUFFIX,lan,DIRECT",
			"DOMAIN-SUFFIX,local,DIRECT",
			"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
			"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
			"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
			"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
			"MATCH,PROXY",
		},
	}

	finalYAML, err := yaml.Marshal(config)
	if err != nil {
		return "", "", err
	}

	header := fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", traffic.Up, traffic.Down, traffic.Total, traffic.ExpiryTime/1000)
	return string(finalYAML), header, nil
}

func (s *SubClashService) getProxies(inbound *model.Inbound, client model.Client, host string) []map[string]any {
	return s.proxiesForEndpoint(inbound, client, host, -1)
}

func (s *SubClashService) proxiesForEndpoint(inbound *model.Inbound, client model.Client, host string, index int) []map[string]any {
	if strings.HasPrefix(inbound.Listen, "@") {
		copyIB := *inbound
		var err error
		copyIB.Listen, copyIB.Port, copyIB.StreamSettings, err = s.SubService.getFallbackMaster(inbound.Listen, inbound.StreamSettings)
		if err != nil || copyIB.Port == 0 {
			return nil
		}
		inbound = &copyIB
	}
	stream := s.streamData(inbound.StreamSettings)
	if stream == nil && inbound.StreamSettings != "" {
		return nil
	}
	if stream == nil {
		stream = map[string]any{}
	}
	externalProxies, _ := stream["externalProxy"].([]any)
	if len(externalProxies) == 0 {
		resolver := *s.SubService
		resolver.address = host
		externalProxies = []any{map[string]any{"dest": resolver.resolveInboundAddress(inbound), "port": inbound.Port}}
	}
	delete(stream, "externalProxy")

	proxies := make([]map[string]any, 0, len(externalProxies))
	for i, ep := range externalProxies {
		if index >= 0 && i != index {
			continue
		}
		extPrxy, ok := ep.(map[string]any)
		if !ok {
			continue
		}
		workingInbound := *inbound
		dest, _ := extPrxy["dest"].(string)
		workingInbound.Listen = strings.Trim(strings.TrimSpace(dest), "[]")
		port, err := strconv.Atoi(fmt.Sprint(extPrxy["port"]))
		if err != nil || port < 1 || port > 65535 || workingInbound.Listen == "" || strings.ContainsAny(workingInbound.Listen, " /@?#\r\n\t") {
			continue
		}
		workingInbound.Port = port
		workingStream := cloneMap(stream)
		force, _ := extPrxy["forceTls"].(string)
		switch force {
		case "tls":
			if workingStream["security"] != "tls" {
				workingStream["security"] = "tls"
				workingStream["tlsSettings"] = map[string]any{}
			}
		case "none":
			if workingStream["security"] != "none" {
				workingStream["security"] = "none"
				delete(workingStream, "tlsSettings")
				delete(workingStream, "realitySettings")
			}
		}

		remark, _ := extPrxy["remark"].(string)
		proxy := s.buildProxy(&workingInbound, client, workingStream, remark)
		if len(proxy) > 0 {
			proxies = append(proxies, proxy)
		}
	}
	return proxies
}

func (s *SubClashService) buildProxy(inbound *model.Inbound, client model.Client, stream map[string]any, extraRemark string) map[string]any {
	// Hysteria has its own transport + TLS model, applyTransport /
	// applySecurity don't fit. IsHysteria also covers the literal
	// "hysteria2" protocol string (#4081).
	if model.IsHysteria(inbound.Protocol) {
		if client.Auth == "" {
			return nil
		}
		return s.buildHysteriaProxy(inbound, client, extraRemark)
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
	}

	network, _ := stream["network"].(string)
	if network == "raw" || network == "" {
		network = "tcp"
	}
	security, _ := stream["security"].(string)
	if mask, ok := stream["finalmask"].(map[string]any); ok {
		for _, kind := range []string{"tcp", "udp"} {
			if entries, _ := mask[kind].([]any); len(entries) > 0 {
				return nil
			}
		}
	}
	if network == "xhttp" && inbound.Protocol != model.VLESS {
		return nil
	}
	if inbound.Protocol == model.Trojan && (client.Password == "" || (security != "tls" && security != "reality")) {
		return nil
	}
	if (inbound.Protocol == model.VLESS || inbound.Protocol == model.VMESS) && client.ID == "" {
		return nil
	}
	if !s.applyTransport(proxy, network, stream) {
		return nil
	}

	switch inbound.Protocol {
	case model.VMESS:
		proxy["type"] = "vmess"
		proxy["uuid"] = client.ID
		proxy["alterId"] = 0
		cipher := client.Security
		if cipher == "" {
			cipher = "auto"
		}
		proxy["cipher"] = cipher
	case model.VLESS:
		proxy["type"] = "vless"
		proxy["uuid"] = client.ID
		if client.Flow != "" && network == "tcp" {
			proxy["flow"] = strings.TrimSuffix(client.Flow, "-udp443")
		}
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		if encryption, ok := inboundSettings["encryption"].(string); ok && encryption != "" {
			proxy["encryption"] = encryption
		}
	case model.Trojan:
		proxy["type"] = "trojan"
		proxy["password"] = client.Password
	case model.Shadowsocks:
		proxy["type"] = "ss"
		proxy["password"] = client.Password
		var inboundSettings map[string]any
		json.Unmarshal([]byte(inbound.Settings), &inboundSettings)
		method, _ := inboundSettings["method"].(string)
		if method == "" {
			return nil
		}
		proxy["cipher"] = method
		if network != "tcp" || (security != "" && security != "none") {
			return nil
		}
		delete(proxy, "network")
		if size := xray.SSKeySize(method); size > 0 {
			server, _ := inboundSettings["password"].(string)
			server = xray.NormalizeShadowsocksPassword(method, server)
			if !xray.ValidSSKey(method, server) {
				return nil
			}
			if strings.Contains(method, "chacha20") {
				proxy["password"] = server
			} else {
				key := xray.NormalizeShadowsocksPassword(method, client.Password)
				if !xray.ValidSSKey(method, key) {
					return nil
				}
				proxy["password"] = server + ":" + key
			}
		} else if client.Password == "" || strings.HasPrefix(method, "2022") {
			return nil
		}
		if inboundSettings["network"] == "tcp" {
			proxy["udp"] = false
		}
		return proxy
	default:
		return nil
	}

	if !s.applySecurity(proxy, security, stream) {
		return nil
	}

	return proxy
}

// buildHysteriaProxy produces a mihomo-compatible Clash entry for a
// Hysteria (v1) or Hysteria2 inbound. It reads `inbound.StreamSettings`
// directly instead of going through streamData/tlsData, because those
// helpers prune fields (like `allowInsecure` / the salamander obfs
// block) that the hysteria proxy wants preserved.
func (s *SubClashService) buildHysteriaProxy(inbound *model.Inbound, client model.Client, extraRemark string) map[string]any {
	var inboundSettings map[string]any
	_ = json.Unmarshal([]byte(inbound.Settings), &inboundSettings)

	proxyType := "hysteria2"
	authKey := "password"
	if v, ok := inboundSettings["version"].(float64); ok && int(v) == 1 {
		proxyType = "hysteria"
		authKey = "auth-str"
	}

	proxy := map[string]any{
		"name":   s.SubService.genRemark(inbound, client.Email, extraRemark),
		"type":   proxyType,
		"server": inbound.Listen,
		"port":   inbound.Port,
		"udp":    true,
		authKey:  client.Auth,
	}

	var rawStream map[string]any
	_ = json.Unmarshal([]byte(inbound.StreamSettings), &rawStream)

	// TLS details — hysteria always uses TLS.
	if tlsSettings, ok := rawStream["tlsSettings"].(map[string]any); ok {
		if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
			proxy["sni"] = serverName
		}
		if alpnList, ok := tlsSettings["alpn"].([]any); ok && len(alpnList) > 0 {
			out := make([]string, 0, len(alpnList))
			for _, a := range alpnList {
				if s, ok := a.(string); ok && s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				proxy["alpn"] = out
			}
		}
		if inner, ok := tlsSettings["settings"].(map[string]any); ok {
			if insecure, ok := inner["allowInsecure"].(bool); ok && insecure {
				proxy["skip-cert-verify"] = true
			}
			if fp, ok := inner["fingerprint"].(string); ok && fp != "" {
				proxy["client-fingerprint"] = fp
			}
		}
	}

	// Salamander obfs (Hysteria2). Read the same finalmask.udp[salamander]
	// block the subscription link generator uses.
	if finalmask, ok := rawStream["finalmask"].(map[string]any); ok {
		if udpMasks, ok := finalmask["udp"].([]any); ok {
			for _, m := range udpMasks {
				mask, _ := m.(map[string]any)
				if mask == nil || mask["type"] != "salamander" {
					continue
				}
				settings, _ := mask["settings"].(map[string]any)
				if pw, ok := settings["password"].(string); ok && pw != "" {
					proxy["obfs"] = "salamander"
					proxy["obfs-password"] = pw
					break
				}
			}
		}
	}

	return proxy
}

func (s *SubClashService) applyTransport(proxy map[string]any, network string, stream map[string]any) bool {
	switch network {
	case "", "tcp":
		proxy["network"] = "tcp"
		tcp, _ := stream["tcpSettings"].(map[string]any)
		if tcp != nil {
			header, _ := tcp["header"].(map[string]any)
			if header != nil {
				typeStr, _ := header["type"].(string)
				if typeStr != "" && typeStr != "none" {
					return false
				}
			}
		}
		return true
	case "xhttp":
		xh, _ := stream["xhttpSettings"].(map[string]any)
		if xh["downloadSettings"] != nil {
			return false
		}
		if extra, ok := xh["extra"].(map[string]any); ok {
			for k, v := range extra {
				xh[k] = v
			}
		}
		if xh["downloadSettings"] != nil {
			return false
		}
		proxy["network"] = "xhttp"
		if opts := xhttpClashRequestOpts(xh); len(opts) > 0 {
			proxy["xhttp-opts"] = opts
		}
		return true
	case "ws", "httpupgrade":
		proxy["network"] = "ws"
		ws, _ := stream[network+"Settings"].(map[string]any)
		wsOpts := map[string]any{}
		if network == "httpupgrade" {
			wsOpts["v2ray-http-upgrade"] = true
		}
		if ws != nil {
			if path, ok := ws["path"].(string); ok && path != "" {
				wsOpts["path"] = path
			}
			host := ""
			if v, ok := ws["host"].(string); ok && v != "" {
				host = v
			} else if headers, ok := ws["headers"].(map[string]any); ok {
				host = searchHost(headers)
			}
			headers := map[string]any{}
			if raw, ok := ws["headers"].(map[string]any); ok {
				for k, v := range raw {
					if val, ok := v.(string); ok && !strings.EqualFold(k, "host") {
						headers[k] = val
					}
				}
			}
			if host != "" {
				headers["Host"] = host
			}
			if len(headers) > 0 {
				wsOpts["headers"] = headers
			}
		}
		if len(wsOpts) > 0 {
			proxy["ws-opts"] = wsOpts
		}
		return true
	case "grpc":
		proxy["network"] = "grpc"
		grpc, _ := stream["grpcSettings"].(map[string]any)
		grpcOpts := map[string]any{}
		if grpc != nil {
			if grpc["multiMode"] == true {
				return false
			}
			if serviceName, ok := grpc["serviceName"].(string); ok && serviceName != "" {
				grpcOpts["grpc-service-name"] = serviceName
			}
		}
		if len(grpcOpts) > 0 {
			proxy["grpc-opts"] = grpcOpts
		}
		return true
	default:
		return false
	}
}

func (s *SubClashService) applySecurity(proxy map[string]any, security string, stream map[string]any) bool {
	switch security {
	case "", "none":
		proxy["tls"] = false
		return true
	case "tls":
		proxy["tls"] = true
		tlsSettings, _ := stream["tlsSettings"].(map[string]any)
		if tlsSettings != nil {
			if alpn, ok := tlsSettings["alpn"].([]any); ok && len(alpn) > 0 {
				proxy["alpn"] = alpn
			}
			if tlsSettings["allowInsecure"] == true {
				proxy["skip-cert-verify"] = true
			}
			if serverName, ok := tlsSettings["serverName"].(string); ok && serverName != "" {
				proxy["servername"] = serverName
				switch proxy["type"] {
				case "trojan":
					proxy["sni"] = serverName
				}
			}
			if fingerprint, ok := tlsSettings["fingerprint"].(string); ok && fingerprint != "" {
				proxy["client-fingerprint"] = fingerprint
			}
		}
		return true
	case "reality":
		proxy["tls"] = true
		realitySettings, _ := stream["realitySettings"].(map[string]any)
		if realitySettings == nil || realitySettings["publicKey"] == nil || realitySettings["publicKey"] == "" {
			return false
		}
		if serverName, ok := realitySettings["serverName"].(string); ok && serverName != "" {
			proxy["servername"] = serverName
			if proxy["type"] == "trojan" {
				proxy["sni"] = serverName
			}
		}
		proxy["client-fingerprint"] = "chrome"
		// Mihomo otherwise strips hybrid key shares for legacy REALITY servers.
		// The bundled Xray core supports X25519MLKEM768.
		realityOpts := map[string]any{"support-x25519mlkem768": true}
		if publicKey, ok := realitySettings["publicKey"].(string); ok && publicKey != "" {
			realityOpts["public-key"] = publicKey
		}
		if shortID, ok := realitySettings["shortId"].(string); ok && shortID != "" {
			realityOpts["short-id"] = shortID
		}
		if len(realityOpts) > 0 {
			proxy["reality-opts"] = realityOpts
		}
		if fingerprint, ok := realitySettings["fingerprint"].(string); ok && fingerprint != "" {
			proxy["client-fingerprint"] = fingerprint
		}
		return true
	default:
		return false
	}
}

func (s *SubClashService) streamData(stream string) map[string]any {
	var streamSettings map[string]any
	json.Unmarshal([]byte(stream), &streamSettings)
	security, _ := streamSettings["security"].(string)
	switch security {
	case "tls":
		if tlsSettings, ok := streamSettings["tlsSettings"].(map[string]any); ok {
			streamSettings["tlsSettings"] = s.tlsData(tlsSettings)
		}
	case "reality":
		if realitySettings, ok := streamSettings["realitySettings"].(map[string]any); ok {
			streamSettings["realitySettings"] = s.realityData(realitySettings)
		}
	}
	delete(streamSettings, "sockopt")
	return streamSettings
}

func (s *SubClashService) tlsData(tData map[string]any) map[string]any {
	tlsData := make(map[string]any, 1)
	tlsClientSettings, _ := tData["settings"].(map[string]any)
	tlsData["serverName"] = tData["serverName"]
	tlsData["alpn"] = tData["alpn"]
	tlsData["allowInsecure"] = tlsClientSettings["allowInsecure"]
	if fingerprint, ok := tlsClientSettings["fingerprint"].(string); ok {
		tlsData["fingerprint"] = fingerprint
	}
	return tlsData
}

func (s *SubClashService) realityData(rData map[string]any) map[string]any {
	rDataOut := make(map[string]any, 1)
	realityClientSettings, _ := rData["settings"].(map[string]any)
	if key, ok := rData["publicKey"].(string); ok {
		rDataOut["publicKey"] = key
	}
	if publicKey, ok := realityClientSettings["publicKey"].(string); ok {
		rDataOut["publicKey"] = publicKey
	}
	if fingerprint, ok := realityClientSettings["fingerprint"].(string); ok {
		rDataOut["fingerprint"] = fingerprint
	}
	if serverNames, ok := rData["serverNames"].([]any); ok && len(serverNames) > 0 {
		rDataOut["serverName"] = fmt.Sprint(serverNames[0])
	}
	if name, ok := realityClientSettings["serverName"].(string); ok && name != "" {
		rDataOut["serverName"] = name
	}
	if shortIDs, ok := rData["shortIds"].([]any); ok && len(shortIDs) > 0 {
		rDataOut["shortId"] = fmt.Sprint(shortIDs[0])
	}
	return rDataOut
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
