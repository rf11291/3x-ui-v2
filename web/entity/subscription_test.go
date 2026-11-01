package entity

import (
	"strings"
	"testing"
)

func TestSubscriptionLinkAddressValidation(t *testing.T) {
	valid := []struct{ input, want string }{
		{"", ""},
		{"  ", ""},
		{" Sub.Example.COM. ", "https://sub.example.com"},
		{"https://sub.example.com:8443/public/", "https://sub.example.com:8443/public/"},
		{"sub.example.com:8443/a%2Fb/", "https://sub.example.com:8443/a%2Fb/"},
		{"http://例子.测试/path/", "http://xn--fsqu00a.xn--0zwm56d/path/"},
		{"http://127.0.0.1:8000", "http://127.0.0.1:8000"},
		{"https://[2001:db8::1]:8443/sub/", "https://[2001:db8::1]:8443/sub/"},
	}
	for _, tt := range valid {
		t.Run(tt.input, func(t *testing.T) {
			settings := AllSetting{WebPort: 2053, SubPort: 2096, TimeLocation: "UTC", SubLinkDomain: tt.input}
			if err := settings.CheckValid(); err != nil {
				t.Fatal(err)
			}
			if settings.SubLinkDomain != tt.want {
				t.Fatalf("normalized address = %q, want %q", settings.SubLinkDomain, tt.want)
			}
		})
	}
	invalid := []string{
		"ftp://sub.example.com", "javascript:alert(1)", "https://", "/sub/", "//sub.example.com",
		"https://user:pass@sub.example.com", "sub.example.com?foo=bar", "sub.example.com#fragment",
		"*.example.com", "bad host.example", "sub.example.com\\path", "-bad.example", "bad-.example",
		"bad..example", "bad_example.com", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "com",
		"sub.example.com:0", "sub.example.com:65536", "sub.example.com:abc", "sub.example.com:",
		"sub.example.com/%xx", "sub.example.com\n.example",
	}
	for _, input := range invalid {
		t.Run(input, func(t *testing.T) {
			settings := AllSetting{WebPort: 2053, SubPort: 2096, TimeLocation: "UTC", SubLinkDomain: input}
			if err := settings.CheckValid(); err == nil {
				t.Fatalf("accepted invalid address %q", input)
			}
		})
	}
}
