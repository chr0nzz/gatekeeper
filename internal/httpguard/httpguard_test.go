package httpguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBlockedAddresses(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"127.0.0.1",
		"::1",
		"10.1.2.3",
		"192.168.1.1",
		"172.16.0.1",
		"0.0.0.0",
		"100.64.0.1",
		"fd00::1",
		"fe80::1",
		"224.0.0.1",
	}
	for _, ip := range blocked {
		if !IsBlockedIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedIP(%s) = false, want true", ip)
		}
	}
	if !IsBlockedIP(nil) {
		t.Error("IsBlockedIP(nil) = false, want true")
	}
}

func TestPublicAddressesAllowed(t *testing.T) {
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"} {
		if IsBlockedIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedIP(%s) = true, want false", ip)
		}
	}
}

func TestValidateURLRejectsNonHTTPSchemes(t *testing.T) {
	bad := []string{
		"file:///etc/passwd",
		"gopher://internal:70/",
		"ftp://internal/",
		"javascript:alert(1)",
		"https://",
		"::not a url::",
	}
	for _, raw := range bad {
		if err := ValidateURL(raw); err == nil {
			t.Errorf("ValidateURL(%q) = nil, want error", raw)
		}
	}
	for _, raw := range []string{"http://example.com", "https://example.com/path?q=1"} {
		if err := ValidateURL(raw); err != nil {
			t.Errorf("ValidateURL(%q) = %v, want nil", raw, err)
		}
	}
}

func TestClientRefusesLoopbackConnection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("secret"))
	}))
	defer srv.Close()

	if _, err := Get(context.Background(), srv.URL, 5*time.Second); err == nil {
		t.Fatal("request to a loopback address succeeded, want blocked")
	} else if !strings.Contains(err.Error(), ErrBlockedAddress.Error()) {
		t.Logf("blocked with: %v", err)
	}
}

func TestLocalAddresses(t *testing.T) {
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.1", "100.64.0.15", "fd7a:115c:a1e0::1", "1.1.1.1"} {
		if IsBlockedLocalIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedLocalIP(%s) = true, want false", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "224.0.0.1", "100.100.100.100", "100.100.100.200", "fd00:ec2::254"} {
		if !IsBlockedLocalIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedLocalIP(%s) = false, want true", ip)
		}
	}
	if !IsBlockedLocalIP(nil) {
		t.Error("IsBlockedLocalIP(nil) = false, want true")
	}
	own, _ := net.InterfaceAddrs()
	for _, a := range own {
		n, ok := a.(*net.IPNet)
		if ok && IsBlockedIP(n.IP) && !IsBlockedLocalIP(n.IP) {
			t.Errorf("own address %s can be reached", n.IP)
		}
	}
}

func TestLocalClientDoesNotFollowRedirects(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.1/", nil)
	if err := LocalClient(time.Second).CheckRedirect(req, nil); err != http.ErrUseLastResponse {
		t.Errorf("CheckRedirect = %v", err)
	}
}

func TestReservedAndEmbeddedAddresses(t *testing.T) {
	for _, ip := range []string{
		"168.63.129.16", "192.0.0.192", "0.1.2.3", "198.18.0.1", "198.19.255.255", "240.0.0.1", "255.255.255.255", "fec0::1",
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1", "64:ff9b:1::a9fe:a9fe", "2002:7f00:1::", "2002:c0a8:101::1", "::127.0.0.1", "::ffff:0:127.0.0.1", "fd20:ce::254", "::10.0.0.1",
		"2001:0:808:808:0:0:80ff:fffe",
	} {
		if !IsBlockedIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedIP(%s) = false", ip)
		}
	}
	for _, ip := range []string{"64:ff9b::101:101", "2002:101:101::1", "2606:4700::1111", "8.8.8.8"} {
		if IsBlockedIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedIP(%s) = true", ip)
		}
	}
	for _, ip := range []string{"168.63.129.16", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1", "198.18.0.1"} {
		if !IsBlockedLocalIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedLocalIP(%s) = false", ip)
		}
	}
}

func TestStorageAddresses(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "192.168.1.4", "10.0.0.1", "100.64.0.9", "fd00::9", "1.1.1.1"} {
		if IsBlockedStorageIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedStorageIP(%s) = true", ip)
		}
	}
	for _, ip := range []string{"169.254.169.254", "::ffff:169.254.169.254", "fe80::1", "fd00:ec2::254", "168.63.129.16", "100.100.100.200", "0.0.0.0", "64:ff9b::a9fe:a9fe"} {
		if !IsBlockedStorageIP(net.ParseIP(ip)) {
			t.Errorf("IsBlockedStorageIP(%s) = false", ip)
		}
	}
}
