// Package httpguard provides an HTTP client that refuses internal addresses.
// network addresses, for use with operator-supplied URLs.
package httpguard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"syscall"
	"time"
)

// ErrBlockedAddress is returned when a request resolves to a non-public address.
var ErrBlockedAddress = errors.New("destination address is not permitted")

// ValidateURL rejects URLs that are malformed or use a scheme other than http(s).
func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("url must use http or https")
	}
	if u.Host == "" {
		return errors.New("url must include a host")
	}
	return nil
}

// IsBlockedIP reports whether an address is internal and must not be reached.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || isMetadata(ip) || inReserved(ip) {
		return true
	}
	for _, inner := range embeddedIPv4(ip) {
		if IsBlockedIP(inner) {
			return true
		}
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1]&0xc0 == 64 {
			return true
		}
	} else if len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc {
		return true
	}
	return false
}

// metadataIPs answer on private ranges with credentials for the machine they run beside.
var metadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("168.63.129.16"),
	net.ParseIP("192.0.0.192"),
	net.ParseIP("100.100.100.100"),
	net.ParseIP("100.100.100.200"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("fd00:ec2::23"),
	net.ParseIP("fd20:ce::254"),
}

var reservedNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"0.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "fec0::/10"} {
		_, n, _ := net.ParseCIDR(cidr)
		out = append(out, n)
	}
	return out
}()

func inReserved(ip net.IP) bool {
	return slices.ContainsFunc(reservedNets, func(n *net.IPNet) bool { return n.Contains(ip) })
}

func isMetadata(ip net.IP) bool {
	return slices.ContainsFunc(metadataIPs, ip.Equal)
}

// embeddedIPv4 returns the IPv4 addresses an IPv6 address can be translated to.
func embeddedIPv4(ip net.IP) []net.IP {
	if ip.To4() != nil || len(ip) != net.IPv6len {
		return nil
	}
	at := func(i ...int) net.IP { return net.IPv4(ip[i[0]], ip[i[1]], ip[i[2]], ip[i[3]]) }
	tail := at(12, 13, 14, 15)
	switch {
	case bytes.HasPrefix(ip, []byte{0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}):
		return []net.IP{tail}
	case bytes.HasPrefix(ip, []byte{0, 0x64, 0xff, 0x9b, 0, 1}):
		return []net.IP{at(6, 7, 9, 10), at(7, 9, 10, 11), at(9, 10, 11, 12), tail}
	case bytes.HasPrefix(ip, []byte{0x20, 0x02}):
		return []net.IP{at(2, 3, 4, 5)}
	case bytes.HasPrefix(ip, []byte{0x20, 0x01, 0, 0}):
		return []net.IP{at(4, 5, 6, 7), net.IPv4(^ip[12], ^ip[13], ^ip[14], ^ip[15])}
	case bytes.HasPrefix(ip, make([]byte, 12)), bytes.HasPrefix(ip, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0}):
		return []net.IP{tail}
	}
	return nil
}

// IsBlockedLocalIP reports whether an address must not be reached even on the operator's own network.
func IsBlockedLocalIP(ip net.IP) bool {
	if IsBlockedStorageIP(ip) || ip.IsLoopback() || inReserved(ip) {
		return true
	}
	for _, inner := range embeddedIPv4(ip) {
		if IsBlockedLocalIP(inner) {
			return true
		}
	}
	if !IsBlockedIP(ip) {
		return false
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// IsBlockedStorageIP reports whether an address can never be backup storage.
func IsBlockedStorageIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || isMetadata(ip) {
		return true
	}
	return slices.ContainsFunc(embeddedIPv4(ip), IsBlockedStorageIP)
}

// StorageClient returns an HTTP client for backup storage, which may be on this machine, and does not follow redirects.
func StorageClient(timeout time.Duration) *http.Client {
	c := guarded(timeout, IsBlockedStorageIP)
	c.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// Client returns an HTTP client that blocks connections to internal addresses.
func Client(timeout time.Duration) *http.Client {
	return guarded(timeout, IsBlockedIP)
}

// LocalClient returns an HTTP client that may reach the operator's own network, and does not follow redirects.
func LocalClient(timeout time.Duration) *http.Client {
	c := guarded(timeout, IsBlockedLocalIP)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func guarded(timeout time.Duration, blocked func(net.IP) bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrBlockedAddress
			}
			if blocked(net.ParseIP(host)) {
				return ErrBlockedAddress
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return ValidateURL(req.URL.String())
		},
	}
}

// Get fetches a URL through the guarded client after validating it.
func Get(ctx context.Context, rawURL string, timeout time.Duration) (*http.Response, error) {
	if err := ValidateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return Client(timeout).Do(req)
}
