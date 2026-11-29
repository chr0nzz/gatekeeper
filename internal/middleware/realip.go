package middleware

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// TrustedRealIP rewrites RemoteAddr from forwarding headers sent by the listed proxies, or by private peers when none are listed.
func TrustedRealIP(proxies []netip.Prefix) func(http.Handler) http.Handler {
	trusted := peerIsTrusted
	if len(proxies) > 0 {
		trusted = func(addr string) bool { return listedProxy(proxies, addr) }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if trusted(r.RemoteAddr) {
				if ip := forwardedClientIP(r, trusted, len(proxies) > 0); ip != "" {
					r.RemoteAddr = net.JoinHostPort(ip, "0")
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func listedProxy(proxies []netip.Prefix, addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap().WithZone("")
	return slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func peerIsTrusted(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || isSharedAddressSpace(ip)
}

func isSharedAddressSpace(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

// cloudflareRanges is the list at https://www.cloudflare.com/ips/. Only these addresses may vouch for CF-Connecting-IP.
var cloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
	"108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
	"162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
	"2a06:98c0::/29", "2c0f:f248::/32",
}

func isCloudflare(ip net.IP) bool {
	for _, cidr := range cloudflareRanges {
		if _, network, err := net.ParseCIDR(cidr); err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func forwardedClientIP(r *http.Request, trusted func(string) bool, strict bool) string {
	parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		ip := net.ParseIP(candidate)
		if ip == nil && strict {
			return ""
		}
		if ip != nil && !trusted(candidate) {
			if client := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); isCloudflare(ip) && net.ParseIP(client) != nil {
				return client
			}
			return candidate
		}
	}
	first := strings.TrimSpace(parts[0])
	if net.ParseIP(first) != nil {
		return first
	}
	return ""
}
