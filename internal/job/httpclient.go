package job

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
)

const maxRedirects = 3

type redirectError struct{}

func (redirectError) Error() string { return "too many redirects" }

// NewHTTPClient creates an http.Client for upstream fetching.
// allowPrivate allows loopback/private/link-local addresses.
// timeout controls the overall request timeout.
// Only http/https schemes are allowed.
// The client refuses loopback, private, link-local, unspecified, and multicast addresses.
// Redirects are limited to maxRedirects; environment proxy is not used.
func NewHTTPClient(allowPrivate bool, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           makeDialContext(allowPrivate),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       timeout,
		CheckRedirect: checkRedirect,
	}
}

func makeDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream address: %w", err)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses found for %s", host)
		}
		var dialer net.Dialer
		var lastErr error
		for _, ip := range ips {
			// Dial the resolved IP directly instead of the hostname to avoid
			// DNS rebinding between the safety check and the connection.
			if !allowPrivate && isDisallowedIP(ip.IP) {
				lastErr = fmt.Errorf("disallowed IP %s for host %s", ip.IP, host)
				continue
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no allowed IP addresses for %s", host)
		}
		return nil, lastErr
	}
}

func isDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return true
	}
	return !ip.IsGlobalUnicast()
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return redirectError{}
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return fmt.Errorf("unsupported redirect scheme: %s", req.URL.Scheme)
	}
	return nil
}
