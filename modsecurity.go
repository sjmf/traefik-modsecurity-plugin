// Package traefik_modsecurity_plugin a modsecurity plugin.
package traefik_modsecurity_plugin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// Config the plugin configuration.
type Config struct {
	TimeoutMillis                  int64  `json:"timeoutMillis,omitempty"`
	ModSecurityUrl                 string `json:"modSecurityUrl,omitempty"`
	MaxBodySize                    int64  `json:"maxBodySize,omitempty"`
	JailEnabled                    bool   `json:"jailEnabled,omitempty"`
	BadRequestsThresholdCount      int    `json:"badRequestsThresholdCount,omitempty"`
	BadRequestsThresholdPeriodSecs int    `json:"badRequestsThresholdPeriodSecs,omitempty"` // Period in seconds to track attempts
	JailTimeDurationSecs           int    `json:"jailTimeDurationSecs,omitempty"`                     // How long a client spends in Jail in seconds
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		TimeoutMillis:                  2000,
		MaxBodySize:                    10 * 1024 * 1024,
		JailEnabled:                    false,
		BadRequestsThresholdCount:      25,
		BadRequestsThresholdPeriodSecs: 600,
		JailTimeDurationSecs:           600,
	}
}

// Modsecurity a Modsecurity plugin.
type Modsecurity struct {
	next                           http.Handler
	modSecurityUrl                 string
	maxBodySize                    int64
	name                           string
	httpClient                     *http.Client
	logger                         *log.Logger
	jailEnabled                    bool
	badRequestsThresholdCount      int
	badRequestsThresholdPeriodSecs int
	jailTimeDurationSecs           int
	jail                           map[string][]time.Time
	jailRelease                    map[string]time.Time
	jailMutex                      sync.RWMutex
}

// New creates a new Modsecurity plugin with the given configuration.
// It returns an HTTP handler that can be integrated into the Traefik middleware chain.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if len(config.ModSecurityUrl) == 0 {
		return nil, fmt.Errorf("modSecurityUrl cannot be empty")
	}

	// Use a custom client with predefined timeout of 2 seconds
	var timeout time.Duration
	if config.TimeoutMillis == 0 {
		timeout = 2 * time.Second
	} else {
		timeout = time.Duration(config.TimeoutMillis) * time.Millisecond
	}

	maxBodySize := config.MaxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 10 * 1024 * 1024
	}

	// dialer is a custom net.Dialer with a specified timeout and keep-alive duration.
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	// transport is a custom http.Transport with various timeouts and configurations for optimal performance.
	transport := &http.Transport{
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}

	return &Modsecurity{
		modSecurityUrl:                 config.ModSecurityUrl,
		maxBodySize:                    maxBodySize,
		next:                           next,
		name:                           name,
		httpClient:                     &http.Client{Timeout: timeout, Transport: transport},
		logger:                         log.New(os.Stdout, "", log.LstdFlags),
		jailEnabled:                    config.JailEnabled,
		badRequestsThresholdCount:      config.BadRequestsThresholdCount,
		badRequestsThresholdPeriodSecs: config.BadRequestsThresholdPeriodSecs,
		jailTimeDurationSecs:           config.JailTimeDurationSecs,
		jail:                           make(map[string][]time.Time),
		jailRelease:                    make(map[string]time.Time),
	}, nil
}

func (a *Modsecurity) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	if isWebsocket(req) {
		a.next.ServeHTTP(rw, req)
		return
	}

	// Key the jail on the IP alone: RemoteAddr includes the ephemeral source port,
	// which changes with every new connection.
	clientIP := req.RemoteAddr
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		clientIP = host
	}

	// Check if the client is in jail, if jail is enabled
	if a.jailEnabled && a.isClientInJail(clientIP) {
		a.logger.Printf("client %s is jailed", req.RemoteAddr)
		http.Error(rw, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	// Spool the body to a temp file, so uploads don't sit in RAM. It is replayed
	// to the WAF and then to the backend.
	bodyFile, bodyLen, err := a.spoolBody(rw, req)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			a.logger.Printf("body max limit reached: %s", err.Error())
			http.Error(rw, "", http.StatusRequestEntityTooLarge)
		} else {
			a.logger.Printf("fail to read incoming request: %s", err.Error())
			http.Error(rw, "", http.StatusBadGateway)
		}
		return
	}
	defer func() {
		bodyFile.Close()
		os.Remove(bodyFile.Name())
	}()

	replayBody := func() io.ReadCloser {
		return io.NopCloser(io.NewSectionReader(bodyFile, 0, bodyLen))
	}
	req.Body = replayBody()

	// Create a new URL from the raw RequestURI sent by the client
	url := fmt.Sprintf("%s%s", a.modSecurityUrl, req.RequestURI)

	proxyReq, err := http.NewRequest(req.Method, url, replayBody())
	if err != nil {
		a.logger.Printf("fail to prepare forwarded request: %s", err.Error())
		http.Error(rw, "", http.StatusBadGateway)
		return
	}
	proxyReq.ContentLength = bodyLen
	proxyReq.GetBody = func() (io.ReadCloser, error) {
		return replayBody(), nil
	}
	if bodyLen == 0 {
		proxyReq.Body = http.NoBody
	}

	// We may want to filter some headers, otherwise we could just use a shallow copy
	proxyReq.Header = make(http.Header)
	for h, val := range req.Header {
		proxyReq.Header[h] = val
	}

	resp, err := a.httpClient.Do(proxyReq)
	if err != nil {
		a.logger.Printf("fail to send HTTP request to modsec: %s", err.Error())
		http.Error(rw, "", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		if resp.StatusCode == http.StatusForbidden && a.jailEnabled {
			a.recordOffense(clientIP)
		}
		forwardResponse(resp, rw)
		return
	}

	a.next.ServeHTTP(rw, req)
}

// spoolBody copies the request body into a temp file, enforcing maxBodySize.
// The caller owns the returned file and must close and remove it.
func (a *Modsecurity) spoolBody(rw http.ResponseWriter, req *http.Request) (*os.File, int64, error) {
	f, err := os.CreateTemp("", "modsec-body-*")
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(f, http.MaxBytesReader(rw, req.Body, a.maxBodySize))
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, 0, err
	}
	return f, n, nil
}

func isWebsocket(req *http.Request) bool {
	for _, header := range req.Header["Upgrade"] {
		if header == "websocket" {
			return true
		}
	}
	return false
}

func forwardResponse(resp *http.Response, rw http.ResponseWriter) {
	// Copy headers
	for k, vv := range resp.Header {
		for _, v := range vv {
			rw.Header().Add(k, v)
		}
	}
	// Copy status
	rw.WriteHeader(resp.StatusCode)
	// Copy body
	io.Copy(rw, resp.Body)
}

func (a *Modsecurity) recordOffense(clientIP string) {
	a.jailMutex.Lock()
	defer a.jailMutex.Unlock()

	now := time.Now()
	// Remove offenses that are older than the threshold period
	if offenses, exists := a.jail[clientIP]; exists {
		var newOffenses []time.Time
		for _, offense := range offenses {
			if now.Sub(offense) <= time.Duration(a.badRequestsThresholdPeriodSecs)*time.Second {
				newOffenses = append(newOffenses, offense)
			}
		}
		a.jail[clientIP] = newOffenses
	}

	// Record the new offense
	a.jail[clientIP] = append(a.jail[clientIP], now)

	// Check if the client should be jailed
	if len(a.jail[clientIP]) >= a.badRequestsThresholdCount {
		a.logger.Printf("client %s reached threshold, putting in jail", clientIP)
		a.jailRelease[clientIP] = now.Add(time.Duration(a.jailTimeDurationSecs) * time.Second)
	}
}

func (a *Modsecurity) isClientInJail(clientIP string) bool {
	a.jailMutex.Lock()
	releaseTime, exists := a.jailRelease[clientIP]
	if !exists {
		a.jailMutex.Unlock()
		return false
	}
	if time.Now().Before(releaseTime) {
		a.jailMutex.Unlock()
		return true
	}
	delete(a.jail, clientIP)
	delete(a.jailRelease, clientIP)
	a.jailMutex.Unlock()

	a.logger.Printf("client %s released from jail", clientIP)
	return false
}
