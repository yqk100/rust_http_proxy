// Loopback end-to-end A/B benchmark. Each sample runs a fresh release proxy.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	loopback    = "127.0.0.1:0"
	mib         = 1 << 20
	gib         = 1 << 30
	wsChunk     = 32 << 10
	fixtureAuth = "Basic YmVuY2g6Zml4dHVyZQ==" // bench:fixture (local test only)
)

type scenario struct {
	name, mode, limit string
	tls, parent       bool
}

var cases = []scenario{
	{name: "connect", mode: "connect"},
	{name: "connect-tls", mode: "connect", tls: true},
	{name: "connect-parent", mode: "connect", parent: true},
	{name: "connect-ip-download", mode: "connect", limit: "ip"},
	{name: "connect-tls-shared", mode: "connect", limit: "download", tls: true},
	{name: "connect-tls-upload", mode: "connect-up", limit: "upload", tls: true},
	{name: "mixed-total", mode: "mixed", limit: "total"},
	{name: "forward-get", mode: "forward-get"},
	{name: "forward-post", mode: "forward-post"},
	{name: "reverse-get", mode: "reverse-get"},
	{name: "reverse-post", mode: "reverse-post"},
	{name: "reverse-get-tls", mode: "reverse-get", tls: true},
	{name: "reverse-post-tls", mode: "reverse-post", tls: true},
	{name: "reverse-ws", mode: "ws"},
	{name: "reverse-ws-tls", mode: "ws", tls: true},
}

type options struct {
	candidate, baseline, selection string
	repeat, shared, mixed          int
	bulkMiB, limitedKiB            int64
	timeout                        time.Duration
	minThroughput, maxCPU          float64
}

type sample struct{ gbps, cpuPerGiB float64 }

func main() {
	var o options
	flag.StringVar(&o.candidate, "candidate", "target/release/rust_http_proxy", "candidate release binary")
	flag.StringVar(&o.baseline, "baseline", "", "optional baseline release binary")
	flag.StringVar(&o.selection, "cases", "all", "comma-separated case names, or all")
	flag.IntVar(&o.repeat, "repeat", 3, "samples of each binary per case")
	flag.IntVar(&o.shared, "shared-connections", 64, "TLS CONNECT connections with one account download limit")
	flag.IntVar(&o.mixed, "mixed-connections", 8, "connections sharing total (even: half CONNECT, half HTTP POST)")
	flag.Int64Var(&o.bulkMiB, "mib", 1024, "total MiB transferred in each unrestricted sample")
	flag.Int64Var(&o.limitedKiB, "limited-kib", 32768, "total KiB in each limited sample, divided over workers")
	flag.DurationVar(&o.timeout, "timeout", 45*time.Second, "deadline for each transfer sample")
	flag.Float64Var(&o.minThroughput, "min-throughput-ratio", 0, "optional candidate/baseline throughput floor")
	flag.Float64Var(&o.maxCPU, "max-cpu-ratio", 0, "optional candidate/baseline CPU/GiB ceiling")
	flag.Parse()
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(o options) error {
	if o.repeat < 1 || o.shared < 1 || o.mixed < 2 || o.mixed%2 != 0 || o.bulkMiB < 1 || o.limitedKiB < 1 || o.timeout <= 0 || o.minThroughput < 0 || o.maxCPU < 0 {
		return errors.New("invalid sample size, repeat, timeout or connection count (mixed must be positive and even)")
	}
	if o.baseline == "" && (o.minThroughput != 0 || o.maxCPU != 0) {
		return errors.New("ratio checks require -baseline")
	}
	selected := map[string]bool{}
	if o.selection != "all" {
		for _, name := range strings.Split(o.selection, ",") {
			found := false
			for _, c := range cases {
				found = found || c.name == name
			}
			if !found {
				return fmt.Errorf("unknown case %q", name)
			}
			selected[name] = true
		}
	}
	root, err := os.MkdirTemp("", "rust-http-proxy-perf-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	cert, err := fixtureCertificate(root)
	if err != nil {
		return err
	}
	bins := []string{o.candidate}
	labels := []string{"candidate"}
	if o.baseline != "" {
		bins = []string{o.baseline, o.candidate}
		labels = []string{"baseline", "candidate"}
	}
	fmt.Println("case,variant,round,connections,payload_bytes,gbps,proxy_cpu_s_per_gib,status")
	var failures []error
	for _, c := range cases {
		if len(selected) != 0 && !selected[c.name] {
			continue
		}
		workers, total := 1, o.bulkMiB*mib
		if c.limit != "" {
			total = o.limitedKiB * 1024
		}
		if c.name == "connect-tls-shared" {
			workers = o.shared
		}
		if c.mode == "mixed" {
			workers = o.mixed
		}
		n := total / int64(workers)
		if n < 1 {
			return fmt.Errorf("%s: at least one byte per connection is required", c.name)
		}
		sets := make([][]sample, len(bins))
		for round := 0; round < o.repeat; round++ {
			for j := range bins {
				i := j
				if round%2 != 0 {
					i = len(bins) - 1 - j
				}
				s, err := measure(root, bins[i], c, workers, n, cert, o.timeout)
				if err != nil {
					fmt.Printf("%s,%s,%d,%d,%d,,,failed\n", c.name, labels[i], round+1, workers, n*int64(workers))
					fmt.Fprintf(os.Stderr, "%s %s round %d: %v\n", c.name, labels[i], round+1, err)
					failures = append(failures, fmt.Errorf("%s %s round %d did not complete", c.name, labels[i], round+1))
					continue
				}
				sets[i] = append(sets[i], s)
				fmt.Printf("%s,%s,%d,%d,%d,%.3f,%.4f,ok\n", c.name, labels[i], round+1, workers, n*int64(workers), s.gbps, s.cpuPerGiB)
			}
		}
		medians := make([]sample, len(bins))
		allComplete := true
		for i, set := range sets {
			if len(set) != o.repeat {
				allComplete = false
				continue // never turn failures into a median of only the successful runs
			}
			medians[i] = sample{median(set, func(s sample) float64 { return s.gbps }), median(set, func(s sample) float64 { return s.cpuPerGiB })}
			fmt.Printf("%s,%s,median,%d,%d,%.3f,%.4f,ok\n", c.name, labels[i], workers, n*int64(workers), medians[i].gbps, medians[i].cpuPerGiB)
		}
		if len(bins) == 2 && allComplete {
			base, candidate := medians[0], medians[1]
			if ratio := candidate.gbps / base.gbps; o.minThroughput > 0 && ratio < o.minThroughput {
				failures = append(failures, fmt.Errorf("%s: throughput ratio %.3f < %.3f", c.name, ratio, o.minThroughput))
			}
			if o.maxCPU > 0 {
				if base.cpuPerGiB <= 0 {
					failures = append(failures, fmt.Errorf("%s: baseline CPU below measurement resolution", c.name))
				} else if ratio := candidate.cpuPerGiB / base.cpuPerGiB; ratio > o.maxCPU {
					failures = append(failures, fmt.Errorf("%s: CPU/GiB ratio %.3f > %.3f", c.name, ratio, o.maxCPU))
				}
			}
		}
	}
	return errors.Join(failures...)
}

func median(samples []sample, value func(sample) float64) float64 {
	values := make([]float64, len(samples))
	for i, s := range samples {
		values[i] = value(s)
	}
	sort.Float64s(values)
	return (values[(len(values)-1)/2] + values[len(values)/2]) / 2
}

func measure(root, binary string, c scenario, workers int, n int64, cert *x509.CertPool, limit time.Duration) (s sample, err error) {
	dir, err := os.MkdirTemp(root, "sample-*")
	if err != nil {
		return s, err
	}
	defer os.RemoveAll(dir)
	raw, err := net.Listen("tcp", loopback)
	if err != nil {
		return s, err
	}
	defer raw.Close()
	go serveRaw(raw, n, c.mode == "connect-up", limit)
	httpSocket, err := net.Listen("tcp", loopback)
	if err != nil {
		return s, err
	}
	origin := &http.Server{Handler: originHandler(n, raw.Addr().String(), limit)}
	go origin.Serve(httpSocket)
	defer origin.Close()
	if err := os.WriteFile(filepath.Join(dir, "locations.yaml"), []byte(fmt.Sprintf("default_host:\n  - location: /reverse/\n    upstream:\n      url_base: http://%s/\n      version: H1\n", httpSocket.Addr())), 0600); err != nil {
		return s, err
	}
	probe, err := net.Listen("tcp", loopback)
	if err != nil {
		return s, err
	}
	proxyAddr := probe.Addr().String()
	port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
	probe.Close()
	args := []string{"--port", port, "--host", "127.0.0.1", "--location-config-file", filepath.Join(dir, "locations.yaml"), "--mitm-db-file", filepath.Join(dir, "mitm.sqlite3"), "--log-dir", dir}
	if c.parent {
		args = append(args, "--forward-bypass-url=http://"+httpSocket.Addr().String())
	}
	if c.limit == "ip" {
		args = append(args, "--client-ip-rate-limit=127.0.0.1=download:100000000")
	} else if c.limit != "" {
		args = append(args, "--users=bench:fixture", "--proxy-user-rate-limit=bench="+c.limit+":100000000")
	}
	var tlsConfig *tls.Config
	if c.tls {
		args = append(args, "--over-tls", "--cert", filepath.Join(root, "cert.pem"), "--key", filepath.Join(root, "key.pem"))
		tlsConfig = &tls.Config{RootCAs: cert, NextProtos: []string{"http/1.1"}, ServerName: "127.0.0.1"}
	}
	logPath := filepath.Join(dir, "process.log")
	logs, err := os.Create(logPath)
	if err != nil {
		return s, err
	}
	defer logs.Close()
	cmd := exec.Command(binary, args...)
	cmd.Stdout, cmd.Stderr = logs, logs
	if err = cmd.Start(); err != nil {
		return s, err
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	defer func() {
		select {
		case exit := <-wait:
			if err == nil {
				err = fmt.Errorf("proxy exited before teardown: %v", exit)
			}
		default:
			_ = cmd.Process.Kill()
			<-wait
		}
		if err != nil {
			if data, _ := os.ReadFile(logPath); len(data) != 0 {
				if len(data) > 4096 {
					data = data[len(data)-4096:]
				}
				err = fmt.Errorf("%w\nproxy log (tail):\n%s", err, data)
			}
		} else {
			s.cpuPerGiB = (cmd.ProcessState.UserTime() + cmd.ProcessState.SystemTime()).Seconds() / (float64(n) * float64(workers) / gib)
		}
	}()
	for deadline := time.Now().Add(5 * time.Second); ; {
		conn, dialErr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			return s, fmt.Errorf("proxy is not listening: %w", dialErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	results := make(chan error, workers)
	for i := 0; i < workers; i++ {
		mode := c.mode
		if mode == "mixed" {
			mode = "connect"
			if i%2 == 0 {
				mode = "forward-post"
			}
		}
		go func(mode string) {
			err := transfer(ctx, mode, proxyAddr, raw.Addr().String(), httpSocket.Addr().String(), n, tlsConfig, c.limit != "" && c.limit != "ip")
			if err != nil {
				err = fmt.Errorf("%s: %w", mode, err)
			}
			results <- err
		}(mode)
	}
	for i := 0; i < workers; i++ {
		if laneErr := <-results; laneErr != nil && err == nil {
			err = laneErr
			cancel()
		}
	}
	if err != nil {
		return s, err
	}
	s.gbps = float64(n) * float64(workers) * 8 / 1e9 / time.Since(start).Seconds()
	return s, nil
}

// Fresh release proxy is the only child measured. The fixtures never listen on an external interface.
func serveRaw(listener net.Listener, n int64, upload bool, timeout time.Duration) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(timeout))
			if upload {
				if drain(c, n) == nil {
					_, _ = c.Write([]byte("ok"))
				}
			} else {
				_, _ = io.CopyN(c, zeros{}, n)
			}
		}(conn)
	}
}

func originHandler(n int64, raw string, timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			if r.Host != raw {
				http.Error(w, "unexpected CONNECT target", 400)
				return
			}
			upstream, err := net.DialTimeout("tcp", raw, timeout)
			if err != nil {
				http.Error(w, err.Error(), 502)
				return
			}
			defer upstream.Close()
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if _, err = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil && buf.Flush() == nil {
				_, _ = io.Copy(conn, upstream)
			}
		case r.URL.Path == "/ws":
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(timeout))
			if _, err = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"); err != nil || buf.Flush() != nil {
				return
			}
			var frame [4 + wsChunk]byte
			frame[0] = 0x82 // binary frame
			for left := n; left > 0; {
				size := min(left, wsChunk)
				if size < 126 {
					frame[1] = byte(size)
					if _, err := conn.Write(frame[:size+2]); err != nil {
						return
					}
				} else {
					frame[1], frame[2], frame[3] = 126, byte(size>>8), byte(size)
					if _, err := conn.Write(frame[:size+4]); err != nil {
						return
					}
				}
				left -= size
			}
		case r.Method == http.MethodPost:
			if err := drain(r.Body, n); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			_, _ = io.CopyN(w, zeros{}, n)
		}
	}
}

func transfer(ctx context.Context, mode, proxy, raw, httpOrigin string, n int64, tlsConfig *tls.Config, auth bool) error {
	if strings.HasPrefix(mode, "connect") || mode == "ws" {
		dialer := &net.Dialer{}
		var conn net.Conn
		var err error
		if tlsConfig == nil {
			conn, err = dialer.DialContext(ctx, "tcp", proxy)
		} else {
			conn, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", proxy)
		}
		if err != nil {
			return err
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		_ = conn.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stop()
		var request string
		if mode == "ws" {
			request = fmt.Sprintf("GET /reverse/ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", proxy)
		} else {
			request = fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", raw, raw)
		}
		if auth {
			request += "Proxy-Authorization: " + fixtureAuth + "\r\n"
		}
		if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
			return err
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil {
			return err
		}
		if mode == "connect-up" {
			if resp.StatusCode != 200 {
				return fmt.Errorf("CONNECT: %s", resp.Status)
			}
			if _, err := io.CopyN(conn, zeros{}, n); err != nil {
				return err
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				return err
			}
			var ack [2]byte
			_, err := io.ReadFull(reader, ack[:])
			if err != nil {
				return err
			}
			if string(ack[:]) != "ok" {
				return errors.New("invalid raw origin acknowledgement")
			}
			return nil
		}
		if mode == "ws" {
			if resp.StatusCode != 101 {
				return fmt.Errorf("WebSocket: %s", resp.Status)
			}
			n += (n/wsChunk)*4 + int64(wsRemainderHeader(n%wsChunk))
		} else if resp.StatusCode != 200 {
			return fmt.Errorf("CONNECT: %s", resp.Status)
		}
		return drain(reader, n)
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DisableCompression: true, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	method, want := http.MethodGet, http.StatusOK
	var body io.Reader
	if strings.HasSuffix(mode, "post") {
		method, want, body = http.MethodPost, http.StatusNoContent, io.LimitReader(zeros{}, n)
	}
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	endpoint := scheme + "://" + proxy + "/reverse/body"
	if strings.HasPrefix(mode, "forward") {
		transport.Proxy = http.ProxyURL(&url.URL{Scheme: scheme, Host: proxy})
		endpoint = "http://" + httpOrigin + "/body"
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.ContentLength = n
	}
	if auth {
		req.Header.Set("Proxy-Authorization", fixtureAuth)
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return fmt.Errorf("%s: %s", mode, resp.Status)
	}
	if want == http.StatusNoContent {
		return drain(resp.Body, 0)
	}
	return drain(resp.Body, n)
}

func wsRemainderHeader(n int64) int {
	if n == 0 {
		return 0
	}
	if n < 126 {
		return 2
	}
	return 4
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func drain(r io.Reader, want int64) error {
	n, err := io.CopyBuffer(discard{}, r, make([]byte, 128<<10))
	if err != nil {
		return err
	}
	if n != want {
		return fmt.Errorf("received %d bytes, expected %d", n, want)
	}
	return nil
}

func fixtureCertificate(dir string) (*x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "loopback benchmark"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	for name, block := range map[string]*pem.Block{"cert.pem": {Type: "CERTIFICATE", Bytes: certDER}, "key.pem": {Type: "PRIVATE KEY", Bytes: keyDER}} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0600); err != nil {
			return nil, err
		}
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots, nil
}
