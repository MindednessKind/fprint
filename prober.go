package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Prober struct {
	opt     *Options
	client  *http.Client
	rules   []Rule
	wapp    *wappalyzer
	out     *Output
	timeout time.Duration

	fpMu   sync.Mutex
	fpFile *os.File
	fpEnc  *json.Encoder

	stats struct {
		targets atomic.Int64
		web     atomic.Int64
	}
}

func NewProber(opt *Options, rules []Rule, out *Output) (*Prober, error) {
	client, err := buildClient(opt)
	if err != nil {
		return nil, err
	}
	p := &Prober{
		opt:     opt,
		client:  client,
		rules:   rules,
		out:     out,
		timeout: time.Duration(opt.Timeout) * time.Second,
	}
	if opt.Wappalyze {
		w, err := loadWappalyzer(wappalyzerJSON)
		if err != nil {
			return nil, fmt.Errorf("wappalyzer data: %v", err)
		}
		p.wapp = w
	}
	if opt.FpOut != "" {
		f, err := os.Create(opt.FpOut)
		if err != nil {
			return nil, fmt.Errorf("fingerprint output: %v", err)
		}
		p.fpFile = f
		p.fpEnc = json.NewEncoder(f)
	}
	return p, nil
}

func (p *Prober) Close() {
	if p.fpFile != nil {
		_ = p.fpFile.Close()
	}
}

func buildClient(opt *Options) (*http.Client, error) {
	var rt http.RoundTripper
	if opt.Pool != nil {
		rt = opt.Pool
	} else {
		tr := &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        256,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     30 * time.Second,
		}
		if opt.Proxy != "" {
			u, err := url.Parse(opt.Proxy)
			if err != nil {
				return nil, fmt.Errorf("bad proxy %q: %v", opt.Proxy, err)
			}
			switch strings.ToLower(u.Scheme) {
			case "http", "https":
				tr.Proxy = http.ProxyURL(u)
			case "socks5", "socks5h":
				d, err := newSocks5Dialer(u, time.Duration(opt.Timeout)*time.Second)
				if err != nil {
					return nil, err
				}
				tr.DialContext = d.DialContext
			default:
				return nil, fmt.Errorf("unsupported proxy scheme %q (use http:// or socks5://)", u.Scheme)
			}
		}
		rt = tr
	}
	return &http.Client{
		Transport: rt,
		Timeout:   time.Duration(opt.Timeout) * 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

func httpsPort(port int) bool {
	switch port {
	case 443, 8443, 9443, 10443, 6443, 50470:
		return true
	}
	return false
}

func (p *Prober) Run(eps []endpoint) {
	sem := make(chan struct{}, p.opt.Threads)
	var wg sync.WaitGroup
	for _, ep := range eps {
		wg.Add(1)
		sem <- struct{}{}
		go func(ep endpoint) {
			defer wg.Done()
			defer func() { <-sem }()
			p.stats.targets.Add(1)
			r := p.probeEndpoint(ep)
			if r == nil {
				return
			}
			p.stats.web.Add(1)
			p.out.Emit(r)
			p.emitFingerprints(r)
		}(ep)
	}
	wg.Wait()
}

func (p *Prober) probeEndpoint(ep endpoint) *Result {
	if ep.url != "" {
		pg, err := p.httpGet(ep.url)
		if err != nil {
			p.out.Info("[!] %s: %v", ep.url, err)
			return nil
		}
		u, _ := url.Parse(ep.url)
		return p.buildResult(ep.host, ep.port, u.Scheme, pg)
	}

	type cand struct {
		scheme string
		port   int
	}
	var cands []cand
	if ep.port > 0 {
		if httpsPort(ep.port) {
			cands = []cand{{"https", ep.port}, {"http", ep.port}}
		} else {
			cands = []cand{{"http", ep.port}, {"https", ep.port}}
		}
	} else {
		cands = []cand{{"https", 443}, {"http", 80}}
	}
	for _, c := range cands {
		rawURL := c.scheme + "://" + net.JoinHostPort(ep.host, strconv.Itoa(c.port)) + "/"
		pg, err := p.httpGet(rawURL)
		if err != nil {
			continue
		}
		return p.buildResult(ep.host, c.port, c.scheme, pg)
	}
	return nil
}

type fpLine struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	URL     string `json:"url,omitempty"`
	Product string `json:"product"`
	Version string `json:"version"`
	CMS     bool   `json:"cms,omitempty"`
	WAF     string `json:"waf,omitempty"`
	Favicon *int32 `json:"favicon,omitempty"`
	Source  string `json:"source,omitempty"`
}

func (p *Prober) emitFingerprints(r *Result) {
	if p.fpEnc == nil {
		return
	}
	for _, prod := range r.Tech {
		line := fpLine{
			Host:    r.Host,
			Port:    r.Port,
			URL:     r.URL,
			Product: prod,
			Version: versionOf(prod, r.Versions),
			CMS:     prod == r.CMS,
			WAF:     r.WAF,
			Favicon: r.Favicon,
		}
		if r.Sources != nil {
			line.Source = r.Sources[prod]
		}
		p.fpMu.Lock()
		_ = p.fpEnc.Encode(line)
		p.fpMu.Unlock()
	}
}

func versionOf(product string, versions []string) string {
	pl := strings.ToLower(product)
	for _, v := range versions {
		vl := strings.ToLower(v)
		if vl == pl {
			return ""
		}
		if strings.HasPrefix(vl, pl+" ") {
			return strings.TrimSpace(v[len(product):])
		}
	}
	return ""
}
