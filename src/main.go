package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"
)

const version = "1.0.0"

const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

type Options struct {
	URL           string
	URLFile       string
	List          string
	Proxy         string
	ProxySpec     string
	ProxyFile     string
	ProxyAPI      string
	ProxyCheckURL string
	ProxyInterval int
	ProxyCheck    bool
	ProxyCheckTLS bool
	ProxyRandom   bool
	ProxySticky   bool
	Pool          *ProxyPool

	UA        string
	Out       string
	FpOut     string
	RulesFile string

	Threads     int
	Timeout     int
	ActivePaths int
	MaxBody     int

	Active      bool
	Wappalyze   bool
	WAF         bool
	Silent      bool
	NoColor     bool
	JSON        bool
	DumpRules   bool
	ShowVersion bool
}

func main() {
	var opt Options
	flag.StringVar(&opt.URL, "u", "", "target URL(s), comma separated")
	flag.StringVar(&opt.URLFile, "uf", "", "file with URLs, one per line")
	flag.StringVar(&opt.List, "l", "", "file with URLs / host:port / hosts, one per line")
	flag.IntVar(&opt.Threads, "t", 20, "concurrent targets")
	flag.IntVar(&opt.Timeout, "time", 3, "dial/request timeout in seconds")
	flag.BoolVar(&opt.Active, "af", true, "active path fingerprinting (use -af=false to disable)")
	flag.IntVar(&opt.ActivePaths, "ap", 120, "max active probe paths per target")
	flag.BoolVar(&opt.Wappalyze, "wapp", true, "Wappalyzer technology detection (1888 signatures)")
	flag.BoolVar(&opt.WAF, "waf", true, "detect WAF")
	flag.StringVar(&opt.Proxy, "proxy", "", "single proxy: http://host:port or socks5://[user:pass@]host:port")
	flag.StringVar(&opt.ProxySpec, "pp", "", "proxy pool: comma-separated proxies or @file")
	flag.StringVar(&opt.ProxyFile, "pp-file", "", "proxy pool file, one proxy per line")
	flag.StringVar(&opt.ProxyAPI, "pp-api", "", "proxy pool API url (auto-refreshed)")
	flag.IntVar(&opt.ProxyInterval, "pp-interval", 300, "proxy pool API refresh interval (seconds)")
	flag.BoolVar(&opt.ProxyCheck, "pp-check", false, "health-check pool members on startup")
	flag.StringVar(&opt.ProxyCheckURL, "pp-check-url", "https://example.com/", "URL used for pool health checks")
	flag.BoolVar(&opt.ProxyCheckTLS, "pp-check-tls", false, "require valid TLS in health checks (drops MITM proxies)")
	flag.BoolVar(&opt.ProxyRandom, "pp-random", false, "pick pool members randomly instead of round-robin")
	flag.BoolVar(&opt.ProxySticky, "pp-sticky", true, "use one stable proxy per target host")
	flag.StringVar(&opt.UA, "ua", defaultUA, "HTTP User-Agent")
	flag.BoolVar(&opt.JSON, "json", false, "JSONL output")
	flag.StringVar(&opt.Out, "o", "", "write raw JSONL results to file")
	flag.StringVar(&opt.FpOut, "fp-out", "", "write derived fingerprints JSONL (host,product,version,...)")
	flag.BoolVar(&opt.Silent, "silent", false, "suppress info lines")
	flag.BoolVar(&opt.NoColor, "nc", false, "disable ANSI color")
	flag.StringVar(&opt.RulesFile, "rules", "", "extra fingerprint rules JSON to merge")
	flag.BoolVar(&opt.DumpRules, "dump-rules", false, "print embedded rules.json and exit")
	flag.BoolVar(&opt.ShowVersion, "v", false, "print version and exit")
	flag.IntVar(&opt.MaxBody, "max-body", 2<<20, "max response body bytes to read")
	flag.Usage = usage
	flag.Parse()

	if opt.ShowVersion {
		fmt.Printf("fprint %s\n", version)
		return
	}
	if opt.DumpRules {
		_, _ = os.Stdout.Write(defaultRulesJSON)
		return
	}

	if opt.Threads < 1 {
		opt.Threads = 1
	}
	if opt.Timeout < 1 {
		opt.Timeout = 1
	}
	if opt.MaxBody < 4096 {
		opt.MaxBody = 4096
	}
	if os.Getenv("NO_COLOR") != "" {
		opt.NoColor = true
	}

	var items []string
	items = append(items, splitList(opt.URL)...)
	for _, f := range []string{opt.URLFile, opt.List} {
		if f == "" {
			continue
		}
		lines, err := readFileLines(f)
		if err != nil {
			fatalf("read %s: %v", f, err)
		}
		items = append(items, lines...)
	}
	eps := parseEndpoints(items)
	if len(eps) == 0 {
		usage()
		os.Exit(1)
	}

	rules, err := loadRules(opt.RulesFile)
	if err != nil {
		fatalf("rules: %v", err)
	}
	out, err := NewOutput(opt.JSON, opt.Silent, !opt.NoColor, opt.Out)
	if err != nil {
		fatalf("output: %v", err)
	}
	defer out.Close()

	if opt.ProxySpec != "" || opt.ProxyFile != "" || opt.ProxyAPI != "" {
		pool, perr := NewProxyPool(&opt)
		if perr != nil {
			fatalf("proxy pool: %v", perr)
		}
		opt.Pool = pool
		defer pool.Close()
		total, httpN, socksN := pool.Stats()
		out.Info("[*] proxy pool: %d entries (http=%d socks5=%d, sticky=%v)", total, httpN, socksN, opt.ProxySticky)
		if opt.ProxyCheck {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			pool.Check(ctx, out.Info)
			cancel()
		}
	}

	prober, err := NewProber(&opt, rules, out)
	if err != nil {
		fatalf("init: %v", err)
	}
	defer prober.Close()

	start := time.Now()
	out.Info("[*] fprint v%s | rules=%d wapp=%d | targets=%d | threads=%d | active=%v",
		version, len(rules), prober.WappalyzerCount(), len(eps), opt.Threads, opt.Active)
	prober.Run(eps)
	out.Info("[*] done in %s | targets: %d | fingerprinted: %d",
		time.Since(start).Round(time.Millisecond), prober.stats.targets.Load(), prober.stats.web.Load())
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[!] "+format+"\n", args...)
	os.Exit(1)
}

func usage() {
	fmt.Fprintf(os.Stderr, `fprint v%s - web fingerprint scanner (rules + Wappalyzer + active probes)

Usage:
  fprint -u https://example.com
  fprint -uf recon/web-urls.txt -json -o recon/fprint.jsonl -fp-out recon/fingerprints.jsonl
  fprint -l recon/ports.txt -t 30
  fprint -uf urls.txt -af=false -wapp=false          # passive only

Flags:
`, version)
	flag.PrintDefaults()
}
