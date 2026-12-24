// Command t0bench measures what the hooks cost. It needs root, iperf3 and a
// disposable Linux machine. Modes are interleaved in random order per round so
// that drift of the machine does not favour one of them.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nsA, nsB = "t0ba", "t0bb"
	server   = "198.51.100.2"
)

type mode struct {
	name string
	args []string // nil: tracer off
}

var pkt = "inet_sock_set_state,kfree_skb,net_dev_start_xmit,netif_receive_skb"

var modes = []mode{
	{"off", nil},
	{"off2", nil}, // same as off: shows the noise floor
	{"state", []string{"-hooks", "inet_sock_set_state"}},
	{"all", []string{"-hooks", pkt}},
}

// Only crr matches the port filter and produces events, so only there do the
// wakeup policy and the ring size matter.
var eventModes = []mode{
	{"all/wake", []string{"-hooks", pkt, "-wake-bytes", "0"}},
	{"all/4k", []string{"-hooks", pkt, "-ring", "4096"}},
}

type sample struct {
	Workload, Mode string
	Round          int
	Rate           float64 // Gbit/s, packets/s or connections/s
	CPU            float64 // busy share of the whole machine, 0..1
	CPUPerUnit     float64 // CPU seconds per unit of work
	Events, Lost   uint64
}

func sh(args ...string) string {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		log.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

func cpu() (busy, total float64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		log.Fatal(err)
	}
	f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])[1:]
	for i, v := range f[:8] {
		n, _ := strconv.ParseFloat(v, 64)
		total += n
		if i != 3 && i != 4 {
			busy += n
		}
	}
	return
}

type summary struct {
	Type, Error  string
	Events, Lost uint64
	Runs         map[string]uint64 `json:"runs"`
	RunNs        map[string]uint64 `json:"run_ns"`
}

func trace(helper string, args []string) func() summary {
	cmd := exec.Command(helper, append([]string{"-quiet", "-port", "9"}, args...)...)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	dec := json.NewDecoder(out)
	var s summary
	if err := dec.Decode(&s); err != nil || s.Type != "ready" {
		log.Fatalf("helper: %v %+v", err, s)
	}
	return func() summary {
		in.Close()
		var s summary
		if err := dec.Decode(&s); err != nil || s.Type != "summary" {
			log.Fatalf("helper: %v %+v", err, s)
		}
		_ = cmd.Wait()
		return s
	}
}

// run performs one workload and returns units of work done and the unit rate.
func run(workload string, secs int) (units, rate float64) {
	in := func(cpu string, args ...string) *exec.Cmd {
		return exec.Command("ip", append([]string{"netns", "exec", nsA, "taskset", "-c", cpu}, args...)...)
	}
	if strings.HasPrefix(workload, "crr") {
		self, _ := os.Executable()
		out, err := in("1", self, "-client", strconv.Itoa(secs)).Output()
		if err != nil {
			log.Fatal(err)
		}
		n, _ := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
		return n, n / float64(secs)
	}
	cl := []string{"iperf3", "-J", "-c", server, "-t", strconv.Itoa(secs)}
	if workload == "udp64" {
		cl = append(cl, "-u", "-b", "0", "-l", "64")
	}
	out, err := in("1", cl...).Output()
	if err != nil {
		log.Fatalf("iperf3: %v\n%s", err, out)
	}
	var r struct {
		End struct {
			SumReceived struct {
				Bytes float64
				BPS   float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			Sum struct{ Packets, Seconds float64 }
		}
	}
	if err := json.Unmarshal(out, &r); err != nil {
		log.Fatal(err)
	}
	if workload == "udp64" {
		return r.End.Sum.Packets, r.End.Sum.Packets / r.End.Sum.Seconds
	}
	return r.End.SumReceived.Bytes / 1e9, r.End.SumReceived.BPS / 1e9
}

// args makes crr count and drain real events; other workloads never match.
func args(workload string, m mode) []string {
	if workload == "crr" {
		return append([]string{"-port", "7001"}, m.args...)
	}
	return m.args
}

func quantile(v []float64, q float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	p := q * float64(len(s)-1)
	i := int(p)
	if i+1 >= len(s) {
		return s[len(s)-1]
	}
	return s[i] + (p-float64(i))*(s[i+1]-s[i])
}

func main() {
	helper := flag.String("helper", "bin/t0trace-"+runtime.GOARCH, "tracer binary")
	rounds := flag.Int("rounds", 10, "rounds per workload")
	secs := flag.Int("secs", 2, "seconds per sample")
	loads := flag.String("workloads", "tcp,udp64,crr,crr-other", "workloads")
	client := flag.Int("client", 0, "internal")
	serve := flag.Bool("serve", false, "internal")
	flag.Parse()
	if *client > 0 {
		n := 0
		for end := time.Now().Add(time.Duration(*client) * time.Second); time.Now().Before(end); n++ {
			c, err := net.Dial("tcp", server+":7001")
			if err != nil {
				log.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, c) // the server closes first
			c.Close()
		}
		fmt.Println(n)
		return
	}
	if *serve {
		l, err := net.Listen("tcp", server+":7001")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("up")
		for {
			if c, err := l.Accept(); err == nil {
				c.Close()
			}
		}
	}

	for _, ns := range []string{nsA, nsB} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		sh("ip", "netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
	}
	sh("ip", "link", "add", "t0a", "netns", nsA, "type", "veth", "peer", "name", "t0b", "netns", nsB)
	for _, x := range [][3]string{{nsA, "t0a", "198.51.100.1/24"}, {nsB, "t0b", server + "/24"}} {
		sh("ip", "-n", x[0], "addr", "add", x[2], "dev", x[1])
		sh("ip", "-n", x[0], "link", "set", x[1], "up")
	}
	// TIME_WAIT lands on the server because it closes first.
	sh("ip", "netns", "exec", nsB, "sysctl", "-qw", "net.ipv4.tcp_max_tw_buckets=1000")
	ip := exec.Command("ip", "netns", "exec", nsB, "taskset", "-c", "2", "iperf3", "-s")
	if err := ip.Start(); err != nil {
		log.Fatal(err)
	}
	defer ip.Process.Kill()
	self, _ := os.Executable()
	sv := exec.Command("ip", "netns", "exec", nsB, "taskset", "-c", "2", self, "-serve")
	so, _ := sv.StdoutPipe()
	if err := sv.Start(); err != nil {
		log.Fatal(err)
	}
	defer sv.Process.Kill()
	bufio.NewScanner(so).Scan()
	time.Sleep(300 * time.Millisecond)

	enc := json.NewEncoder(os.Stdout)
	ncpu := float64(runtime.NumCPU())
	fmt.Fprintf(os.Stderr, "kernel=%s arch=%s cpus=%d rounds=%d secs=%d\n", strings.TrimSpace(sh("uname", "-r")), runtime.GOARCH, runtime.NumCPU(), *rounds, *secs)
	for _, w := range strings.Split(*loads, ",") {
		run(w, 1) // warm up
		modes := modes
		if w == "crr" {
			modes = append(modes[:len(modes):len(modes)], eventModes...)
		}
		got := map[string][]sample{}
		for r := 0; r < *rounds; r++ {
			for _, i := range rand.Perm(len(modes)) {
				m := modes[i]
				var stop func() summary
				if m.args != nil {
					stop = trace(*helper, args(w, m))
				}
				b0, t0 := cpu()
				units, rate := run(w, *secs)
				b1, t1 := cpu()
				s := sample{Workload: w, Mode: m.name, Round: r, Rate: rate, CPU: (b1 - b0) / (t1 - t0)}
				s.CPUPerUnit = s.CPU * ncpu * float64(*secs) / units
				if stop != nil {
					x := stop()
					s.Events, s.Lost = x.Events, x.Lost
				}
				got[m.name] = append(got[m.name], s)
				_ = enc.Encode(s)
			}
		}
		fmt.Fprintf(os.Stderr, "\n%s\n%-10s %34s %9s %8s %22s %10s %8s %7s\n", w, "mode", "rate median [p25,p75] (min..max)", "vs off", "cpu", "cpu/unit median", "events", "lost", "loss%")
		var base, baseC float64
		for _, m := range modes {
			var rate, c, cu []float64
			var ev, lost uint64
			for _, s := range got[m.name] {
				rate, c, cu = append(rate, s.Rate), append(c, s.CPU), append(cu, s.CPUPerUnit)
				ev += s.Events
				lost += s.Lost
			}
			med, mc := quantile(rate, .5), quantile(cu, .5)
			if m.name == "off" {
				base, baseC = med, mc
			}
			loss := 0.0
			if total := ev + lost; total > 0 {
				loss = 100 * float64(lost) / float64(total)
			}
			fmt.Fprintf(os.Stderr, "%-10s %.4g [%.4g,%.4g] (%.4g..%.4g) %+7.1f%% %6.1f%% %10.3g %+6.1f%% %10d %8d %6.2f%%\n", m.name, med, quantile(rate, .25), quantile(rate, .75), quantile(rate, 0), quantile(rate, 1), 100*(med/base-1), 100*quantile(c, .5), mc, 100*(mc/baseC-1), ev, lost, loss)
		}
		for _, m := range modes[3:4] { // per-call cost, measured by the kernel
			stop := trace(*helper, append([]string{"-stats"}, args(w, m)...))
			run(w, *secs)
			x := stop()
			fmt.Fprintf(os.Stderr, "  %s ns/call:", m.name)
			hooks := make([]string, 0, len(x.Runs))
			for h := range x.Runs {
				hooks = append(hooks, h)
			}
			sort.Strings(hooks)
			for _, h := range hooks {
				n := x.Runs[h]
				if n > 0 {
					fmt.Fprintf(os.Stderr, " %s=%.0f(n=%d)", h, float64(x.RunNs[h])/float64(n), n)
				}
			}
			fmt.Fprintln(os.Stderr)
		}
	}
}
