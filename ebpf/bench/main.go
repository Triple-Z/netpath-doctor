//go:build linux

// Command bench measures what the hooks of netpath-doctor-ebpf cost. It is a
// development tool: it needs root, iperf3, at least four CPUs and a disposable
// machine. Two network namespaces are joined by a veth pair, so every packet
// passes the sending and the receiving side on the same machine. The order of
// the modes is random in every round, so that drift does not favour one.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Triple-Z/netpath-doctor/internal/ktrace"
)

const (
	nsA, nsB = "npdba", "npdbb"
	server   = "198.51.100.2"
)

// off2 is the same as off and shows the noise.
var modes = []string{"off", "off2", ktrace.ModeWatch, ktrace.ModeProbe}

type sample struct {
	Workload, Mode string
	Round          int
	Rate           float64 // Gbit/s, packets/s or connections/s
	CPUPerUnit     float64 // CPU seconds of the whole machine per unit of work
	Events, Lost   int64
}

func sh(args ...string) string {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		log.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

func busy() (sec float64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		log.Fatal(err)
	}
	for i, v := range strings.Fields(strings.SplitN(string(b), "\n", 2)[0])[1:9] {
		if n, _ := strconv.ParseFloat(v, 64); i != 3 && i != 4 {
			sec += n / 100
		}
	}
	return
}

// trace runs the helper on a CPU of its own; it follows this process.
func trace(helper, mode string, prefix ...string) (stop func() (events, lost int64)) {
	args := append(prefix, "taskset", "-c", "3", helper, "-protocol", strconv.Itoa(ktrace.ProtocolVersion), "-mode", mode)
	if mode == ktrace.ModeWatch {
		args = append(args, "-pids", strconv.Itoa(os.Getpid()))
	}
	cmd := exec.Command(args[0], args[1:]...)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	br := bufio.NewReaderSize(out, 1<<20)
	first, err := br.ReadBytes('\n')
	var m ktrace.Message
	if err != nil || json.Unmarshal(first, &m) != nil || m.Type != ktrace.TypeReady || m.ReasonCode != "" {
		log.Fatalf("helper: %v %s", err, first)
	}
	done := make(chan struct{})
	var events, lost int64
	go func() {
		defer close(done)
		for {
			line, err := br.ReadSlice('\n')
			if err != nil {
				return
			}
			if bytes.HasPrefix(line, []byte(`{"type":"event"`)) {
				events++
				continue
			}
			m = ktrace.Message{}
			if json.Unmarshal(line, &m) != nil || m.Type != ktrace.TypeSummary {
				log.Fatalf("helper: %s", line)
			}
			lost = m.Lost
		}
	}()
	return func() (int64, int64) {
		in.Close()
		<-done
		_ = cmd.Wait()
		return events, lost
	}
}

type result struct {
	Units        float64
	Events, Lost int64
}

// client opens short connections, followed by a helper of its own if asked to.
func client(secs int, helper, mode string) {
	var r result
	stop := func() (int64, int64) { return 0, 0 }
	if mode != "" {
		stop = trace(helper, mode)
	}
	for end := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(end); r.Units++ {
		c, err := net.Dial("tcp", server+":7001")
		if err != nil {
			log.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, c) // the server closes first
		c.Close()
	}
	r.Events, r.Lost = stop()
	_ = json.NewEncoder(os.Stdout).Encode(r)
}

func serve() {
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

// run performs one workload under one mode.
func run(workload, helper, mode string, secs int) (s sample) {
	follow := mode
	if strings.HasPrefix(mode, "off") {
		follow = ""
	}
	in := func(args ...string) []byte {
		c := exec.Command("ip", append([]string{"netns", "exec", nsA, "taskset", "-c", "1"}, args...)...)
		c.Stderr = os.Stderr
		out, err := c.Output()
		if err != nil {
			log.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	s = sample{Workload: workload, Mode: mode}
	var units float64
	if workload == "crr" {
		self, _ := os.Executable()
		b := busy()
		var r result
		if err := json.Unmarshal(in(self, "-client", strconv.Itoa(secs), "-helper", helper, "-follow", follow), &r); err != nil {
			log.Fatal(err)
		}
		units, s.Events, s.Lost = r.Units, r.Events, r.Lost
		s.Rate, s.CPUPerUnit = units/float64(secs), (busy()-b)/units
		return s
	}
	// Everything else belongs to a process that is not followed.
	if follow != "" {
		stop := trace(helper, follow, "ip", "netns", "exec", nsA)
		defer func() {
			// The kernel may skip a program that interrupts itself, which
			// counts as lost whoever the packet belongs to.
			if s.Events, s.Lost = stop(); s.Events != 0 {
				log.Fatalf("%s/%s: %d events from processes that are not followed", workload, mode, s.Events)
			}
		}()
	}
	b := busy()
	if workload == "crr-other" {
		self, _ := os.Executable()
		var r result
		if err := json.Unmarshal(in(self, "-client", strconv.Itoa(secs)), &r); err != nil {
			log.Fatal(err)
		}
		s.Rate, s.CPUPerUnit = r.Units/float64(secs), (busy()-b)/r.Units
		return s
	}
	args := []string{"iperf3", "-J", "-c", server, "-t", strconv.Itoa(secs)}
	if workload == "udp64" {
		args = append(args, "-u", "-b", "0", "-l", "64")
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
	if err := json.Unmarshal(in(args...), &r); err != nil {
		log.Fatal(err)
	}
	used := busy() - b
	if workload == "udp64" {
		s.Rate, s.CPUPerUnit = r.End.Sum.Packets/r.End.Sum.Seconds, used/r.End.Sum.Packets
	} else {
		s.Rate, s.CPUPerUnit = r.End.SumReceived.BPS/1e9, used/(r.End.SumReceived.Bytes/1e9)
	}
	return s
}

func quantile(v []float64, q float64) float64 {
	s := slices.Sorted(slices.Values(v))
	p := q * float64(len(s)-1)
	i := int(p)
	if i+1 >= len(s) {
		return s[len(s)-1]
	}
	return s[i] + (p-float64(i))*(s[i+1]-s[i])
}

func main() {
	helper := flag.String("helper", "bin/netpath-doctor-ebpf-"+runtime.GOARCH, "helper binary")
	rounds := flag.Int("rounds", 10, "rounds per workload")
	secs := flag.Int("secs", 2, "seconds per sample")
	loads := flag.String("workloads", "tcp,udp64,crr,crr-other", "workloads")
	clientSecs := flag.Int("client", 0, "internal")
	follow := flag.String("follow", "", "internal")
	server1 := flag.Bool("serve", false, "internal")
	flag.Parse()
	path, err := filepath.Abs(*helper)
	if err != nil {
		log.Fatal(err)
	}
	switch {
	case *clientSecs > 0:
		client(*clientSecs, path, *follow)
		return
	case *server1:
		serve()
	}

	for _, ns := range []string{nsA, nsB} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
		sh("ip", "netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
	}
	sh("ip", "link", "add", "npda", "netns", nsA, "type", "veth", "peer", "name", "npdb", "netns", nsB)
	for _, x := range [][3]string{{nsA, "npda", "198.51.100.1/24"}, {nsB, "npdb", server + "/24"}} {
		sh("ip", "-n", x[0], "addr", "add", x[2], "dev", x[1])
		sh("ip", "-n", x[0], "link", "set", x[1], "up")
	}
	// TIME_WAIT lands on the server because it closes first.
	sh("ip", "netns", "exec", nsB, "sysctl", "-qw", "net.ipv4.tcp_max_tw_buckets=1000")
	self, _ := os.Executable()
	for _, args := range [][]string{{"iperf3", "-s"}, {self, "-serve"}} {
		c := exec.Command("ip", append([]string{"netns", "exec", nsB, "taskset", "-c", "2"}, args...)...)
		if err := c.Start(); err != nil {
			log.Fatal(err)
		}
		defer c.Process.Kill()
	}
	time.Sleep(time.Second)

	enc := json.NewEncoder(os.Stdout)
	fmt.Fprintf(os.Stderr, "kernel=%s arch=%s cpus=%d rounds=%d secs=%d\n", strings.TrimSpace(sh("uname", "-r")), runtime.GOARCH, runtime.NumCPU(), *rounds, *secs)
	for _, w := range strings.Split(*loads, ",") {
		run(w, path, "off", 1) // warm up
		rate, cpu := map[string][]float64{}, map[string][]float64{}
		events, lost := map[string]int64{}, map[string]int64{}
		for r := 0; r < *rounds; r++ {
			for _, i := range rand.Perm(len(modes)) {
				s := run(w, path, modes[i], *secs)
				s.Round = r
				_ = enc.Encode(s)
				m := s.Mode
				rate[m], cpu[m] = append(rate[m], s.Rate), append(cpu[m], s.CPUPerUnit)
				events[m] += s.Events
				lost[m] += s.Lost
			}
		}
		fmt.Fprintf(os.Stderr, "\n%s: median [p25,p75], change against off, CPU per unit, events, lost\n", w)
		base, baseCPU := quantile(rate["off"], .5), quantile(cpu["off"], .5)
		for _, m := range modes {
			fmt.Fprintf(os.Stderr, "%-6s %.4g [%.4g,%.4g] %+6.1f%%  cpu %+6.1f%%  %d %d\n", m, quantile(rate[m], .5), quantile(rate[m], .25), quantile(rate[m], .75),
				100*(quantile(rate[m], .5)/base-1), 100*(quantile(cpu[m], .5)/baseCPU-1), events[m], lost[m])
		}
	}
}
