// Command harness scans images with the scanning package and records what each
// scan cost. It runs inside the benchmark's container; see ../README.md.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tgrecojr/whalewatch/internal/logging"
	"github.com/tgrecojr/whalewatch/internal/result"
	"github.com/tgrecojr/whalewatch/internal/scanning"
)

const (
	scanID = "00000000-0000-4000-8000-000000000000"
	cgroup = "/sys/fs/cgroup"
)

type scan struct {
	Image        string            `json:"image"`
	CatalogS     float64           `json:"catalog_s"`
	GrypeS       float64           `json:"grype_s"`
	TrivyS       float64           `json:"trivy_s"`
	TotalS       float64           `json:"total_s"`
	Statuses     map[string]string `json:"statuses"`
	Completeness string            `json:"completeness"`
	Outcome      string            `json:"outcome"`
	Packages     int               `json:"packages"`
	Findings     int               `json:"findings"`
	SBOMBytes    int               `json:"sbom_bytes"`
}

// results is what one container run measured. The peaks and the CPU time cover
// all of its scans together.
type results struct {
	Versions        map[string]string `json:"versions"`
	Concurrency     int               `json:"concurrency"`
	Scans           []scan            `json:"scans"`
	WallS           float64           `json:"wall_s"`
	CPUS            float64           `json:"cpu_s"`
	AnonPeak        int64             `json:"anon_peak_bytes"`
	CgroupPeak      int64             `json:"cgroup_peak_bytes"`
	OOMKills        int64             `json:"oom_kills"`
	RSSPeak         map[string]int64  `json:"rss_peak_bytes"` // by process name
	ScratchPeakByte int64             `json:"scratch_peak_bytes"`
}

func main() {
	if err := run(); err != nil {
		panic(err)
	}
}

func run() error {
	layouts := flag.String("layouts", "/data/layouts", "directory of OCI layouts")
	snapshot := flag.String("snapshot", "/data/db", "vulnerability data snapshot")
	out := flag.String("out", "/tmp/results.json", "file to write the results to")
	concurrency := flag.Int("concurrency", 1, "scans running at once")
	flag.Parse()

	limits := scanning.Limits{Time: 30 * time.Minute, OutputBytes: 1 << 30}
	config := scanning.Config{
		CatalogLimits: limits, GrypeLimits: limits, TrivyLimits: limits,
		Log: logging.New(logging.Config{Out: io.Discard, Service: logging.ServiceWorker}),
	}
	for name, tool := range map[string]*scanning.Tool{"syft": &config.Syft, "grype": &config.Grype, "trivy": &config.Trivy} {
		path := "/usr/local/bin/" + name
		sum, err := digest(path)
		if err != nil {
			return err
		}
		*tool = scanning.Tool{Path: path, SHA256: sum}
	}
	scanner, err := scanning.New(config)
	if err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("", "scratch-")
	if err != nil {
		return err
	}

	got := results{Concurrency: *concurrency, Scans: make([]scan, flag.NArg()), RSSPeak: map[string]int64{}}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		sample(stop, scratch, &got)
	}()

	began, cpu := time.Now(), field(cgroup+"/cpu.stat", "usage_usec")
	queue := make(chan int)
	var wait sync.WaitGroup
	problems := make([]error, flag.NArg())
	var versions sync.Once
	for range *concurrency {
		wait.Add(1)
		go func() {
			defer wait.Done()
			for i := range queue {
				var report scanning.Report
				got.Scans[i], report, problems[i] = one(scanner, filepath.Join(*layouts, flag.Arg(i)), *snapshot, scratch)
				versions.Do(func() {
					got.Versions = map[string]string{"syft": report.Cataloger.Version}
					for _, a := range report.Adapters {
						got.Versions[string(a.Scanner)] = a.Version
					}
				})
			}
		}()
	}
	for i := range flag.NArg() {
		queue <- i
	}
	close(queue)
	wait.Wait()
	got.WallS = time.Since(began).Seconds()
	got.CPUS = float64(field(cgroup+"/cpu.stat", "usage_usec")-cpu) / 1e6
	close(stop)
	<-stopped
	got.CgroupPeak = number(cgroup + "/memory.peak")
	got.OOMKills = field(cgroup+"/memory.events", "oom_kill")

	if err := errors.Join(problems...); err != nil {
		return err
	}
	data, err := json.Marshal(got)
	if err != nil {
		return err
	}
	return os.WriteFile(*out, data, 0o600)
}

// digest hashes a file without holding it in memory, which would count against
// the worker's peak.
func digest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	return hex.EncodeToString(hash.Sum(nil)), err
}

// one scans one image in a scratch directory of its own, then removes it.
func one(scanner *scanning.Scanner, layout, snapshot, parent string) (scan, scanning.Report, error) {
	dir, err := os.MkdirTemp(parent, "scan-")
	if err != nil {
		return scan{}, scanning.Report{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	start := time.Now()
	report := scanner.Scan(context.Background(), scanning.Request{
		ScanID: scanID, CorrelationID: "benchmark", Attempt: 1,
		Layout: layout, Snapshot: snapshot, Scratch: dir, StartedAt: start,
	})
	total := time.Since(start)
	merged := result.Merge(result.Input{
		ScanID: scanID, StartedAt: start, CompletedAt: time.Now(), SnapshotID: "benchmark",
		MaxDatabaseAge: 10 * 365 * 24 * time.Hour,
		Cataloger:      report.Cataloger, Adapters: report.Adapters, Failures: report.Failures,
		SBOM: result.SBOMInput{Produced: report.SBOM != nil, Stored: true},
	})
	out := scan{
		Image:    filepath.Base(layout),
		CatalogS: report.CatalogDuration.Seconds(),
		GrypeS:   report.ScannerDurations[logging.ScannerGrype].Seconds(),
		TrivyS:   report.ScannerDurations[logging.ScannerTrivy].Seconds(),
		TotalS:   total.Seconds(),
		Statuses: map[string]string{"syft": string(report.Cataloger.Status)},
		Packages: len(report.Cataloger.Packages), Findings: len(merged.Findings), SBOMBytes: len(report.SBOM),
		Completeness: string(merged.Completeness.Status), Outcome: string(merged.Outcome),
	}
	for _, a := range report.Adapters {
		out.Statuses[string(a.Scanner)] = string(a.Status)
	}
	return out, report, nil
}

// sample records peaks until stopped. A process or file that goes away between
// samples is passed over.
func sample(stop <-chan struct{}, scratch string, got *results) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		got.AnonPeak = max(got.AnonPeak, field(cgroup+"/memory.stat", "anon"))
		processes, _ := filepath.Glob("/proc/[0-9]*/status")
		for _, path := range processes {
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var name string
			for line := range strings.Lines(string(data)) {
				key, value, _ := strings.Cut(line, ":")
				switch key {
				case "Name":
					name = strings.TrimSpace(value)
				case "VmHWM": // the process's own peak, in kB
					kb, _ := strconv.ParseInt(strings.Fields(value)[0], 10, 64)
					got.RSSPeak[name] = max(got.RSSPeak[name], kb*1024)
				}
			}
		}
		if i%4 == 0 {
			got.ScratchPeakByte = max(got.ScratchPeakByte, used(scratch))
		}
	}
}

// used is the disk space the files under a directory take.
func used(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := entry.Info(); err == nil {
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				total += int64(stat.Blocks) * 512
			}
		}
		return nil
	})
	return total
}

// number reads a file holding one number.
func number(path string) int64 {
	data, _ := os.ReadFile(path)
	n, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return n
}

// field reads one "name value" line.
func field(path, name string) int64 {
	data, _ := os.ReadFile(path)
	for line := range strings.Lines(string(data)) {
		if parts := strings.Fields(line); len(parts) == 2 && parts[0] == name {
			n, _ := strconv.ParseInt(parts[1], 10, 64)
			return n
		}
	}
	return 0
}
