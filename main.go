package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang-14 -target bpf -D __TARGET_ARCH_x86 -type event bpf bpf/monitor.bpf.c

const (
	eventTypeOpen    = 0
	eventTypeConnect = 1
	eventTypeAlert   = 2
)

type Event struct {
	Pid       uint32
	Tgid      uint32
	Uid       uint32
	Gid       uint32
	Comm      [16]byte
	Timestamp uint64
	Type      uint8
	IsAlert   uint8
	_         [6]byte
	Data      [292]byte
}

type OpenEvent struct {
	Filename [256]byte
	Flags    uint32
	_        [32]byte
}

type ConnectEvent struct {
	Addr uint32
	Port uint16
	_    [2]byte
}

type AlertEvent struct {
	Filename  [256]byte
	AlertType [32]byte
	_         [4]byte
}

type AlertMessage struct {
	Timestamp   int64  `json:"timestamp"`
	AlertType   string `json:"alert_type"`
	Severity    string `json:"severity"`
	PID         uint32 `json:"pid"`
	TGID        uint32 `json:"tgid"`
	UID         uint32 `json:"uid"`
	GID         uint32 `json:"gid"`
	ProcessName string `json:"process_name"`
	FileName    string `json:"file_name"`
	Description string `json:"description"`
}

type DingTalkMessage struct {
	MsgType string `json:"msgtype"`
	Text    struct {
		Content string `json:"content"`
	} `json:"text"`
	At struct {
		IsAtAll bool `json:"isAtAll"`
	} `json:"at"`
}

type SlackMessage struct {
	Text        string       `json:"text"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

type Attachment struct {
	Color  string `json:"color"`
	Title  string `json:"title"`
	Fields []Field `json:"fields"`
}

type Field struct {
	Title string `json:"title"`
	Value string `json:"value"`
	Short bool   `json:"short"`
}

type AlertManager struct {
	dingTalkURL string
	slackURL    string
	client      *http.Client
	alertCache  map[string]time.Time
	cacheMu     sync.Mutex
	rateLimit   time.Duration
}

var (
	fileOpenTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ebpf_file_open_total",
			Help: "Total number of file open operations by process",
		},
		[]string{"pid", "comm"},
	)

	networkConnectTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ebpf_network_connect_total",
			Help: "Total number of network connect operations by process",
		},
		[]string{"pid", "comm", "dest_ip", "dest_port"},
	)

	processActivityScore = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "ebpf_process_activity_score",
			Help: "Activity score for each process (file opens + network connects)",
		},
		[]string{"pid", "comm"},
	)

	alertTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "ebpf_security_alerts_total",
			Help: "Total number of security alerts detected",
		},
		[]string{"alert_type", "pid", "comm"},
	)
)

func init() {
	prometheus.MustRegister(fileOpenTotal)
	prometheus.MustRegister(networkConnectTotal)
	prometheus.MustRegister(processActivityScore)
	prometheus.MustRegister(alertTotal)
}

func NewAlertManager() *AlertManager {
	return &AlertManager{
		dingTalkURL: os.Getenv("DINGTALK_WEBHOOK_URL"),
		slackURL:    os.Getenv("SLACK_WEBHOOK_URL"),
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
		alertCache: make(map[string]time.Time),
		rateLimit:  5 * time.Second,
	}
}

func (am *AlertManager) shouldSendAlert(key string) bool {
	am.cacheMu.Lock()
	defer am.cacheMu.Unlock()

	lastSent, exists := am.alertCache[key]
	if !exists || time.Since(lastSent) > am.rateLimit {
		am.alertCache[key] = time.Now()
		return true
	}
	return false
}

func (am *AlertManager) SendAlert(alert AlertMessage) error {
	key := fmt.Sprintf("%s-%d", alert.AlertType, alert.PID)
	if !am.shouldSendAlert(key) {
		log.Printf("Alert rate limited, skipping: %s (PID: %d)", alert.AlertType, alert.PID)
		return nil
	}

	log.Printf("🚨 SECURITY ALERT: %s - Process %s (PID: %d, UID: %d) attempting to write to %s",
		alert.AlertType, alert.ProcessName, alert.PID, alert.UID, alert.FileName)

	var errs []error

	if am.dingTalkURL != "" {
		if err := am.sendToDingTalk(alert); err != nil {
			errs = append(errs, fmt.Errorf("dingtalk: %w", err))
		}
	}

	if am.slackURL != "" {
		if err := am.sendToSlack(alert); err != nil {
			errs = append(errs, fmt.Errorf("slack: %w", err))
		}
	}

	if am.dingTalkURL == "" && am.slackURL == "" {
		log.Printf("No webhook URLs configured. Set DINGTALK_WEBHOOK_URL or SLACK_WEBHOOK_URL environment variable")
	}

	if len(errs) > 0 {
		return fmt.Errorf("failed to send alert to some webhooks: %v", errs)
	}
	return nil
}

func (am *AlertManager) sendToDingTalk(alert AlertMessage) error {
	content := fmt.Sprintf(`🚨 安全告警 - eBPF Monitor

告警类型: %s
严重程度: %s
进程名: %s
进程ID: %d
线程ID: %d
用户ID: %d
组ID: %d
目标文件: %s

描述: %s

时间: %s`,
		alert.AlertType,
		alert.Severity,
		alert.ProcessName,
		alert.PID,
		alert.TGID,
		alert.UID,
		alert.GID,
		alert.FileName,
		alert.Description,
		time.Unix(alert.Timestamp, 0).Format("2006-01-02 15:04:05"),
	)

	msg := DingTalkMessage{
		MsgType: "text",
	}
	msg.Text.Content = content
	msg.At.IsAtAll = false

	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	resp, err := am.client.Post(am.dingTalkURL, "application/json", bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	log.Printf("Alert sent to DingTalk successfully")
	return nil
}

func (am *AlertManager) sendToSlack(alert AlertMessage) error {
	msg := SlackMessage{
		Text: fmt.Sprintf("🚨 *Security Alert* - %s", alert.AlertType),
		Attachments: []Attachment{
			{
				Color: "danger",
				Title: alert.Description,
				Fields: []Field{
					{Title: "Process", Value: alert.ProcessName, Short: true},
					{Title: "PID", Value: fmt.Sprintf("%d", alert.PID), Short: true},
					{Title: "UID", Value: fmt.Sprintf("%d", alert.UID), Short: true},
					{Title: "GID", Value: fmt.Sprintf("%d", alert.GID), Short: true},
					{Title: "File", Value: alert.FileName, Short: false},
					{Title: "Time", Value: time.Unix(alert.Timestamp, 0).Format("2006-01-02 15:04:05"), Short: false},
				},
			},
		},
	}

	body, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	resp, err := am.client.Post(am.slackURL, "application/json", bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	log.Printf("Alert sent to Slack successfully")
	return nil
}

func checkRoot() bool {
	return os.Geteuid() == 0
}

func checkKernelVersion() (string, error) {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "", err
	}
	release := string(uts.Release[:])
	return strings.SplitN(release, "-", 2)[0], nil
}

func checkBTFAvailable() bool {
	btfPaths := []string{
		"/sys/kernel/btf/vmlinux",
		"/boot/vmlinux-%s",
	}

	if _, err := os.Stat(btfPaths[0]); err == nil {
		return true
	}

	kernelVersion, err := checkKernelVersion()
	if err != nil {
		return false
	}

	candidatePath := fmt.Sprintf(btfPaths[1], kernelVersion)
	if _, err := os.Stat(candidatePath); err == nil {
		return true
	}

	return false
}

func checkTracepointAvailable(category, name string) bool {
	path := fmt.Sprintf("/sys/kernel/debug/tracing/events/%s/%s", category, name)
	_, err := os.Stat(path)
	return err == nil
}

func checkBPFMount() bool {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "bpf")
}

func runDiagnostics() {
	log.Println("=== System Diagnostics ===")

	log.Printf("OS: %s/%s", runtime.GOOS, runtime.GOARCH)

	kernelVersion, err := checkKernelVersion()
	if err == nil {
		log.Printf("Kernel Version: %s", kernelVersion)
	} else {
		log.Printf("Kernel Version: unknown (%v)", err)
	}

	log.Printf("Root Privileges: %v", checkRoot())
	log.Printf("BTF Available: %v", checkBTFAvailable())
	log.Printf("BPF FS Mounted: %v", checkBPFMount())
	log.Printf("Tracepoint sys_enter_openat: %v", checkTracepointAvailable("syscalls", "sys_enter_openat"))
	log.Printf("Tracepoint sys_enter_connect: %v", checkTracepointAvailable("syscalls", "sys_enter_connect"))

	log.Println("==========================")
}

func loadBTF() (*btf.Spec, error) {
	spec, err := btf.LoadKernelSpec()
	if err == nil {
		return spec, nil
	}

	kernelVersion, err := checkKernelVersion()
	if err != nil {
		return nil, fmt.Errorf("failed to get kernel version: %w", err)
	}

	candidatePaths := []string{
		fmt.Sprintf("/boot/vmlinux-%s", kernelVersion),
		fmt.Sprintf("/usr/lib/debug/boot/vmlinux-%s", kernelVersion),
		"/sys/kernel/btf/vmlinux",
	}

	for _, path := range candidatePaths {
		if _, statErr := os.Stat(path); statErr == nil {
			f, err := os.Open(path)
			if err == nil {
				defer f.Close()
				spec, err := btf.LoadSpec(f)
				if err == nil {
					return spec, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("no BTF found, tried paths: %v, last error: %w", candidatePaths, err)
}

func intToIP(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d",
		byte(ip),
		byte(ip>>8),
		byte(ip>>16),
		byte(ip>>24))
}

func commToString(comm [16]byte) string {
	return string(bytes.Trim(comm[:], "\x00"))
}

func filenameToString(filename [256]byte) string {
	n := bytes.IndexByte(filename[:], 0)
	if n < 0 {
		return string(filename[:])
	}
	return string(filename[:n])
}

func main() {
	runDiagnostics()

	if !checkRoot() {
		log.Fatal("ERROR: This program requires root privileges. Please run with 'sudo'.")
	}

	if runtime.GOOS != "linux" {
		log.Fatalf("ERROR: eBPF is only supported on Linux. Current OS: %s", runtime.GOOS)
	}

	if !checkBTFAvailable() {
		log.Println("WARNING: BTF (BPF Type Format) not found.")
		log.Println("  For Ubuntu/Debian: sudo apt-get install linux-tools-$(uname -r)")
		log.Println("  Or install pahole and recompile kernel with CONFIG_DEBUG_INFO_BTF=y")
	}

	if !checkBPFMount() {
		log.Println("WARNING: BPF filesystem not mounted. Trying to mount...")
		err := syscall.Mount("bpf", "/sys/fs/bpf", "bpf", 0, "")
		if err != nil {
			log.Printf("  Failed to mount BPF filesystem: %v", err)
		} else {
			log.Println("  Successfully mounted BPF filesystem")
		}
	}

	alertManager := NewAlertManager()
	if alertManager.dingTalkURL != "" {
		log.Println("DingTalk webhook enabled")
	}
	if alertManager.slackURL != "" {
		log.Println("Slack webhook enabled")
	}

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Printf("Warning: Failed to remove memlock limit: %v", err)
		log.Println("  This may cause issues with large eBPF programs")
	}

	btfSpec, err := loadBTF()
	if err != nil {
		log.Printf("Warning: Could not load BTF spec: %v", err)
		log.Println("  Program will attempt to run without CO-RE relocation")
	}

	collectionOpts := &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{
			KernelTypes: btfSpec,
			LogLevel:    ebpf.LogLevelBranch,
		},
		Maps: ebpf.MapOptions{
			PinPath: filepath.Join("/sys/fs/bpf", "ebpf-monitor"),
		},
	}

	spec, err := loadBpf()
	if err != nil {
		log.Fatalf("Failed to load BPF spec: %v", err)
	}

	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, collectionOpts); err != nil {
		var (
			verr   *ebpf.VerifierError
			btfErr *btf.ErrNotFound
		)
		if errors.As(err, &verr) {
			log.Fatalf("Verifier error loading BPF objects: %v\n%+v", err, verr)
		} else if errors.As(err, &btfErr) {
			log.Fatalf("BTF error: %v. Please ensure kernel has BTF enabled (CONFIG_DEBUG_INFO_BTF=y)", err)
		}
		log.Fatalf("Failed to load BPF objects: %v", err)
	}
	defer objs.Close()

	log.Println("BPF objects loaded successfully")

	openLink, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.TracepointSysEnterOpenat, nil)
	if err != nil {
		log.Fatalf("Failed to attach openat tracepoint: %v", err)
	}
	defer openLink.Close()
	log.Println("Attached to sys_enter_openat tracepoint")

	connectLink, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.TracepointSysEnterConnect, nil)
	if err != nil {
		log.Fatalf("Failed to attach connect tracepoint: %v", err)
	}
	defer connectLink.Close()
	log.Println("Attached to sys_enter_connect tracepoint")

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("Failed to create ringbuf reader: %v", err)
	}
	defer rd.Close()

	go func() {
		<-stopper
		log.Println("Received shutdown signal...")
		if err := rd.Close(); err != nil {
			log.Printf("Error closing ringbuf reader: %v", err)
		}
	}()

	go func() {
		http.Handle("/metrics", promhttp.Handler())
		log.Printf("Prometheus metrics exposed on http://localhost:9090/metrics")
		if err := http.ListenAndServe(":9090", nil); err != nil && err != http.ErrServerClosed {
			log.Printf("Failed to start HTTP server: %v", err)
		}
	}()

	log.Println("")
	log.Println("eBPF monitor started successfully!")
	log.Println("Monitoring file opens, network connections, and security anomalies...")
	log.Println("Press Ctrl+C to stop")
	log.Println("")

	processActivity := make(map[string]uint64)

	for {
		record, err := rd.Read()
		if err != nil {
			if err == ringbuf.ErrClosed {
				log.Println("Ring buffer closed, exiting gracefully...")
				return
			}
			log.Printf("Error reading from ringbuf: %v", err)
			continue
		}

		var event Event
		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("Error parsing event: %v", err)
			continue
		}

		pidStr := fmt.Sprintf("%d", event.Tgid)
		commStr := commToString(event.Comm)
		processKey := fmt.Sprintf("%s_%s", pidStr, commStr)

		switch event.Type {
		case eventTypeOpen:
			var openEvent OpenEvent
			if err := binary.Read(bytes.NewBuffer(event.Data[:]), binary.LittleEndian, &openEvent); err != nil {
				log.Printf("Error parsing open event: %v", err)
				continue
			}
			filename := filenameToString(openEvent.Filename)
			log.Printf("[OPEN] PID: %d, Comm: %s, File: %s", event.Tgid, commStr, filename)

			fileOpenTotal.WithLabelValues(pidStr, commStr).Inc()
			processActivity[processKey]++
			processActivityScore.WithLabelValues(pidStr, commStr).Set(float64(processActivity[processKey]))

		case eventTypeConnect:
			var connectEvent ConnectEvent
			if err := binary.Read(bytes.NewBuffer(event.Data[:]), binary.LittleEndian, &connectEvent); err != nil {
				log.Printf("Error parsing connect event: %v", err)
				continue
			}
			if connectEvent.Addr != 0 && connectEvent.Port != 0 {
				destIP := intToIP(connectEvent.Addr)
				destPort := fmt.Sprintf("%d", connectEvent.Port)
				log.Printf("[CONNECT] PID: %d, Comm: %s, Dest: %s:%s", event.Tgid, commStr, destIP, destPort)

				networkConnectTotal.WithLabelValues(pidStr, commStr, destIP, destPort).Inc()
				processActivity[processKey]++
				processActivityScore.WithLabelValues(pidStr, commStr).Set(float64(processActivity[processKey]))
			}

		case eventTypeAlert:
			var alertEvent AlertEvent
			if err := binary.Read(bytes.NewBuffer(event.Data[:]), binary.LittleEndian, &alertEvent); err != nil {
				log.Printf("Error parsing alert event: %v", err)
				continue
			}
			filename := filenameToString(alertEvent.Filename)
			alertType := bytesToString(alertEvent.AlertType[:])

			alertMsg := AlertMessage{
				Timestamp:   int64(event.Timestamp / 1000000000),
				AlertType:   alertType,
				Severity:    "HIGH",
				PID:         event.Pid,
				TGID:        event.Tgid,
				UID:         event.Uid,
				GID:         event.Gid,
				ProcessName: commStr,
				FileName:    filename,
				Description: fmt.Sprintf("Non-root process attempting to write to sensitive file: %s", filename),
			}

			alertTotal.WithLabelValues(alertType, pidStr, commStr).Inc()

			go func(am *AlertManager, msg AlertMessage) {
				if err := am.SendAlert(msg); err != nil {
					log.Printf("Failed to send alert: %v", err)
				}
			}(alertManager, alertMsg)
		}
	}
}

func bytesToString(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n < 0 {
		return string(b)
	}
	return string(b[:n])
}
