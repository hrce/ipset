package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultListenAddr     = ":8080"
	dataFilePath          = "data/ip_store.json"
	configFilePath        = "data/config.json"
	backupDirPath         = "data/backups"
	defaultAdminUser      = "admin"
	defaultAdminPass      = "admin123"
	defaultChainName      = "IPSET_ADMIN_ALLOW"
	defaultCommentPrefix  = "ipset-admin"
	rollbackIdleWindow    = 10 * time.Minute
	activityCheckInterval = 30 * time.Second
)

//go:embed templates/index.html
var templateFS embed.FS

type IPEntry struct {
	Target    string    `json:"target"`
	Remark    string    `json:"remark"`
	CreatedAt time.Time `json:"createdAt"`
}

type Store struct {
	mu      sync.RWMutex
	Entries []IPEntry `json:"entries"`
}

type Firewall struct {
	ChainName      string
	CommentPrefix  string
	ProtectedPorts []PortRange
}

type App struct {
	store             *Store
	tmpl              *template.Template
	adminUser         string
	adminPass         string
	firewall          Firewall
	backupPath        string
	listenAddr        string
	lastActivityMu    sync.RWMutex
	lastActivityAt    time.Time
	rollbackTriggered bool
	confirmDeadline   time.Time
	confirmed         bool
	stateMu           sync.RWMutex
	rollbackMu        sync.Mutex
}

func (a *App) resetConfirmation() {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.confirmed = false
	a.confirmDeadline = time.Now().Add(rollbackIdleWindow)
}

func (a *App) setConfirmed() {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.confirmed = true
}

type PageData struct {
	Entries             []IPEntry
	CurrentIP           string
	ListenAddr          string
	AuthUser            string
	DataFilePath        string
	ConfigFilePath      string
	BackupPath          string
	ChainName           string
	ProtectedPorts      []string
	IdleWindow          string
	Confirmed           bool
	ConfirmDeadline     string
	ProtectedPortsInput string
}

type addRequest struct {
	Target string `json:"target"`
	Remark string `json:"remark"`
}

type updateRemarkRequest struct {
	Target string `json:"target"`
	Remark string `json:"remark"`
}

type portsUpdateRequest struct {
	Ports string `json:"ports"`
}

type appConfig struct {
	ListenAddr         string   `json:"listenAddr"`
	Username           string   `json:"username"`
	Password           string   `json:"password"`
	ProtectedTCPPorts  []int    `json:"protectedTcpPorts,omitempty"`
	ProtectedPortRules []string `json:"protectedPortRules,omitempty"`
}

type targetSpec struct {
	Normalized string
	RuleArgs   []string
}

type PortRange struct {
	From int
	To   int
}

func main() {
	cfg, listenAddr, err := loadAppConfig(configFilePath)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}
	portRanges, err := loadProtectedPortsFromConfig(cfg)
	if err != nil {
		log.Fatalf("load ports config failed: %v", err)
	}
	chainName := envOrDefault("CHAIN_NAME", defaultChainName)

	store, err := loadStore(dataFilePath)
	if err != nil {
		log.Fatalf("load store failed: %v", err)
	}

	if err := preflightCheck(portRanges); err != nil {
		log.Fatalf("preflight check failed: %v", err)
	}
	backupPath, err := backupIptables(backupDirPath)
	if err != nil {
		log.Fatalf("backup iptables failed: %v", err)
	}

	tmpl, err := template.ParseFS(templateFS, "templates/index.html")
	if err != nil {
		log.Fatalf("parse template failed: %v", err)
	}

	firewall := Firewall{
		ChainName:      chainName,
		CommentPrefix:  defaultCommentPrefix,
		ProtectedPorts: portRanges,
	}
	if err := firewall.ApplyStrictPolicy(store.list()); err != nil {
		_ = restoreIptables(backupPath)
		log.Fatalf("apply strict firewall policy failed: %v", err)
	}

	app := &App{
		store:           store,
		tmpl:            tmpl,
		adminUser:       cfg.Username,
		adminPass:       cfg.Password,
		firewall:        firewall,
		backupPath:      backupPath,
		listenAddr:      listenAddr,
		lastActivityAt:  time.Now(),
		confirmed:       true,
		confirmDeadline: time.Now().Add(rollbackIdleWindow),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go app.monitorRollback(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", app.handleHealth)
	mux.HandleFunc("/", app.requireBasicAuth(app.handleIndex))
	mux.HandleFunc("/api/entries", app.requireBasicAuth(app.handleEntries))
	mux.HandleFunc("/api/current-ip", app.requireBasicAuth(app.handleCurrentIP))
	mux.HandleFunc("/api/add-current", app.requireBasicAuth(app.handleAddCurrentIP))
	mux.HandleFunc("/api/delete", app.requireBasicAuth(app.handleDeleteEntry))
	mux.HandleFunc("/api/remark", app.requireBasicAuth(app.handleUpdateRemark))
	mux.HandleFunc("/api/confirm", app.requireBasicAuth(app.handleConfirmApply))
	mux.HandleFunc("/api/status", app.requireBasicAuth(app.handleStatus))
	mux.HandleFunc("/api/ports", app.requireBasicAuth(app.handlePorts))

	server := &http.Server{
		Addr:              listenAddr,
		Handler:           logRequest(app.trackActivityMiddleware(mux)),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("listening on %s", listenAddr)
	log.Printf("data=%s config=%s chain=%s backup=%s", dataFilePath, configFilePath, chainName, backupPath)
	log.Printf("whitelist protection enabled for TCP ports=%v, other ports remain open", formatPortRanges(portRanges))
	log.Printf("preflight ok: current configured protected ports included")
	log.Printf("confirmation required within %s or restore backup automatically", rollbackIdleWindow)
	log.Printf("manual confirmation only: refresh page or verify other protected services, then click confirm")
	log.Printf("targets support exact IP or CIDR only")
	log.Printf("requires root and iptables installed")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func loadStore(path string) (*Store, error) { return loadStoreImpl(path) }

func loadStoreImpl(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		store := &Store{Entries: []IPEntry{}}
		if err := store.save(path); err != nil {
			return nil, err
		}
		return store, nil
	} else if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	store := &Store{}
	if len(strings.TrimSpace(string(content))) == 0 {
		store.Entries = []IPEntry{}
		return store, nil
	}
	if err := json.Unmarshal(content, store); err != nil {
		return nil, err
	}
	if store.Entries == nil {
		store.Entries = []IPEntry{}
	}
	migrated := false
	for i, entry := range store.Entries {
		target := strings.TrimSpace(entry.Target)
		if target == "" {
			target = strings.TrimSpace(readLegacyTarget(content, i))
			if target != "" {
				migrated = true
			}
		}
		spec, err := parseTarget(target)
		if err != nil {
			return nil, fmt.Errorf("invalid target in store %q: %w", target, err)
		}
		store.Entries[i].Target = spec.Normalized
	}
	store.sortEntries()
	if migrated {
		if err := store.save(path); err != nil {
			return nil, err
		}
	}
	return store, nil
}

func readLegacyTarget(content []byte, index int) string {
	var raw struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(content, &raw); err != nil {
		return ""
	}
	if index < 0 || index >= len(raw.Entries) {
		return ""
	}
	for _, key := range []string{"target", "ip"} {
		value, ok := raw.Entries[index][key].(string)
		if ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func loadAppConfig(path string) (appConfig, string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return appConfig{}, "", err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		cfg := appConfig{
			ListenAddr:         defaultListenAddr,
			Username:           defaultAdminUser,
			Password:           defaultAdminPass,
			ProtectedPortRules: []string{"8080"},
		}
		if err := saveAppConfig(path, cfg); err != nil {
			return appConfig{}, "", err
		}
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return appConfig{}, "", err
	}
	cfg := appConfig{}
	if len(strings.TrimSpace(string(content))) > 0 {
		if err := json.Unmarshal(content, &cfg); err != nil {
			return appConfig{}, "", err
		}
	}
	cfg.ListenAddr = strings.TrimSpace(cfg.ListenAddr)
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.Username == "" {
		cfg.Username = defaultAdminUser
	}
	if cfg.Password == "" {
		cfg.Password = defaultAdminPass
	}
	if err := validateListenAddr(cfg.ListenAddr); err != nil {
		return appConfig{}, "", err
	}
	return cfg, cfg.ListenAddr, nil
}

func saveAppConfig(path string, cfg appConfig) error {
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o600)
}

func loadProtectedPortsFromConfig(cfg appConfig) ([]PortRange, error) {
	rules := make([]string, 0, len(cfg.ProtectedPortRules)+len(cfg.ProtectedTCPPorts))
	rules = append(rules, cfg.ProtectedPortRules...)
	for _, port := range cfg.ProtectedTCPPorts {
		rules = append(rules, strconv.Itoa(port))
	}
	return normalizePortRules(rules)
}

func saveProtectedPortsToConfig(path string, cfg appConfig, ranges []PortRange) error {
	cfg.ProtectedPortRules = formatPortRanges(ranges)
	cfg.ProtectedTCPPorts = nil
	return saveAppConfig(path, cfg)
}

func normalizePortRules(values []string) ([]PortRange, error) {
	unique := make(map[string]PortRange)
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		pr, err := parsePortRange(value)
		if err != nil {
			return nil, err
		}
		unique[pr.String()] = pr
	}
	ranges := make([]PortRange, 0, len(unique))
	for _, pr := range unique {
		ranges = append(ranges, pr)
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].From == ranges[j].From {
			return ranges[i].To < ranges[j].To
		}
		return ranges[i].From < ranges[j].From
	})
	return ranges, nil
}

func parsePortRange(value string) (PortRange, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return PortRange{}, errors.New("protected port rule is empty")
	}
	parts := strings.Split(value, "-")
	if len(parts) > 2 {
		return PortRange{}, fmt.Errorf("invalid port range: %s", value)
	}
	from, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || from < 1 || from > 65535 {
		return PortRange{}, fmt.Errorf("invalid tcp port: %s", value)
	}
	to := from
	if len(parts) == 2 {
		to, err = strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || to < 1 || to > 65535 || to < from {
			return PortRange{}, fmt.Errorf("invalid tcp port: %s", value)
		}
	}
	return PortRange{From: from, To: to}, nil
}

func (p PortRange) String() string {
	if p.From == p.To {
		return strconv.Itoa(p.From)
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

func formatPortRanges(ranges []PortRange) []string {
	result := make([]string, 0, len(ranges))
	for _, pr := range ranges {
		result = append(result, pr.String())
	}
	return result
}

func preflightCheck(ports []PortRange) error {
	if len(ports) == 0 {
		return errors.New("protected port list is empty")
	}
	if _, err := captureCommand("iptables-save"); err != nil {
		return fmt.Errorf("iptables-save unavailable: %w", err)
	}
	if _, err := captureCommand("iptables-restore", "--help"); err != nil {
		return fmt.Errorf("iptables-restore unavailable: %w", err)
	}
	if _, err := captureCommand("ss", "-Htan"); err != nil {
		return fmt.Errorf("ss unavailable: %w", err)
	}
	return nil
}

func backupIptables(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	content, err := captureCommand("iptables-save")
	if err != nil {
		return "", err
	}
	filePath := filepath.Join(dir, time.Now().UTC().Format("20060102-150405")+"-iptables.rules")
	if err := os.WriteFile(filePath, []byte(content), 0o600); err != nil {
		return "", err
	}
	// 同步备份配置文件和 IP 存储文件，确保回滚时三者一致
	configBackupPath := backupConfigPath(filePath)
	if configData, err := os.ReadFile(configFilePath); err == nil {
		if err := os.WriteFile(configBackupPath, configData, 0o600); err != nil {
			return "", fmt.Errorf("backup config failed: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read config for backup failed: %w", err)
	}
	storeBackupPath := backupStorePath(filePath)
	if storeData, err := os.ReadFile(dataFilePath); err == nil {
		if err := os.WriteFile(storeBackupPath, storeData, 0o600); err != nil {
			return "", fmt.Errorf("backup ip_store failed: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read ip_store for backup failed: %w", err)
	}
	return filePath, nil
}

func backupConfigPath(iptablesBackupPath string) string {
	return strings.TrimSuffix(iptablesBackupPath, ".rules") + ".config.json"
}

func backupStorePath(iptablesBackupPath string) string {
	return strings.TrimSuffix(iptablesBackupPath, ".rules") + ".ip_store.json"
}

func restoreIptables(path string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cmd := exec.Command("iptables-restore")
	cmd.Stdin = bytes.NewReader(content)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables-restore failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func containsPort(ports []PortRange, target int) bool {
	for _, pr := range ports {
		if target >= pr.From && target <= pr.To {
			return true
		}
	}
	return false
}

func (s *Store) save(path string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o644)
}

func (s *Store) list() []IPEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries := make([]IPEntry, len(s.Entries))
	copy(entries, s.Entries)
	return entries
}

func (s *Store) add(path, target, remark string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.Entries {
		if entry.Target == target {
			return fmt.Errorf("target already exists: %s", target)
		}
	}
	s.Entries = append(s.Entries, IPEntry{Target: target, Remark: remark, CreatedAt: time.Now()})
	s.sortEntriesLocked()
	return s.saveLocked(path)
}

func (s *Store) updateRemark(path, target, remark string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, entry := range s.Entries {
		if entry.Target == target {
			s.Entries[i].Remark = remark
			return s.saveLocked(path)
		}
	}
	return fmt.Errorf("target not found: %s", target)
}

func (s *Store) remove(path, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, entry := range s.Entries {
		if entry.Target == target {
			s.Entries = append(s.Entries[:i], s.Entries[i+1:]...)
			return s.saveLocked(path)
		}
	}
	return fmt.Errorf("target not found: %s", target)
}

func (s *Store) sortEntries() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sortEntriesLocked()
}

func (s *Store) sortEntriesLocked() {
	sort.Slice(s.Entries, func(i, j int) bool {
		if s.Entries[i].CreatedAt.Equal(s.Entries[j].CreatedAt) {
			return s.Entries[i].Target < s.Entries[j].Target
		}
		return s.Entries[i].CreatedAt.Before(s.Entries[j].CreatedAt)
	})
}

func (s *Store) saveLocked(path string) error {
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, body, 0o644)
}

func (f *Firewall) ApplyStrictPolicy(entries []IPEntry) error {
	if err := f.ensureChainExists(); err != nil {
		return err
	}
	if err := f.ensureInputJump(); err != nil {
		return err
	}
	if err := f.ensureDockerUserJump(); err != nil {
		return err
	}
	if err := f.rebuildChain(entries); err != nil {
		return err
	}
	return nil
}

func (f *Firewall) AddOrReplaceTarget(target, remark string) error {
	if err := f.deleteManagedRuleByTarget(target); err != nil {
		return err
	}
	spec, err := parseTarget(target)
	if err != nil {
		return err
	}
	comment := truncateComment(fmt.Sprintf("%s %s %s", f.CommentPrefix, target, sanitizeRemark(remark)))
	for _, pr := range f.ProtectedPorts {
		args := []string{"-A", f.ChainName}
		args = append(args, spec.RuleArgs...)
		args = append(args, "-p", "tcp")
		args = append(args, pr.ruleArgs()...)
		args = append(args, "-m", "comment", "--comment", comment, "-j", "ACCEPT")
		if err := runCommand("iptables", args...); err != nil {
			return err
		}
	}
	return nil
}

func (p PortRange) ruleArgs() []string {
	if p.From == p.To {
		return []string{"--dport", strconv.Itoa(p.From)}
	}
	return []string{"--dport", fmt.Sprintf("%d:%d", p.From, p.To)}
}

func (f *Firewall) RemoveTarget(target string) error {
	return f.deleteManagedRuleByTarget(target)
}

func (f *Firewall) ensureChainExists() error {
	if err := runCommand("iptables", "-N", f.ChainName); err != nil {
		if strings.Contains(err.Error(), "Chain already exists") {
			return nil
		}
		return err
	}
	return nil
}

func (f *Firewall) ensureInputJump() error {
	if err := runCommand("iptables", "-C", "INPUT", "-j", f.ChainName); err == nil {
		return nil
	}
	return runCommand("iptables", "-I", "INPUT", "1", "-j", f.ChainName)
}

func (f *Firewall) ensureDockerUserJump() error {
	if err := runCommand("iptables", "-C", "DOCKER-USER", "-j", f.ChainName); err == nil {
		return nil
	}
	return runCommand("iptables", "-I", "DOCKER-USER", "1", "-j", f.ChainName)
}

func (f *Firewall) rebuildChain(entries []IPEntry) error {
	if err := runCommand("iptables", "-F", f.ChainName); err != nil {
		return err
	}
	if err := runCommand("iptables", "-A", f.ChainName, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"); err != nil {
		return err
	}
	if err := runCommand("iptables", "-A", f.ChainName, "-i", "lo", "-j", "RETURN"); err != nil {
		return err
	}
	for _, entry := range entries {
		if err := f.AddOrReplaceTarget(entry.Target, entry.Remark); err != nil {
			return err
		}
	}
	for _, pr := range f.ProtectedPorts {
		args := []string{"-A", f.ChainName, "-p", "tcp"}
		args = append(args, pr.ruleArgs()...)
		args = append(args, "-j", "DROP")
		if err := runCommand("iptables", args...); err != nil {
			return err
		}
	}
	if err := runCommand("iptables", "-A", f.ChainName, "-j", "RETURN"); err != nil {
		return err
	}
	return nil
}

func (f *Firewall) ensureInputDropPolicy() error {
	return runCommand("iptables", "-P", "INPUT", "DROP")
}

func (f *Firewall) deleteManagedRuleByTarget(target string) error {
	rules, err := f.listRules()
	if err != nil {
		return err
	}
	needle := fmt.Sprintf("%s %s", f.CommentPrefix, target)
	for i := len(rules) - 1; i >= 0; i-- {
		row := rules[i]
		if !strings.Contains(row, needle) {
			continue
		}
		fields := strings.Fields(row)
		if len(fields) == 0 {
			continue
		}
		if err := runCommand("iptables", "-D", f.ChainName, fields[0]); err != nil {
			return err
		}
	}
	return nil
}

func (f *Firewall) listRules() ([]string, error) {
	output, err := captureCommand("iptables", "-L", f.ChainName, "--line-numbers", "-n")
	if err != nil {
		return nil, err
	}
	rows := strings.Split(output, "\n")
	result := make([]string, 0, len(rows))
	for _, row := range rows {
		row = strings.TrimSpace(row)
		if row == "" || strings.HasPrefix(row, "Chain ") || strings.HasPrefix(row, "num") {
			continue
		}
		result = append(result, row)
	}
	return result, nil
}

func (a *App) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	confirmed, deadline := a.confirmationStatus()
	data := PageData{
		Entries:             a.store.list(),
		CurrentIP:           clientIP(r),
		ListenAddr:          a.listenAddr,
		AuthUser:            a.adminUser,
		DataFilePath:        dataFilePath,
		ConfigFilePath:      configFilePath,
		BackupPath:          a.backupPath,
		ChainName:           a.firewall.ChainName,
		ProtectedPorts:      formatPortRanges(a.firewall.ProtectedPorts),
		IdleWindow:          rollbackIdleWindow.String(),
		Confirmed:           confirmed,
		ConfirmDeadline:     deadline.Format(time.RFC3339),
		ProtectedPortsInput: strings.Join(formatPortRanges(a.firewall.ProtectedPorts), ", "),
	}
	if err := a.tmpl.Execute(w, data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (a *App) handleEntries(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"entries": a.store.list()})
	case http.MethodPost:
		var req addRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		spec, err := parseTarget(req.Target)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		remark := sanitizeRemark(req.Remark)
		if err := a.firewall.AddOrReplaceTarget(spec.Normalized, remark); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if err := a.store.add(dataFilePath, spec.Normalized, remark); err != nil {
			_ = a.firewall.RemoveTarget(spec.Normalized)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		a.resetConfirmation()
		a.rollbackMu.Lock()
		a.rollbackTriggered = false
		a.rollbackMu.Unlock()
		a.markActivity()
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true})
	default:
		methodNotAllowed(w)
	}
}

func (a *App) handleCurrentIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ip": clientIP(r)})
}

func (a *App) handleAddCurrentIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	ip := clientIP(r)
	if ip == "" || ip == "unknown" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unable to determine current ip"})
		return
	}
	spec, err := parseTarget(ip)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	remark := sanitizeRemark(r.URL.Query().Get("remark"))
	if err := a.firewall.AddOrReplaceTarget(spec.Normalized, remark); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "target": spec.Normalized})
		return
	}
	if err := a.store.add(dataFilePath, spec.Normalized, remark); err != nil {
		_ = a.firewall.RemoveTarget(spec.Normalized)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "target": spec.Normalized})
		return
	}
	a.resetConfirmation()
	a.rollbackMu.Lock()
	a.rollbackTriggered = false
	a.rollbackMu.Unlock()
	a.markActivity()
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "target": spec.Normalized})
}

func (a *App) handleDeleteEntry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	spec, err := parseTarget(r.URL.Query().Get("target"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	client := clientIP(r)
	if spec.Normalized == client {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "cannot delete your current source IP"})
		return
	}
	if err := a.firewall.RemoveTarget(spec.Normalized); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if err := a.store.remove(dataFilePath, spec.Normalized); err != nil {
		_ = a.firewall.AddOrReplaceTarget(spec.Normalized, "") // 回滚 iptables
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	a.resetConfirmation()
	a.rollbackMu.Lock()
	a.rollbackTriggered = false
	a.rollbackMu.Unlock()
	a.markActivity()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleUpdateRemark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	var req updateRemarkRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	spec, err := parseTarget(req.Target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	remark := sanitizeRemark(req.Remark)
	// 先获取旧备注，用于回滚
	oldRemark := ""
	for _, entry := range a.store.list() {
		if entry.Target == spec.Normalized {
			oldRemark = entry.Remark
			break
		}
	}
	if err := a.firewall.AddOrReplaceTarget(spec.Normalized, remark); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if err := a.store.updateRemark(dataFilePath, spec.Normalized, remark); err != nil {
		_ = a.firewall.AddOrReplaceTarget(spec.Normalized, oldRemark) // 回滚 iptables
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	a.resetConfirmation()
	a.rollbackMu.Lock()
	a.rollbackTriggered = false
	a.rollbackMu.Unlock()
	a.markActivity()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleConfirmApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	if err := a.confirm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "confirmed": true})
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w)
		return
	}
	confirmed, deadline := a.confirmationStatus()
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": confirmed, "confirmDeadline": deadline.Format(time.RFC3339), "backupPath": a.backupPath, "protectedPorts": formatPortRanges(a.firewall.ProtectedPorts)})
}

func (a *App) handlePorts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ports": formatPortRanges(a.firewall.ProtectedPorts)})
	case http.MethodPost:
		var req portsUpdateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
			return
		}
		ranges, err := normalizePortRules(strings.Split(req.Ports, ","))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		cfg, _, err := loadAppConfig(configFilePath)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		oldPorts := a.firewall.ProtectedPorts
		a.firewall.ProtectedPorts = ranges
		if err := a.firewall.ApplyStrictPolicy(a.store.list()); err != nil {
			a.firewall.ProtectedPorts = oldPorts
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if err := saveProtectedPortsToConfig(configFilePath, cfg, ranges); err != nil {
			a.firewall.ProtectedPorts = oldPorts
			_ = a.firewall.ApplyStrictPolicy(a.store.list())
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		a.stateMu.Lock()
		a.confirmed = false
		a.confirmDeadline = time.Now().Add(rollbackIdleWindow)
		a.stateMu.Unlock()
		a.rollbackMu.Lock()
		a.rollbackTriggered = false
		a.rollbackMu.Unlock()
		a.markActivity()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ports": formatPortRanges(ranges), "confirmed": false})
	default:
		methodNotAllowed(w)
	}
}

func (a *App) requireBasicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || !secureCompare(user, a.adminUser) || !secureCompare(pass, a.adminPass) {
			w.Header().Set("WWW-Authenticate", `Basic realm="ip-admin"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		a.markActivity()
		next(w, r)
	}
}

func (a *App) trackActivityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/" {
			a.markActivity()
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) markActivity() {
	a.lastActivityMu.Lock()
	defer a.lastActivityMu.Unlock()
	a.lastActivityAt = time.Now()
}

func (a *App) lastActivity() time.Time {
	a.lastActivityMu.RLock()
	defer a.lastActivityMu.RUnlock()
	return a.lastActivityAt
}

func (a *App) confirmationStatus() (bool, time.Time) {
	a.stateMu.RLock()
	defer a.stateMu.RUnlock()
	return a.confirmed, a.confirmDeadline
}

func (a *App) confirm() error {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	if a.confirmed {
		return nil
	}
	if time.Now().After(a.confirmDeadline) {
		return errors.New("confirmation window expired")
	}
	a.confirmed = true
	return nil
}

func (a *App) restoreBackupOnce(reason string) {
	a.rollbackMu.Lock()
	defer a.rollbackMu.Unlock()
	if a.rollbackTriggered {
		return
	}
	a.rollbackTriggered = true
	log.Printf("%s, restoring firewall backup: %s", reason, a.backupPath)
	if err := restoreIptables(a.backupPath); err != nil {
		log.Printf("restore backup failed: %v", err)
		a.rollbackTriggered = false
		return
	}
	if err := runCommand("iptables", "-P", "INPUT", "ACCEPT"); err != nil {
		log.Printf("set INPUT policy to ACCEPT after restore failed: %v", err)
	}
	// 恢复对应的配置文件备份，使持久化端口配置与防火墙一致
	configBackupPath := backupConfigPath(a.backupPath)
	if configData, err := os.ReadFile(configBackupPath); err == nil {
		if writeErr := os.WriteFile(configFilePath, configData, 0o600); writeErr != nil {
			log.Printf("restore config backup failed: %v", writeErr)
		}
	} else if !os.IsNotExist(err) {
		log.Printf("read config backup failed: %v", err)
	}
	// 恢复 IP 存储文件备份，确保白名单列表与防火墙一致
	storeBackupPath := backupStorePath(a.backupPath)
	if storeData, err := os.ReadFile(storeBackupPath); err == nil {
		if writeErr := os.WriteFile(dataFilePath, storeData, 0o600); writeErr != nil {
			log.Printf("restore ip_store backup failed: %v", writeErr)
		}
	} else if !os.IsNotExist(err) {
		log.Printf("read ip_store backup failed: %v", err)
	}
	// 恢复后重新加载配置和 IP 存储，确保内存状态与实际防火墙一致
	cfg, _, err := loadAppConfig(configFilePath)
	if err != nil {
		log.Printf("reload config after restore failed: %v", err)
	} else {
		if ranges, err := loadProtectedPortsFromConfig(cfg); err == nil {
			a.firewall.ProtectedPorts = ranges
		} else {
			log.Printf("reload protected ports after restore failed: %v", err)
		}
	}
	if store, err := loadStore(dataFilePath); err == nil {
		a.store = store
	} else {
		log.Printf("reload ip_store after restore failed: %v", err)
	}
	// 恢复后重置确认状态为已确认，避免页面仍显示待确认
	a.stateMu.Lock()
	a.confirmed = true
	a.stateMu.Unlock()
	log.Printf("firewall restored from backup: %s", a.backupPath)
}

func (a *App) monitorRollback(ctx context.Context) {
	ticker := time.NewTicker(activityCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			confirmed, deadline := a.confirmationStatus()
			if confirmed {
				continue
			}
			if time.Now().After(deadline) {
				a.restoreBackupOnce("confirmation window expired")
				continue
			}
			if time.Since(a.lastActivity()) < rollbackIdleWindow {
				continue
			}
			active, err := hasAnyActiveConnection(a.firewall.ProtectedPorts)
			if err != nil {
				log.Printf("activity check failed: %v", err)
				continue
			}
			if active {
				a.markActivity()
				continue
			}
			a.restoreBackupOnce("no protected port/api activity within confirmation window")
		}
	}
}

func hasAnyActiveConnection(ports []PortRange) (bool, error) {
	output, err := captureCommand("ss", "-Htan")
	if err != nil {
		return false, err
	}
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		state, local := fields[0], fields[3]
		if state != "ESTAB" && state != "SYN-RECV" && state != "SYN-SENT" {
			continue
		}
		port, err := extractPort(local)
		if err != nil {
			continue
		}
		if containsPort(ports, port) {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	return false, nil
}

func extractPort(addr string) (int, error) {
	idx := strings.LastIndex(addr, ":")
	if idx < 0 || idx == len(addr)-1 {
		return 0, errors.New("port not found")
	}
	return strconv.Atoi(addr[idx+1:])
}

func parseTarget(value string) (targetSpec, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return targetSpec{}, errors.New("target is required")
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return targetSpec{}, errors.New("target must be a valid IP or CIDR")
		}
		return targetSpec{Normalized: network.String(), RuleArgs: []string{"-s", network.String()}}, nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return targetSpec{}, errors.New("target must be a valid IP or CIDR")
	}
	return targetSpec{Normalized: ip.String(), RuleArgs: []string{"-s", ip.String()}}, nil
}

func clientIP(r *http.Request) string {
	// 1. 优先信任 Cloudflare 的真实 IP 头
	if cfIP := r.Header.Get("CF-Connecting-IP"); cfIP != "" {
		if ip := net.ParseIP(cfIP); ip != nil {
			return ip.String()
		}
	}
	// 2. 回退到 X-Forwarded-For（取第一个，即最原始的客户端）
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		first := strings.TrimSpace(parts[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	// 3. 最后是直连的 RemoteAddr
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "unknown"
	}
	return ip.String()
}

func sanitizeRemark(value string) string {
	value = strings.TrimSpace(value)
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\t", " ")
	return value
}

func truncateComment(value string) string {
	const maxLen = 200
	if len(value) <= maxLen {
		return value
	}
	return value[:maxLen]
}

func validateListenAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return errors.New("listenAddr is required")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listenAddr must be in host:port format: %w", err)
	}
	if host != "" {
		return errors.New("listenAddr must use :port format (host must be empty)")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("listenAddr port must be between 1 and 65535")
	}
	return nil
}

func parseListenPort(addr string) (int, error) {
	addr = strings.TrimSpace(addr)
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("listenAddr must be in host:port format: %w", err)
	}
	if host != "" {
		return 0, errors.New("listenAddr must use :port format (host must be empty)")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("listenAddr port must be between 1 and 65535")
	}
	return port, nil
}

func secureCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func methodNotAllowed(w http.ResponseWriter) {
	writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
}

func envOrDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func runCommand(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func captureCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s failed: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

func logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s remote=%s ua=%q cost=%s", r.Method, r.URL.String(), r.RemoteAddr, r.UserAgent(), time.Since(start))
	})
}
