package ratelimit

import (
	"fmt"
	"hash/fnv"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theboynewbie/athena-shield/internal/alert"
	"github.com/theboynewbie/athena-shield/internal/config"
	"github.com/theboynewbie/athena-shield/internal/geoip"
	"github.com/theboynewbie/athena-shield/internal/store"
)

const numRLShards = 32

var multiSlashRe = regexp.MustCompile(`/+`)

func normalizeIPKey(ipStr string) string {
	s := strings.TrimSpace(ipStr)
	if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
	}
	return s
}

func shardIndex(key string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return int(h.Sum32() % numRLShards)
}

type TempBanInfo struct {
	IP               string `json:"ip"`
	Type             string `json:"type"`
	RemainingSeconds int    `json:"remaining_seconds"`
	RemainingStr     string `json:"remaining_str"`
}

type rlShard struct {
	mu           sync.Mutex
	requests     map[string][]float64
	loginReqs    map[string][]float64
	loginHourly  map[string][]float64
	endpointReqs map[string][]float64
	violations   map[string][]float64
	tempBanned   map[string]float64
	lastCleanup  float64
}

type RateLimiter struct {
	cfg          config.Config
	store        *store.Store
	notifier     *alert.Notifier
	apiMaxPerMin atomic.Int64
	shards       [numRLShards]rlShard
}

func New(cfg config.Config, s *store.Store, n *alert.Notifier) *RateLimiter {
	now := float64(time.Now().Unix())
	rl := &RateLimiter{
		cfg:      cfg,
		store:    s,
		notifier: n,
	}
	rl.apiMaxPerMin.Store(30)
	for i := range rl.shards {
		rl.shards[i] = rlShard{
			requests:     make(map[string][]float64),
			loginReqs:    make(map[string][]float64),
			loginHourly:  make(map[string][]float64),
			endpointReqs: make(map[string][]float64),
			violations:   make(map[string][]float64),
			tempBanned:   make(map[string]float64),
			lastCleanup:  now,
		}
	}
	if s != nil {
		if bans, err := s.ActiveAutoBans(now); err == nil {
			for _, b := range bans {
				key := normalizeIPKey(b.IPAddress)
				sh := &rl.shards[shardIndex(key)]
				sh.tempBanned[key] = b.ExpiresAt
			}
		}
		rl.Reload()
	}
	return rl
}

func (rl *RateLimiter) Reload() {
	if rl.store == nil {
		return
	}
	cfg := rl.store.GetSettings()
	limit := 30
	if v, err := strconv.Atoi(cfg["waf_api_rate_limit_max"]); err == nil {
		if v < 5 {
			v = 5
		} else if v > 1000 {
			v = 1000
		}
		limit = v
	}
	rl.apiMaxPerMin.Store(int64(limit))
}

func (sh *rlShard) cleanup(now float64, windowSec int) {
	if now-sh.lastCleanup < 300 {
		return
	}
	cutGen := now - float64(windowSec)
	for ip, list := range sh.requests {
		kept := filterAfterInPlace(list, cutGen)
		if len(kept) == 0 {
			delete(sh.requests, ip)
		} else {
			sh.requests[ip] = kept
		}
	}
	cutLogin := now - 60
	for ip, list := range sh.loginReqs {
		kept := filterAfterInPlace(list, cutLogin)
		if len(kept) == 0 {
			delete(sh.loginReqs, ip)
		} else {
			sh.loginReqs[ip] = kept
		}
	}
	cutHr := now - 3600
	for ip, list := range sh.loginHourly {
		kept := filterAfterInPlace(list, cutHr)
		if len(kept) == 0 {
			delete(sh.loginHourly, ip)
		} else {
			sh.loginHourly[ip] = kept
		}
	}
	for k, list := range sh.endpointReqs {
		kept := filterAfterInPlace(list, cutLogin)
		if len(kept) == 0 {
			delete(sh.endpointReqs, k)
		} else {
			sh.endpointReqs[k] = kept
		}
	}
	for ip, exp := range sh.tempBanned {
		if now >= exp {
			delete(sh.tempBanned, ip)
		}
	}
	sh.lastCleanup = now
}

// filterAfterInPlace compacts timestamps > cutoff without allocating a new backing array.
func filterAfterInPlace(list []float64, cutoff float64) []float64 {
	n := 0
	for _, t := range list {
		if t > cutoff {
			list[n] = t
			n++
		}
	}
	return list[:n]
}

func (rl *RateLimiter) IsTempBanned(ip string) (bool, int) {
	key := normalizeIPKey(ip)
	sh := &rl.shards[shardIndex(key)]
	now := float64(time.Now().Unix())
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if exp, ok := sh.tempBanned[key]; ok {
		if now < exp {
			rem := int(exp - now)
			if rem < 1 {
				rem = 1
			}
			if rem > 3600 {
				rem = 3600
			}
			return true, rem
		}
		delete(sh.tempBanned, key)
	}
	return false, 0
}

func (rl *RateLimiter) RecordAttackViolation(ip string) {
	key := normalizeIPKey(ip)
	sh := &rl.shards[shardIndex(key)]
	now := float64(time.Now().Unix())
	sh.mu.Lock()
	sh.cleanup(now, rl.cfg.RateLimitWindowSec)
	if exp, ok := sh.tempBanned[key]; ok && now < exp {
		sh.mu.Unlock()
		return
	}
	list := filterAfterInPlace(sh.violations[key], now-float64(rl.cfg.AutoBanWindowSec))
	list = append(list, now)
	sh.violations[key] = list

	threshold := rl.cfg.AutoBanThreshold
	if geoip.IsTrustedRange(ip) {
		threshold *= 4
	}
	triggered := len(list) >= threshold
	var exp float64
	if triggered {
		exp = now + float64(rl.cfg.AutoBanDurationSec)
		sh.tempBanned[key] = exp
	}
	sh.mu.Unlock()

	if triggered {
		reason := fmt.Sprintf("Exceeded %d security violations/hr", threshold)
		if rl.store != nil {
			rl.store.UpsertAutoBan(key, exp, reason)
		}
		if rl.notifier != nil {
			rl.notifier.Notify("autoban", "Auto-Ban 24 Jam Diaktifkan", "", ip, "", fmt.Sprintf("Melampaui ambang %d pelanggaran serangan keamanan dalam 1 jam.", threshold))
		}
	}
}

func (rl *RateLimiter) UnbanIP(ip string) bool {
	key := normalizeIPKey(ip)
	sh := &rl.shards[shardIndex(key)]
	sh.mu.Lock()
	unbanned := false
	if _, ok := sh.tempBanned[key]; ok {
		delete(sh.tempBanned, key)
		unbanned = true
	}
	if _, ok := sh.violations[key]; ok {
		delete(sh.violations, key)
		unbanned = true
	}
	delete(sh.loginReqs, key)
	delete(sh.loginHourly, key)
	delete(sh.requests, key)
	prefix := key + "|"
	for k := range sh.endpointReqs {
		if strings.HasPrefix(k, prefix) {
			delete(sh.endpointReqs, k)
		}
	}
	sh.mu.Unlock()

	if rl.store != nil && (rl.store.DeleteAutoBan(key) || (key != ip && rl.store.DeleteAutoBan(ip))) {
		unbanned = true
	}
	return unbanned
}

func (rl *RateLimiter) ActiveTempBans() []TempBanInfo {
	now := float64(time.Now().Unix())
	var out []TempBanInfo
	for i := range rl.shards {
		sh := &rl.shards[i]
		sh.mu.Lock()
		for ip, exp := range sh.tempBanned {
			if exp > now {
				rem := int(exp - now)
				out = append(out, TempBanInfo{
					IP:               ip,
					Type:             "Auto-Ban Jail",
					RemainingSeconds: rem,
					RemainingStr:     store.FormatDurationRemaining(rem),
				})
			}
		}
		sh.mu.Unlock()
	}
	return out
}

func (rl *RateLimiter) IsRateLimited(ip, path, method, query string) (bool, string, int) {
	key := normalizeIPKey(ip)
	sh := &rl.shards[shardIndex(key)]
	now := float64(time.Now().Unix())
	sh.mu.Lock()
	sh.cleanup(now, rl.cfg.RateLimitWindowSec)

	if exp, ok := sh.tempBanned[key]; ok {
		if now < exp {
			rem := int(exp - now)
			if rem < 1 {
				rem = 1
			}
			retry := rem
			if retry > 3600 {
				retry = 3600
			}
			sh.mu.Unlock()
			return true, fmt.Sprintf("Auto-Banned: Too many violations/bruteforce (Jail remaining: %ds)", rem), retry
		}
		delete(sh.tempBanned, key)
	}

	pathLower := strings.TrimRight(multiSlashRe.ReplaceAllString(strings.ToLower(path), "/"), "/")
	if pathLower == "" {
		pathLower = "/"
	}
	queryLower := strings.ToLower(query)
	isAuthPost := (strings.EqualFold(method, "POST") && (strings.Contains(pathLower, "wp-login.php") ||
		strings.Contains(pathLower, "wp-signup.php") ||
		pathLower == "/login" || pathLower == "/signin" || pathLower == "/auth/login" ||
		pathLower == "/admin/login" || pathLower == "/user/login" || pathLower == "/login/signin" ||
		strings.HasPrefix(pathLower, "/api/auth") || pathLower == "/oauth/token" ||
		pathLower == "/api/login" || pathLower == "/api/register" ||
		pathLower == "/reset-password" || pathLower == "/forgot-password" ||
		strings.HasSuffix(pathLower, "/login") || strings.HasSuffix(pathLower, "/signin") || strings.HasSuffix(pathLower, "/login/signin") ||
		strings.Contains(queryLower, "p=login") || strings.Contains(pathLower, "xmlrpc.php"))) ||
		strings.Contains(pathLower, "xmlrpc.php")

	if isAuthPost {
		sh.loginReqs[key] = filterAfterInPlace(sh.loginReqs[key], now-60)
		sh.loginHourly[key] = filterAfterInPlace(sh.loginHourly[key], now-3600)
		if len(sh.loginReqs[key]) >= rl.cfg.LoginLimitMax {
			sh.mu.Unlock()
			rl.RecordAttackViolation(ip)
			return true, fmt.Sprintf("Brute Force Shield: Max %d auth attempts/min exceeded on %s", rl.cfg.LoginLimitMax, path), 60
		}
		if len(sh.loginHourly[key]) >= rl.cfg.LoginHourlyMax {
			exp := now + float64(rl.cfg.AutoBanDurationSec)
			sh.tempBanned[key] = exp
			sh.mu.Unlock()
			if rl.store != nil {
				rl.store.UpsertAutoBan(key, exp, fmt.Sprintf("Exceeded %d auth attempts/hr on %s", rl.cfg.LoginHourlyMax, path))
			}
			return true, fmt.Sprintf("Brute Force Shield: Max %d auth attempts/hour exceeded (Auto-Banned)", rl.cfg.LoginHourlyMax), 3600
		}
		sh.loginReqs[key] = append(sh.loginReqs[key], now)
		sh.loginHourly[key] = append(sh.loginHourly[key], now)
	}

	if strings.HasPrefix(pathLower, "/api/") {
		epKey := key + "|" + pathLower
		sh.endpointReqs[epKey] = filterAfterInPlace(sh.endpointReqs[epKey], now-60)
		epLimit := int(rl.apiMaxPerMin.Load())
		if epLimit < 5 {
			epLimit = 30
		}
		if geoip.IsTrustedRange(ip) {
			epLimit *= 2
		}
		if len(sh.endpointReqs[epKey]) >= epLimit {
			sh.mu.Unlock()
			return true, fmt.Sprintf("Adaptive API Rate Limit: Exceeded %d req/min on %s", epLimit, pathLower), 60
		}
		sh.endpointReqs[epKey] = append(sh.endpointReqs[epKey], now)
	}

	maxReq := rl.cfg.RateLimitMaxReq
	if geoip.IsTrustedRange(ip) {
		maxReq *= 2
	}
	sh.requests[key] = filterAfterInPlace(sh.requests[key], now-float64(rl.cfg.RateLimitWindowSec))
	if len(sh.requests[key]) >= maxReq {
		sh.mu.Unlock()
		return true, fmt.Sprintf("DDoS/Flood Protection: Exceeded %d req/%ds", maxReq, rl.cfg.RateLimitWindowSec), rl.cfg.RateLimitWindowSec
	}
	sh.requests[key] = append(sh.requests[key], now)
	sh.mu.Unlock()
	return false, "", 0
}
