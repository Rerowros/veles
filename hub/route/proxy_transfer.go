package route

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const transferMaxTimeout = 60 * time.Second

var transferSem = make(chan struct{}, 16)

func validateHTTPStatusRanges(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" {
		return nil
	}
	raw = strings.ReplaceAll(raw, ",", "/")
	for _, part := range strings.Split(raw, "/") {
		part = strings.TrimSpace(part)
		if part == "" || part == "*" {
			continue
		}
		bounds := strings.Split(part, "-")
		if len(bounds) > 2 {
			return fmt.Errorf("invalid status range %q", part)
		}
		for _, token := range bounds {
			code, err := strconv.ParseUint(strings.TrimSpace(token), 10, 64)
			if err != nil || code < 100 || code > 599 {
				return fmt.Errorf("status code %q out of range 100-599", token)
			}
		}
	}
	return nil
}

func getProxyTransfer(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	bad := func(format string, args ...any) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(fmt.Sprintf(format, args...)))
	}
	target, err := url.Parse(query.Get("url"))
	if err != nil || target.Scheme != "https" || target.Hostname() == "" {
		bad("url must be an absolute https URL")
		return
	}
	if portStr := target.Port(); portStr != "" {
		portNum, portErr := strconv.ParseUint(portStr, 10, 64)
		if portErr != nil || portNum < 1 || portNum > 65535 {
			bad("url port must be 1-65535")
			return
		}
	}
	timeoutMS, err := strconv.ParseInt(query.Get("timeout"), 10, 64)
	if err != nil || timeoutMS < 1 || timeoutMS > transferMaxTimeout.Milliseconds() {
		bad("timeout must be 1-%d ms", transferMaxTimeout.Milliseconds())
		return
	}
	timeout := time.Duration(timeoutMS) * time.Millisecond
	expectedRaw := query.Get("expected")
	if err := validateHTTPStatusRanges(expectedRaw); err != nil {
		bad("expected: %v", err)
		return
	}
	expected, err := utils.NewUnsignedRanges[uint16](expectedRaw)
	if err != nil {
		bad("expected: %v", err)
		return
	}
	var minBytes int64
	if value := query.Get("min-bytes"); value != "" {
		if minBytes, err = strconv.ParseInt(value, 10, 64); err != nil || minBytes < 0 || minBytes > adapter.TransferMaxBytes {
			bad("min-bytes must be 0-%d", adapter.TransferMaxBytes)
			return
		}
	}
	maxBytes := adapter.TransferMaxBytes
	if value := query.Get("max-bytes"); value != "" {
		if maxBytes, err = strconv.ParseInt(value, 10, 64); err != nil || maxBytes < 1 || maxBytes > adapter.TransferMaxBytes {
			bad("max-bytes must be 1-%d", adapter.TransferMaxBytes)
			return
		}
	}
	if minBytes > maxBytes {
		bad("min-bytes must not exceed max-bytes")
		return
	}
	// The stall watchdog starts only after response headers, so a default
	// stall equal to the timeout could never fire first: a frozen node would
	// get 504 instead of 503 "stalled". Leave half the budget for dial,
	// handshake and headers; timeouts too short for the minimum stall keep
	// the default and report a plain timeout.
	stall := adapter.TransferDefaultStall
	if half := timeout / 2; half < stall && half >= adapter.TransferMinStall {
		stall = half
	}
	if value := query.Get("stall"); value != "" {
		ms, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil || ms < adapter.TransferMinStall.Milliseconds() || ms > timeoutMS {
			bad("stall must be %d ms to the timeout", adapter.TransferMinStall.Milliseconds())
			return
		}
		stall = time.Duration(ms) * time.Millisecond
	}

	proxy := r.Context().Value(CtxKeyProxy).(C.Proxy)
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	select {
	case transferSem <- struct{}{}:
		defer func() { <-transferSem }()
	case <-ctx.Done():
		status := http.StatusServiceUnavailable
		message := "too many concurrent transfer tests"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil {
			status = http.StatusGatewayTimeout
			message = fmt.Sprintf("transfer test timed out after %d ms waiting for slot", timeoutMS)
		}
		render.Status(r, status)
		render.JSON(w, r, render.M{"message": message, "bytes": int64(0)})
		return
	}
	out, err := adapter.ProxyTransfer(ctx, proxy, target, expected, minBytes, maxBytes, stall)
	if err == nil {
		render.JSON(w, r, out)
		return
	}
	status, message := http.StatusServiceUnavailable, probeFailureReason(err)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && r.Context().Err() == nil && !errors.Is(err, adapter.ErrTransferStalled) {
		status = http.StatusGatewayTimeout
		message = fmt.Sprintf("transfer test timed out after %d ms: %s", timeoutMS, probeFailureReason(err))
	}
	log.Warnln("Transfer test for %s failed: %s", proxy.Name(), message)
	render.Status(r, status)
	body := render.M{"message": message, "bytes": out.Bytes}
	if out.Stage != "" {
		body["stage"] = out.Stage
	}
	render.JSON(w, r, body)
}
