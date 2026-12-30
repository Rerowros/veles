package httpcommon

import (
	"sort"
	"strings"
)

// P89: the order of the headers, from Xray-core common/http2/httpcommon.
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.

// Browser is whose order the headers are in.
type Browser uint8

const (
	Golang Browser = iota
	Chromium
	Firefox
	Safari
)

// The orders of a fetch(), others go to the empty string.
var (
	chromiumOrder = headerRanks("content-length", "pragma", "cache-control", "", "sec-ch-ua-platform", "user-agent", "sec-ch-ua", "dnt",
		"content-type", "sec-ch-ua-mobile", "accept", "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer",
		"accept-encoding", "accept-language", "cookie", "priority")
	firefoxOrder = headerRanks("user-agent", "accept", "accept-language", "accept-encoding", "referer", "", "content-type", "authorization",
		"content-length", "origin", "cookie", "upgrade-insecure-requests", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
		"sec-fetch-user", "priority", "pragma", "cache-control", "te")
	safariBodyOrder = headerRanks("accept", "content-type", "origin", "pragma", "", "sec-fetch-site", "content-length", "sec-fetch-mode",
		"user-agent", "referer", "sec-fetch-dest", "authorization", "cache-control", "accept-language", "priority", "accept-encoding", "cookie")
	safariOrder = headerRanks("accept", "sec-fetch-site", "pragma", "", "sec-fetch-mode", "user-agent", "referer", "sec-fetch-dest",
		"authorization", "cache-control", "accept-language", "priority", "accept-encoding", "cookie")
)

func headerRanks(names ...string) map[string]int {
	ranks := make(map[string]int, len(names))
	for i, name := range names {
		ranks[name] = i
	}
	return ranks
}

type headerKey struct {
	key   string // as in the map
	lower string
	rank  int
}

// headerKeys returns the keys of the request in the order to send them. For a browser
// that includes the ones that are not in the map: Content-Length, Accept-Encoding, Te.
func headerKeys(param *EncodeHeadersParam) []headerKey {
	header := param.Request.Header
	keys := make([]headerKey, 0, len(header)+3)
	if param.Browser == Golang {
		for k := range header {
			keys = append(keys, headerKey{key: k})
		}
		return keys
	}
	order := chromiumOrder
	switch param.Browser {
	case Firefox:
		order = firefoxOrder
	case Safari:
		order = safariOrder
		if param.Request.ActualContentLength != 0 {
			order = safariBodyOrder
		}
	}
	add := func(k string) {
		lower := strings.ToLower(k)
		rank, ok := order[lower]
		if !ok {
			rank = order[""]
		}
		keys = append(keys, headerKey{k, lower, rank})
	}
	for k := range header {
		if asciiEqualFold(k, "content-length") || param.Browser == Firefox && asciiEqualFold(k, "te") {
			continue
		}
		add(k)
	}
	add("Content-Length")
	if param.Browser == Firefox {
		add("Te")
	}
	if _, ok := header["Accept-Encoding"]; param.AddGzipHeader && !ok {
		add("Accept-Encoding")
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rank != keys[j].rank {
			return keys[i].rank < keys[j].rank
		}
		return keys[i].lower < keys[j].lower
	})
	return keys
}

// pseudoOrder returns the pseudo-headers in the order of the browser.
func pseudoOrder(b Browser) [4]string {
	switch b {
	case Chromium:
		return [4]string{":method", ":authority", ":scheme", ":path"}
	case Firefox:
		return [4]string{":method", ":path", ":authority", ":scheme"}
	case Safari:
		return [4]string{":method", ":scheme", ":authority", ":path"}
	}
	return [4]string{":authority", ":method", ":path", ":scheme"}
}
